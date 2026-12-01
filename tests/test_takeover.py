import pytest

from sentineldeck.models import Finding
from sentineldeck.remediation import remediation_for
from sentineldeck.risk.scoring import build_findings, score_findings
from sentineldeck.scanners.takeover import SERVICES, detect_takeovers


def cname_resolver(mapping):
    # mapping: host -> cname target (or None for no CNAME)
    def resolver(name, record_type):
        if record_type == "CNAME" and mapping.get(name):
            return [mapping[name] + "."], "ok"
        return [], "ok"

    return resolver


def test_detect_flags_github_pages_via_fingerprint():
    out = detect_takeovers(
        ["blog.example.com"],
        resolver=cname_resolver({"blog.example.com": "myorg.github.io"}),
        body_fetcher=lambda host, t: "<html>There isn't a GitHub Pages site here.</html>",
    )

    assert len(out["candidates"]) == 1
    candidate = out["candidates"][0]
    assert candidate["service"] == "GitHub Pages"
    assert candidate["subdomain"] == "blog.example.com"
    assert candidate["signal"] == "http-fingerprint"


def test_detect_ignores_live_service_without_fingerprint():
    out = detect_takeovers(
        ["blog.example.com"],
        resolver=cname_resolver({"blog.example.com": "myorg.github.io"}),
        body_fetcher=lambda host, t: "<html>my real blog content</html>",
    )

    assert out["candidates"] == []


def test_detect_ignores_cname_to_unknown_service():
    out = detect_takeovers(
        ["x.example.com"],
        resolver=cname_resolver({"x.example.com": "internal.corp.local"}),
        body_fetcher=lambda host, t: "anything at all",
    )

    assert out["candidates"] == []


def test_detect_ignores_plain_a_record_host():
    out = detect_takeovers(
        ["www.example.com"],
        resolver=cname_resolver({}),  # no CNAME
        body_fetcher=lambda host, t: None,
    )

    assert out["candidates"] == []


def test_detect_respects_limit():
    seen = []

    def resolver(name, record_type):
        seen.append(name)
        return [], "ok"

    detect_takeovers(
        [f"h{i}.example.com" for i in range(100)],
        resolver=resolver,
        body_fetcher=lambda host, t: None,
        limit=10,
    )

    assert len(seen) == 10


def test_takeover_finding_is_high_and_scored():
    checks = {
        "takeover": {
            "status": "ok",
            "candidates": [
                {"subdomain": "blog.example.com", "cname": "x.github.io", "service": "GitHub Pages"}
            ],
        }
    }

    findings = {f.id: f for f in build_findings(checks)}
    fid = "subdomain-takeover:blog.example.com"

    assert fid in findings
    assert findings[fid].severity == "high"
    assert score_findings(list(findings.values())) >= 25


def test_takeover_has_remediation():
    finding = Finding(
        id="subdomain-takeover:blog.example.com",
        title="t",
        severity="high",
        description="d",
        recommendation="r",
        evidence={"subdomain": "blog.example.com", "cname": "x.github.io", "service": "GitHub Pages"},
    )

    fix = remediation_for(finding, "example.com")

    assert fix is not None
    assert "blog.example.com" in fix["snippet"]
    assert "x.github.io" in fix["snippet"]


# (host, cname target, response body fragment, expected service name)
NEW_SERVICE_CASES = [
    ("blog.example.com", "acme.ghost.io", "Site unavailable.", "Ghost"),
    ("blog.example.com", "acme.ghost.io", "Failed to resolve DNS path for this host", "Ghost"),
    ("help.example.com", "acme.helpscoutdocs.com", "No settings were found for this company: acme", "Help Scout Docs"),
    ("crm.example.com", "acme.agilecrm.com", "Sorry, this page is no longer available.", "Agile CRM"),
    ("app.example.com", "acme.animaapp.io", "The page you were looking for does not exist.", "Anima"),
    ("pkg.example.com", "acme.furyns.com", "404: This page could not be found.", "Gemfury"),
    ("blog.example.com", "acme.hatenablog.com", "404 Blog is not found", "Hatena Blog"),
    ("kb.example.com", "acme.helpjuice.com", "We could not find what you're looking for.", "Help Juice"),
    ("yt.example.com", "acme.youtrack.cloud", "acme is not a registered InCloud YouTrack", "JetBrains YouTrack"),
    ("dev.example.com", "abc.ngrok.io", "Tunnel abc.ngrok.io not found", "Ngrok"),
    (
        "docs.example.com",
        "acme.readme.io",
        "The creators of this project are still working on making everything perfect!",
        "Readme.io",
    ),
    ("site.example.com", "s.strikinglydns.com", "PAGE NOT FOUND.", "Strikingly"),
    ("survey.example.com", "acme.surveysparrow.com", "Account not found.", "SurveySparrow"),
    ("hub.example.com", "read.uberflip.com", "The URL you've accessed does not provide a hub.", "Uberflip"),
    ("status.example.com", "stats.uptimerobot.com", "page not found", "UptimeRobot"),
    ("blog.example.com", "acme.wordpress.com", "Do you want to register acme.wordpress.com?", "WordPress.com"),
    (
        "docs.example.com",
        "acme.readthedocs.io",
        "The link you have followed or the URL that you entered does not exist.",
        "Read the Docs",
    ),
]


@pytest.mark.parametrize(("host", "cname", "body", "service"), NEW_SERVICE_CASES)
def test_detect_flags_additional_services(host, cname, body, service):
    out = detect_takeovers(
        [host],
        resolver=cname_resolver({host: cname}),
        body_fetcher=lambda h, t: f"<html><body>{body}</body></html>",
    )

    assert [c["service"] for c in out["candidates"]] == [service]


@pytest.mark.parametrize(("host", "cname", "body", "service"), NEW_SERVICE_CASES)
def test_additional_services_ignore_live_pages(host, cname, body, service):
    out = detect_takeovers(
        [host],
        resolver=cname_resolver({host: cname}),
        body_fetcher=lambda h, t: "<html>Welcome to our live site</html>",
    )

    assert out["candidates"] == []


def test_readthedocs_generic_404_is_not_flagged():
    # A live Read the Docs project can return a plain 404 (e.g. no default version);
    # only the provider's specific unclaimed-domain message counts.
    out = detect_takeovers(
        ["docs.example.com"],
        resolver=cname_resolver({"docs.example.com": "acme.readthedocs.io"}),
        body_fetcher=lambda h, t: "<h1>404 Not Found</h1> Unknown domain tools",
    )

    assert out["candidates"] == []


def test_service_table_is_lowercase_and_well_formed():
    # Response bodies are lower-cased before matching, so any fingerprint containing an
    # upper-case letter could never match and would silently disable that service.
    names = [service.name for service in SERVICES]
    assert len(names) == len(set(names))
    for service in SERVICES:
        assert service.cnames and service.fingerprints, service.name
        for token in (*service.cnames, *service.fingerprints):
            assert token == token.lower(), f"{service.name}: {token!r} must be lower-case"
