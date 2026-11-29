import pytest

from sec_header_audit.analyzer import analyze, grade_for, meets_minimum

STRONG = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(self)",
}


def finding(headers, name, is_https=True):
    result = analyze(headers, is_https)
    return next(f for f in result.findings if f.header == name)


def test_all_strong_headers_get_a_plus():
    result = analyze(STRONG)
    assert (result.grade, result.score) == ("A+", 100)
    assert all(f.status == "ok" for f in result.findings)


def test_no_headers_get_f():
    result = analyze({})
    assert (result.grade, result.score) == ("F", 0)
    assert all(f.status == "missing" for f in result.findings)


def test_header_names_ignore_case():
    assert analyze({k.upper(): v for k, v in STRONG.items()}).grade == "A+"


@pytest.mark.parametrize("score, grade", [
    (100, "A+"), (99, "A"), (90, "A"), (89, "B"), (75, "B"), (74, "C"),
    (60, "C"), (59, "D"), (40, "D"), (39, "F"), (0, "F"),
])
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade


def test_meets_minimum():
    assert meets_minimum("A+", "B")
    assert meets_minimum("B", "B")
    assert not meets_minimum("C", "B")
    assert not meets_minimum("A", "A+")


def test_plain_http_is_capped_at_d():
    result = analyze(STRONG, is_https=False)
    assert result.grade == "D"
    hsts = finding(STRONG, "Strict-Transport-Security", is_https=False)
    assert hsts.status == "missing"
    assert "plain HTTP" in hsts.note


@pytest.mark.parametrize("value, status, points", [
    ("max-age=31536000", "ok", 25),
    ('max-age="15552000"', "ok", 25),
    ("MAX-AGE=31536000; preload", "ok", 25),
    ("max-age=3600", "weak", 12),
    ("max-age=0", "weak", 0),
    ("includeSubDomains", "weak", 0),
    ("max-age=abc", "weak", 0),
    ("max-age=60, max-age=31536000", "weak", 12),  # first header wins
])
def test_hsts(value, status, points):
    result = finding({"Strict-Transport-Security": value},
                     "Strict-Transport-Security")
    assert (result.status, result.points) == (status, points)


@pytest.mark.parametrize("value", [
    "default-src 'self'",
    "default-src 'none'; script-src 'self' https://cdn.example.com",
    "script-src 'nonce-abc' 'unsafe-inline'",
    "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'",
    "default-src 'self'; style-src 'unsafe-inline'",
    # Two policies: the strict one still applies.
    "default-src 'self', script-src * 'unsafe-inline' 'unsafe-eval'",
    "upgrade-insecure-requests, default-src 'self'",
])
def test_strong_csp(value):
    result = finding({"Content-Security-Policy": value},
                     "Content-Security-Policy")
    assert result.status == "ok", result.note


@pytest.mark.parametrize("value, reason", [
    ("upgrade-insecure-requests", "not restricted"),
    ("frame-ancestors 'self'", "not restricted"),
    ("default-src 'self' 'unsafe-inline'", "unsafe-inline"),
    ("default-src 'self'; script-src 'self' 'unsafe-eval'", "unsafe-eval"),
    ("default-src *", "broad"),
    ("script-src https:", "broad"),
    ("script-src 'self' data:", "broad"),
    ("script-src 'self'; script-src-attr 'unsafe-inline'", "unsafe-inline"),
    ("script-src-elem 'self'", "not restricted"),
    # The first copy of a repeated directive wins.
    ("script-src *; script-src 'self'", "broad"),
])
def test_weak_csp(value, reason):
    result = finding({"Content-Security-Policy": value},
                     "Content-Security-Policy")
    assert result.status == "weak"
    assert reason in result.note


def test_report_only_csp_does_not_count():
    result = finding({"Content-Security-Policy-Report-Only": "default-src 'self'"},
                     "Content-Security-Policy")
    assert result.status == "missing"
    assert "report-only" in result.note


@pytest.mark.parametrize("value, status", [
    ("DENY", "ok"), ("sameorigin", "ok"), ("DENY, DENY", "ok"),
    ("ALLOW-FROM https://example.com", "weak"), ("DENY, SAMEORIGIN", "weak"),
])
def test_frame_options(value, status):
    assert finding({"X-Frame-Options": value}, "X-Frame-Options").status == status


def test_frame_ancestors_covers_frame_options():
    headers = {"Content-Security-Policy": "frame-ancestors 'self'"}
    assert finding(headers, "X-Frame-Options").status == "ok"


def test_open_frame_ancestors_does_not_cover_frame_options():
    headers = {"Content-Security-Policy": "frame-ancestors *"}
    assert finding(headers, "X-Frame-Options").status == "missing"


@pytest.mark.parametrize("value, status", [
    ("nosniff", "ok"), ("NoSniff, nosniff", "ok"), ("sniff", "weak"),
])
def test_content_type_options(value, status):
    headers = {"X-Content-Type-Options": value}
    assert finding(headers, "X-Content-Type-Options").status == status


@pytest.mark.parametrize("value, status, points", [
    ("no-referrer", "ok", 10),
    ("unsafe-url, strict-origin", "ok", 10),  # last known value wins
    ("strict-origin, something-new", "ok", 10),
    ("no-referrer-when-downgrade", "weak", 5),
    ("unsafe-url", "weak", 0),
    ("nonsense", "weak", 0),
])
def test_referrer_policy(value, status, points):
    result = finding({"Referrer-Policy": value}, "Referrer-Policy")
    assert (result.status, result.points) == (status, points)


@pytest.mark.parametrize("value, status, points", [
    ("camera=()", "ok", 10),
    ('geolocation=(self "https://example.com"), usb=()', "ok", 10),
    ("fullscreen=*", "ok", 10),
    ("camera=*", "weak", 5),
    ("microphone=(*)", "weak", 5),
    ("camera 'none'; microphone 'none'", "weak", 0),  # old syntax
    ("", "weak", 0),
])
def test_permissions_policy(value, status, points):
    result = finding({"Permissions-Policy": value}, "Permissions-Policy")
    assert (result.status, result.points) == (status, points)


@pytest.mark.parametrize("headers, penalty", [
    ({"Server": "cloudflare"}, 0),
    ({"Server": "nginx/1.18.0"}, 5),
    ({"Server": "Microsoft-IIS/10.0"}, 5),
    ({"X-Powered-By": "Express"}, 5),
])
def test_leaks(headers, penalty):
    result = analyze({**STRONG, **headers})
    assert len(result.leaks) == 1
    assert result.score == 100 - penalty
    assert result.grade == ("A+" if penalty == 0 else "A")


def test_score_never_goes_below_zero():
    result = analyze({"Server": "Apache/2.4.1", "X-Powered-By": "PHP/8.1"})
    assert result.score == 0
