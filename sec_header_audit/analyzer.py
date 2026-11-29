"""Header checks and grading. No network code lives here.

Each check returns a Finding with a status ("ok", "weak" or "missing") and the
number of points it earned. The points add up to 100. Headers that reveal
software details take points away.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Mapping, Optional

GRADES = ("A+", "A", "B", "C", "D", "F")  # best to worst

WEIGHTS = {
    "Content-Security-Policy": 30,
    "Strict-Transport-Security": 25,
    "X-Frame-Options": 15,
    "X-Content-Type-Options": 10,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
}

# Lowest score needed for each grade. Anything below the last one is an F.
THRESHOLDS = (("A+", 100), ("A", 90), ("B", 75), ("C", 60), ("D", 40))

LEAK_PENALTY = 5
MIN_HSTS_MAX_AGE = 15_552_000  # 180 days


@dataclass
class Finding:
    header: str
    status: str  # "ok", "weak" or "missing"
    points: int
    note: str = ""
    value: Optional[str] = None


@dataclass
class Leak:
    header: str
    value: str
    penalty: int


@dataclass
class Analysis:
    grade: str
    score: int
    findings: List[Finding]
    leaks: List[Leak]


def _result(header: str, status: str, value: Optional[str], note: str = "",
            points: Optional[int] = None) -> Finding:
    """Build a Finding. By default "weak" earns half of the points."""
    if points is None:
        full = WEIGHTS[header]
        points = {"ok": full, "weak": full // 2, "missing": 0}[status]
    return Finding(header, status, points, note, value)


# --- Content-Security-Policy -------------------------------------------------

_ALL_CSP_ISSUES = (
    "scripts are not restricted",
    "allows 'unsafe-inline' scripts",
    "allows 'unsafe-eval'",
    "allows scripts from overly broad sources",
)


def parse_csp(value: str) -> List[dict]:
    """Split a CSP header into policies of {directive: [sources]}.

    Several CSP headers arrive joined by commas. Inside one policy, the first
    copy of a directive wins.
    """
    policies = []
    for raw_policy in value.split(","):
        directives: dict = {}
        for part in raw_policy.split(";"):
            tokens = part.split()
            if tokens:
                directives.setdefault(tokens[0].lower(),
                                      [t.lower() for t in tokens[1:]])
        if directives:
            policies.append(directives)
    return policies


def _script_issues(policy: dict) -> set:
    """Return the script-related weaknesses of a single policy."""
    base = policy.get("script-src", policy.get("default-src"))
    elem = policy.get("script-src-elem", base)
    attr = policy.get("script-src-attr", base)
    unrestricted, inline, unsafe_eval, broad = _ALL_CSP_ISSUES

    # A policy that leaves scripts open does nothing to stop any of the issues.
    if base is None and (elem is None or attr is None):
        return set(_ALL_CSP_ISSUES)

    issues = set()
    for sources in (elem, attr):
        if sources is None:
            issues.add(unrestricted)
            continue
        strict_dynamic = "'strict-dynamic'" in sources
        has_nonce_or_hash = any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
            for s in sources
        )
        # Browsers ignore 'unsafe-inline' when a nonce, hash or
        # 'strict-dynamic' is present.
        if "'unsafe-inline'" in sources and not (has_nonce_or_hash or strict_dynamic):
            issues.add(inline)
        # 'strict-dynamic' also makes browsers ignore host and scheme sources.
        if not strict_dynamic and {"*", "http:", "https:", "data:"} & set(sources):
            issues.add(broad)
    if base is not None and "'unsafe-eval'" in base:
        issues.add(unsafe_eval)
    return issues


def check_csp(headers: Mapping[str, str]) -> Finding:
    name = "Content-Security-Policy"
    value = headers.get(name.lower())
    if value is None:
        note = ""
        if "content-security-policy-report-only" in headers:
            note = "report-only mode does not block anything"
        return _result(name, "missing", None, note)

    policies = parse_csp(value)
    if not policies:
        return _result(name, "weak", value, "empty policy", points=0)

    # Browsers enforce every policy, so a weakness only counts if no policy
    # protects against it.
    issues = set.intersection(*(_script_issues(p) for p in policies))
    if not issues:
        return _result(name, "ok", value)
    if _ALL_CSP_ISSUES[0] in issues:
        return _result(name, "weak", value, _ALL_CSP_ISSUES[0])
    note = "; ".join(i for i in _ALL_CSP_ISSUES if i in issues)
    return _result(name, "weak", value, note)


# --- Other headers -----------------------------------------------------------

def check_hsts(headers: Mapping[str, str], is_https: bool) -> Finding:
    name = "Strict-Transport-Security"
    value = headers.get(name.lower())
    if not is_https:
        note = "ignored by browsers over plain HTTP" if value is not None else ""
        return _result(name, "missing", value, note)
    if value is None:
        return _result(name, "missing", None)

    # Only the first header counts if the server sends several (RFC 6797).
    first = value.split(",")[0]
    max_age = None
    for part in first.split(";"):
        key, _, raw = part.partition("=")
        if key.strip().lower() == "max-age":
            raw = raw.strip().strip('"')
            if re.fullmatch(r"[0-9]+", raw):
                max_age = int(raw)
            break
    if max_age is None:
        return _result(name, "weak", value, "no valid max-age", points=0)
    if max_age == 0:
        return _result(name, "weak", value, "max-age=0 turns HSTS off", points=0)
    if max_age < MIN_HSTS_MAX_AGE:
        return _result(name, "weak", value, "max-age is under 180 days")
    return _result(name, "ok", value)


def _csp_limits_framing(headers: Mapping[str, str]) -> bool:
    value = headers.get("content-security-policy")
    if value is None:
        return False
    open_sources = {"*", "http:", "https:"}
    return any(
        "frame-ancestors" in p and not open_sources & set(p["frame-ancestors"])
        for p in parse_csp(value)
    )


def check_frame_options(headers: Mapping[str, str]) -> Finding:
    name = "X-Frame-Options"
    value = headers.get(name.lower())
    # CSP frame-ancestors replaces X-Frame-Options in modern browsers.
    if _csp_limits_framing(headers):
        note = "" if value is not None else "covered by CSP frame-ancestors"
        return _result(name, "ok", value, note)
    if value is None:
        return _result(name, "missing", None)
    values = {v.strip().upper() for v in value.split(",")}
    if values in ({"DENY"}, {"SAMEORIGIN"}):
        return _result(name, "ok", value)
    return _result(name, "weak", value, "use DENY or SAMEORIGIN", points=0)


def check_content_type_options(headers: Mapping[str, str]) -> Finding:
    name = "X-Content-Type-Options"
    value = headers.get(name.lower())
    if value is None:
        return _result(name, "missing", None)
    if value.split(",")[0].strip().lower() == "nosniff":
        return _result(name, "ok", value)
    return _result(name, "weak", value, "value must be nosniff", points=0)


_STRONG_REFERRER = {
    "no-referrer", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin",
}
_WEAK_REFERRER = {
    "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "unsafe-url",
}


def check_referrer_policy(headers: Mapping[str, str]) -> Finding:
    name = "Referrer-Policy"
    value = headers.get(name.lower())
    if value is None:
        return _result(name, "missing", None)
    # Browsers use the last value in the list that they understand.
    known = [
        token for token in (t.strip().lower() for t in value.split(","))
        if token in _STRONG_REFERRER | _WEAK_REFERRER
    ]
    if not known:
        return _result(name, "weak", value, "no recognised policy", points=0)
    policy = known[-1]
    if policy in _STRONG_REFERRER:
        return _result(name, "ok", value)
    points = 0 if policy == "unsafe-url" else None
    return _result(name, "weak", value, f"'{policy}' shares too much", points=points)


_SENSITIVE_FEATURES = {"camera", "microphone", "geolocation", "payment", "usb"}
# A list item looks like: feature=(...), feature=* or feature=self
_PERMISSION_ITEM = re.compile(
    r"\s*([a-z0-9-]+)\s*=\s*(\([^()]*\)|\*|self)\s*(?:;[^,]*)?"
)


def check_permissions_policy(headers: Mapping[str, str]) -> Finding:
    name = "Permissions-Policy"
    value = headers.get(name.lower())
    if value is None:
        return _result(name, "missing", None)
    matches = [_PERMISSION_ITEM.fullmatch(item) for item in value.split(",")]
    if not all(matches):
        # One syntax error makes the browser drop the whole header.
        return _result(name, "weak", value, "invalid syntax", points=0)
    wide_open = sorted(
        m.group(1) for m in matches
        if m.group(1) in _SENSITIVE_FEATURES and "*" in m.group(2)
    )
    if wide_open:
        return _result(name, "weak", value,
                       "open to every site: " + ", ".join(wide_open))
    return _result(name, "ok", value)


def find_leaks(headers: Mapping[str, str]) -> List[Leak]:
    """Flag headers that tell attackers what software the server runs."""
    leaks = []
    server = headers.get("server")
    if server:
        # A bare product name is only flagged. A version number costs points.
        has_version = re.search(r"\d+\.\d+|/\s*\d", server)
        leaks.append(Leak("Server", server, LEAK_PENALTY if has_version else 0))
    powered_by = headers.get("x-powered-by")
    if powered_by:
        leaks.append(Leak("X-Powered-By", powered_by, LEAK_PENALTY))
    return leaks


# --- Grading -----------------------------------------------------------------

def grade_for(score: int) -> str:
    for grade, minimum in THRESHOLDS:
        if score >= minimum:
            return grade
    return "F"


def meets_minimum(grade: str, minimum: str) -> bool:
    return GRADES.index(grade) <= GRADES.index(minimum)


def analyze(headers: Mapping[str, str], is_https: bool = True) -> Analysis:
    """Check all headers and return the grade. Header names ignore case."""
    lowered = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    findings = [
        check_hsts(lowered, is_https),
        check_csp(lowered),
        check_frame_options(lowered),
        check_content_type_options(lowered),
        check_referrer_policy(lowered),
        check_permissions_policy(lowered),
    ]
    leaks = find_leaks(lowered)
    score = max(0, sum(f.points for f in findings) - sum(l.penalty for l in leaks))
    grade = grade_for(score)
    # A page served without encryption can never do better than D.
    if not is_https and GRADES.index(grade) < GRADES.index("D"):
        grade = "D"
    return Analysis(grade, score, findings, leaks)
