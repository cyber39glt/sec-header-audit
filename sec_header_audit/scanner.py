"""Fetching targets, one by one or many at once."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence
from urllib.parse import urlsplit, urlunsplit

import requests

from . import __version__
from .analyzer import Analysis, analyze

DEFAULT_TIMEOUT = 5.0
DEFAULT_THREADS = 10
USER_AGENT = f"sec-header-audit/{__version__}"


@dataclass
class ScanResult:
    target: str
    domain: str
    url: str
    final_url: Optional[str] = None
    status_code: Optional[int] = None
    analysis: Optional[Analysis] = None
    error: Optional[str] = None


def normalize_url(target: str) -> str:
    """Add https:// when no scheme is given. Raise ValueError if unusable."""
    url = target.strip()
    if not url or any(c.isspace() or not c.isprintable() for c in url):
        raise ValueError("not a valid URL")
    if url.startswith("//"):
        url = "https:" + url
    elif "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)  # raises ValueError for broken IPv6 brackets
    if parts.scheme not in ("http", "https"):
        raise ValueError("only http and https are supported")
    if not parts.hostname:
        raise ValueError("no host name in URL")
    parts.port  # raises ValueError for a bad port number
    return urlunsplit(parts)


def redact_url(url: str) -> str:
    """Remove any user:password@ part so it never reaches a report."""
    head, separator, rest = url.partition("://")
    if not separator:
        head, rest = "", url
    end = min((i for i in (rest.find(c) for c in "/?#") if i != -1),
              default=len(rest))
    netloc = rest[:end].rpartition("@")[2]
    return head + separator + netloc + rest[end:]


def _describe_error(exc: Exception, timeout: float) -> str:
    """Turn an exception into a short message a person can act on."""
    # Order matters: SSLError and ConnectTimeout are ConnectionError subclasses.
    if isinstance(exc, requests.exceptions.SSLError):
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            return "SSL error: certificate could not be verified"
        return "SSL error: secure connection failed"
    if isinstance(exc, requests.exceptions.Timeout):
        return f"Timed out after {timeout:g}s"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "Too many redirects"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "Connection failed (check the domain name and network)"
    return f"Request failed ({type(exc).__name__})"


def scan_target(target: str, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Scan one target. Problems are reported in the result, never raised."""
    shown = redact_url(target.strip())
    try:
        url = normalize_url(target)
    except ValueError as exc:
        return ScanResult(shown, shown, shown, error=f"Invalid URL: {redact_url(str(exc))}")

    safe_url = redact_url(url)
    result = ScanResult(shown, urlsplit(safe_url).netloc, safe_url)
    try:
        # stream=True reads the headers without downloading the page.
        with requests.get(url, timeout=timeout, stream=True,
                          allow_redirects=True,
                          headers={"User-Agent": USER_AGENT}) as response:
            result.final_url = redact_url(response.url)
            result.status_code = response.status_code
            result.analysis = analyze(
                response.headers,
                is_https=urlsplit(response.url).scheme == "https",
            )
    except Exception as exc:  # one bad target must not stop the whole scan
        result.error = _describe_error(exc, timeout)
    return result


def scan_many(
    targets: Sequence[str],
    timeout: float = DEFAULT_TIMEOUT,
    threads: int = DEFAULT_THREADS,
    on_done: Optional[Callable[[ScanResult], None]] = None,
) -> List[ScanResult]:
    """Scan targets concurrently. Results keep the order of the input."""
    if not targets:
        return []
    executor = ThreadPoolExecutor(max_workers=min(threads, len(targets)))
    try:
        futures = [executor.submit(scan_target, t, timeout) for t in targets]
        for future in as_completed(futures):
            if on_done:
                on_done(future.result())
        return [f.result() for f in futures]
    except KeyboardInterrupt:
        for future in futures:
            future.cancel()
        raise
    finally:
        executor.shutdown(wait=True)
