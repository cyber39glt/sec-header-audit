"""Scanner tests. They use a local test server, so no internet is needed."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from sec_header_audit import scanner
from sec_header_audit.scanner import normalize_url, redact_url, scan_many, scan_target


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "test-server"  # no version number, so no score penalty

    def do_GET(self):
        if self.path == "/slow":
            time.sleep(1)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/")
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
        else:
            self.send_response(404 if self.path == "/missing" else 200)
            self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # the timeout test closes the connection early


@pytest.fixture(scope="module")
def base_url():
    server = QuietServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")


@pytest.mark.parametrize("raw, expected", [
    ("example.com", "https://example.com"),
    ("  example.com/path?q=1 ", "https://example.com/path?q=1"),
    ("example.com:8443", "https://example.com:8443"),
    ("//example.com", "https://example.com"),
    ("http://example.com", "http://example.com"),
    ("HTTPS://example.com", "https://example.com"),
])
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", "ftp://example.com", "https://", "exa mple.com",
    "example.com:99999", "http://[::1", "bad\x1bhost",
])
def test_normalize_url_rejects_bad_input(raw):
    with pytest.raises(ValueError):
        normalize_url(raw)


@pytest.mark.parametrize("raw, expected", [
    ("https://user:secret@example.com/a", "https://example.com/a"),
    ("user:secret@example.com", "example.com"),
    ("https://example.com/@name", "https://example.com/@name"),
])
def test_redact_url(raw, expected):
    assert redact_url(raw) == expected


def test_credentials_never_appear_in_results():
    result = scan_target("ftp://user:secret@example.com")
    assert "secret" not in repr(result)


def test_scan_reads_headers(base_url):
    result = scan_target(base_url)
    assert result.error is None
    assert result.status_code == 200
    assert result.analysis.score == 10


def test_scan_follows_redirects(base_url):
    result = scan_target(base_url + "/redirect")
    assert result.final_url == base_url + "/"
    assert result.analysis.score == 10


def test_scan_grades_error_pages(base_url):
    result = scan_target(base_url + "/missing")
    assert result.status_code == 404
    assert result.analysis is not None


def test_redirect_loop_is_reported(base_url):
    assert scan_target(base_url + "/loop").error == "Too many redirects"


def test_timeout_is_reported(base_url):
    result = scan_target(base_url + "/slow", timeout=0.2)
    assert result.analysis is None
    assert result.error == "Timed out after 0.2s"


@pytest.mark.parametrize("exc, message", [
    (requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"),
     "SSL error: certificate could not be verified"),
    (requests.exceptions.SSLError("handshake"),
     "SSL error: secure connection failed"),
    (requests.exceptions.ConnectTimeout(), "Timed out after 5s"),
    (requests.exceptions.ConnectionError(),
     "Connection failed (check the domain name and network)"),
    (UnicodeError("bad label"), "Request failed (UnicodeError)"),
])
def test_errors_are_handled(monkeypatch, exc, message):
    def fail(*args, **kwargs):
        raise exc

    monkeypatch.setattr(scanner.requests, "get", fail)
    result = scan_target("example.com")
    assert result.error == message
    assert result.analysis is None


def test_scan_many_keeps_input_order(base_url):
    targets = [base_url + "/slow", "ftp://bad", base_url]
    done = []
    results = scan_many(targets, timeout=5, threads=3, on_done=done.append)
    assert [r.target for r in results] == targets
    assert len(done) == 3


def test_scan_many_runs_concurrently(base_url):
    started = time.monotonic()
    results = scan_many([base_url + "/slow"] * 5, threads=5)
    assert all(r.error is None for r in results)
    assert time.monotonic() - started < 3  # 5s or more if run one by one


def test_scan_many_with_no_targets():
    assert scan_many([]) == []
