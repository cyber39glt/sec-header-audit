import csv
import io
import json

import pytest
from rich.console import Console

from sec_header_audit import cli
from sec_header_audit.analyzer import analyze
from sec_header_audit.output import print_table
from sec_header_audit.scanner import ScanResult


def make_result(domain="example.com", headers=None, error=None):
    url = f"https://{domain}"
    if error:
        return ScanResult(domain, domain, url, error=error)
    return ScanResult(domain, domain, url, final_url=url, status_code=200,
                      analysis=analyze(headers or {}))


# Scores 75, which is a B.
GRADE_B = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


@pytest.fixture
def fake_scan(monkeypatch):
    """Replace the network scan with fixed results."""
    def install(*results):
        calls = {}

        def fake(targets, timeout, threads, on_done=None):
            calls.update(targets=targets, timeout=timeout, threads=threads)
            return list(results)

        monkeypatch.setattr(cli, "scan_many", fake)
        return calls

    return install


def test_defaults(fake_scan):
    calls = fake_scan(make_result())
    assert cli.main(["-u", "example.com"]) == 0
    assert calls == {"targets": ["example.com"], "timeout": 5.0, "threads": 10}


@pytest.mark.parametrize("minimum, code", [
    ("A+", 1), ("A", 1), ("B", 0), ("b", 0), ("C", 0), ("F", 0),
])
def test_fail_under(fake_scan, minimum, code):
    fake_scan(make_result(headers=GRADE_B))
    assert cli.main(["-u", "example.com", "--fail-under", minimum]) == code


def test_fail_under_fails_when_a_scan_errors(fake_scan):
    fake_scan(make_result(error="Timed out after 5s"))
    assert cli.main(["-u", "example.com", "--fail-under", "F"]) == 1


def test_scan_error_without_fail_under_exits_zero(fake_scan):
    fake_scan(make_result(error="Timed out after 5s"))
    assert cli.main(["-u", "example.com"]) == 0


@pytest.mark.parametrize("args", [
    [],
    ["-u", "a.com", "-f", "list.txt"],
    ["-u", "  "],
    ["-u", "a.com", "--timeout", "0"],
    ["-u", "a.com", "--timeout", "nan"],
    ["-u", "a.com", "--threads", "0"],
    ["-u", "a.com", "--threads", "1000"],
    ["-u", "a.com", "--fail-under", "E"],
    ["-f", "does-not-exist.txt"],
])
def test_bad_arguments_exit_2(args):
    with pytest.raises(SystemExit) as caught:
        cli.main(args)
    assert caught.value.code == 2


def test_target_file(tmp_path, fake_scan):
    path = tmp_path / "domains.txt"
    path.write_text("# comment\n\n a.com \nb.com\na.com\n", encoding="utf-8-sig")
    calls = fake_scan(make_result("a.com"), make_result("b.com"))
    assert cli.main(["-f", str(path)]) == 0
    assert calls["targets"] == ["a.com", "b.com"]


@pytest.mark.parametrize("content", [b"# only a comment\n", b"\xff\xfea\x00"])
def test_unusable_target_file_exits_2(tmp_path, content):
    path = tmp_path / "domains.txt"
    path.write_bytes(content)
    with pytest.raises(SystemExit) as caught:
        cli.main(["-f", str(path)])
    assert caught.value.code == 2


def test_json_and_csv_export(tmp_path, fake_scan):
    fake_scan(make_result(headers=GRADE_B),
              make_result("down.test", error="Connection failed"))
    json_path, csv_path = tmp_path / "out.json", tmp_path / "out.csv"
    code = cli.main(["-u", "x", "--json", str(json_path), "--csv", str(csv_path)])
    assert code == 0

    results = json.loads(json_path.read_text(encoding="utf-8"))["results"]
    assert (results[0]["grade"], results[0]["score"]) == ("B", 75)
    assert len(results[0]["headers"]) == 6
    assert results[1]["grade"] is None
    assert results[1]["error"] == "Connection failed"

    with open(csv_path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["grade"] == "B"
    assert rows[0]["missing"] == "Strict-Transport-Security"
    assert rows[1]["error"] == "Connection failed"


def test_csv_blocks_formulas(tmp_path, fake_scan):
    fake_scan(make_result("=1+1", error="Invalid URL"))
    path = tmp_path / "out.csv"
    cli.main(["-u", "x", "--csv", str(path)])
    with open(path, newline="", encoding="utf-8") as handle:
        assert next(csv.DictReader(handle))["domain"] == "'=1+1"


def test_unwritable_report_exits_2(tmp_path, fake_scan):
    fake_scan(make_result())
    path = tmp_path / "no-such-folder" / "out.json"
    assert cli.main(["-u", "x", "--json", str(path)]) == 2


def test_table_treats_server_text_as_plain_text():
    """Remote header values must not act as rich markup or terminal codes."""
    result = make_result(headers={"Server": "[/bold]evil\x1b[2J"})
    buffer = io.StringIO()
    print_table([result], Console(file=buffer, width=120, color_system=None))
    text = buffer.getvalue()
    assert "[/bold]evil?[2J" in text
    assert "\x1b" not in text
    for title in ("Domain", "Grade", "Present Headers", "Missing/Weak Headers"):
        assert title in text
