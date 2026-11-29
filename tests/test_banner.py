import io

import pytest
from rich.console import Console

from sec_header_audit import __version__, cli
from sec_header_audit.banner import (STACKED_LOGO, WIDE_LOGO, build_banner,
                                     print_banner)
from sec_header_audit.scanner import ScanResult

CREDIT = "Built by @Cyber39glt"


def render(width):
    buffer = io.StringIO()
    print_banner(Console(file=buffer, width=width, color_system=None))
    return buffer.getvalue()


@pytest.mark.parametrize("width, logo", [
    (200, WIDE_LOGO), (93, WIDE_LOGO), (92, STACKED_LOGO),
    (80, STACKED_LOGO), (57, STACKED_LOGO),
])
def test_logo_fits_the_terminal_without_wrapping(width, logo):
    lines = render(width).split("\n")
    assert max(map(len, lines)) <= width
    assert lines[:len(logo) - 1] == logo[:-1]
    # The version sits next to the last line of the art.
    assert lines[len(logo) - 1] == f"{logo[-1]}  v{__version__}"


def test_narrow_terminal_gets_a_plain_banner():
    text = render(40)
    assert f"sec-header-audit  v{__version__}" in text
    assert CREDIT in text


@pytest.mark.parametrize("width, logo", [(120, WIDE_LOGO), (80, STACKED_LOGO)])
def test_credit_is_centred_under_the_logo(width, logo):
    line = next(l for l in render(width).split("\n") if CREDIT in l)
    left = len(line) - len(line.lstrip())
    right = max(map(len, logo)) - len(line.rstrip())
    assert abs(left - right) <= 1


def test_banner_is_plain_ascii():
    """Old Windows consoles must be able to print it."""
    assert build_banner(200).plain.isascii()
    assert build_banner(80).plain.isascii()


def test_banner_colours():
    banner = build_banner(120)
    styles = {banner.plain[s.start:s.end]: str(s.style) for s in banner.spans}
    assert styles[f"  v{__version__}"] == "bold bright_magenta"
    assert styles["Built by "] == "bold cyan"
    assert styles["@Cyber39glt"] == "bold magenta"


@pytest.fixture
def fake_scan(monkeypatch):
    def fake(targets, timeout, threads, on_done=None):
        result = ScanResult("a.com", "a.com", "https://a.com", error="Offline")
        if on_done:
            on_done(result)
        return [result]

    monkeypatch.setattr(cli, "scan_many", fake)


def test_banner_goes_to_stderr_only(fake_scan, capsys):
    assert cli.main(["-u", "a.com"]) == 0
    out, err = capsys.readouterr()
    assert CREDIT in err
    assert CREDIT not in out
    assert "Security Header Audit" in out


@pytest.mark.parametrize("flag", ["--silent", "--sil"])
def test_silent_hides_banner_but_not_results(fake_scan, capsys, flag):
    assert cli.main(["-u", "a.com", flag]) == 0
    out, err = capsys.readouterr()
    assert err == ""
    assert CREDIT not in out
    assert "Security Header Audit" in out


def test_silent_keeps_ci_messages(fake_scan, capsys):
    assert cli.main(["-u", "a.com", "--silent", "--fail-under", "B"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL:")


@pytest.mark.parametrize("args", [["--help"], ["--version"], []])
def test_banner_shows_even_when_argparse_exits(capsys, args):
    with pytest.raises(SystemExit):
        cli.main(args)
    assert CREDIT in capsys.readouterr().err


def test_version_output_stays_clean(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert capsys.readouterr().out == f"sec-header-audit {__version__}\n"


def test_help_footer_has_author(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help", "--silent"])
    out, err = capsys.readouterr()
    assert out.rstrip().endswith(CREDIT)
    assert err == ""
