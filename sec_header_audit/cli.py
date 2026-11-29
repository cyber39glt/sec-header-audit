"""Command line interface.

Exit codes:
  0    scan finished (and every target passed --fail-under, if used)
  1    --fail-under was used and a target scored lower or could not be scanned
  2    bad arguments, unreadable input file or unwritable report file
  130  stopped with Ctrl+C
"""

from __future__ import annotations

import argparse
import math
import sys
from typing import List, Optional

from rich.console import Console

from . import __author__, __version__
from .analyzer import GRADES, meets_minimum
from .banner import print_banner
from .output import print_table, write_csv, write_json
from .scanner import DEFAULT_THREADS, DEFAULT_TIMEOUT, scan_many

MAX_THREADS = 100


def _positive_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def _thread_count(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if not 1 <= value <= MAX_THREADS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_THREADS}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sec-header-audit",
        description="Check and grade the security headers of websites.",
        epilog=("example: sec-header-audit -f domains.txt --fail-under B\n\n"
                f"Built by {__author__}"),
        # Keeps the line breaks in the footer.
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-u", "--url", help="a single URL or domain to scan")
    source.add_argument("-f", "--file",
                        help="a .txt file with one domain or URL per line")
    parser.add_argument("--timeout", type=_positive_seconds,
                        default=DEFAULT_TIMEOUT, metavar="SECONDS",
                        help="how long to wait on each request (default: %(default)g)")
    parser.add_argument("--threads", type=_thread_count,
                        default=DEFAULT_THREADS, metavar="N",
                        help="how many sites to scan at once (default: %(default)s)")
    parser.add_argument("--json", metavar="FILE", help="save results as JSON")
    parser.add_argument("--csv", metavar="FILE", help="save results as CSV")
    parser.add_argument("--fail-under", type=str.upper, choices=GRADES,
                        metavar="GRADE",
                        help="exit with code 1 if any site is below this grade "
                             f"or cannot be scanned ({', '.join(GRADES)})")
    parser.add_argument("--silent", action="store_true",
                        help="hide the startup banner and progress spinner")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def read_targets(path: str) -> List[str]:
    """Read targets from a file. Skip blank lines, # comments and repeats."""
    # utf-8-sig also handles the byte order mark that Windows Notepad may add.
    with open(path, encoding="utf-8-sig") as handle:
        lines = (line.strip() for line in handle)
        return list(dict.fromkeys(
            line for line in lines if line and not line.startswith("#")))


def _wants_silence(argv: List[str]) -> bool:
    """Look for --silent early, before argparse can print or exit.

    argparse also accepts short forms such as --sil, so match those too.
    """
    return any(len(a) > 2 and "--silent".startswith(a) for a in argv)


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # The banner and spinner go to stderr, so stdout holds only results.
    status_console = Console(stderr=True, quiet=_wants_silence(argv))
    # Printed first so that it also shows with --help and argument errors.
    print_banner(status_console)

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.file:
        try:
            targets = read_targets(args.file)
        except OSError as exc:
            parser.error(f"cannot read {args.file}: {exc.strerror}")
        except UnicodeError:
            parser.error(f"cannot read {args.file}: save it as UTF-8 text")
        if not targets:
            parser.error(f"no targets found in {args.file}")
    else:
        if not args.url.strip():
            parser.error("--url cannot be empty")
        targets = [args.url]

    # Replace characters an old Windows console cannot show, instead of crashing.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    console = Console()

    try:
        with status_console.status("Scanning...") as status:
            done = 0

            def progress(_result) -> None:
                nonlocal done
                done += 1
                status.update(f"Scanning... {done}/{len(targets)}")

            results = scan_many(targets, args.timeout, args.threads, progress)
    except KeyboardInterrupt:
        status_console.print("Stopped.")
        return 130

    print_table(results, console)

    export_failed = False
    for path, writer in ((args.json, write_json), (args.csv, write_csv)):
        if not path:
            continue
        try:
            writer(results, path)
        except OSError as exc:
            export_failed = True
            print(f"error: cannot write {path}: {exc.strerror}", file=sys.stderr)
        else:
            print(f"Saved {path}", file=sys.stderr)
    if export_failed:
        return 2

    if args.fail_under:
        failed = [
            r for r in results
            if r.analysis is None
            or not meets_minimum(r.analysis.grade, args.fail_under)
        ]
        if failed:
            print(f"FAIL: {len(failed)} of {len(results)} target(s) are below "
                  f"grade {args.fail_under} or could not be scanned.",
                  file=sys.stderr)
            return 1
        print(f"PASS: all {len(results)} target(s) are grade "
              f"{args.fail_under} or better.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
