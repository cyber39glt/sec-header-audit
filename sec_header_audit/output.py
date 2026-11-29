"""Terminal table, JSON export and CSV export."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from typing import Sequence
from urllib.parse import urlsplit

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .scanner import ScanResult

GRADE_STYLES = {
    "A+": "bold bright_green",
    "A": "bold green",
    "B": "bold cyan",
    "C": "bold yellow",
    "D": "bold dark_orange",
    "F": "bold red",
}

CSV_COLUMNS = (
    "target", "domain", "url", "final_url", "status_code", "grade", "score",
    "present", "missing", "weak", "leaks", "error",
)


def clean(text: str) -> str:
    """Make text from a remote server safe to print.

    Control characters could otherwise send commands to the terminal.
    """
    return "".join(c if c.isprintable() else "?" for c in text)


def _present(result: ScanResult) -> list:
    """Headers the site covers, including weak ones."""
    names = []
    for finding in result.analysis.findings:
        if finding.value is not None and finding.status != "missing":
            names.append(finding.header)
        elif finding.status == "ok":  # protected through CSP instead
            names.append(f"{finding.header} (via CSP)")
    return names


def _with_note(finding) -> str:
    return f"{finding.header}: {finding.note}" if finding.note else finding.header


def _problems_cell(result: ScanResult) -> Text:
    cell = Text()
    lines = []
    for finding in result.analysis.findings:
        if finding.status == "missing":
            lines.append(("Missing  " + _with_note(finding), "red"))
        elif finding.status == "weak":
            lines.append(("Weak     " + _with_note(finding), "yellow"))
    for leak in result.analysis.leaks:
        lines.append((f"Leaks    {leak.header}: {leak.value}", "magenta"))
    if not lines:
        lines.append(("Nothing to fix", "green"))
    for index, (line, style) in enumerate(lines):
        cell.append(("\n" if index else "") + clean(line), style=style)
    return cell


def _domain_cell(result: ScanResult) -> Text:
    cell = Text(clean(result.domain), style="bold")
    if result.final_url:
        final_host = urlsplit(result.final_url).netloc
        if final_host != result.domain:
            cell.append(clean(f"\n-> {final_host}"), style="dim")
        if result.final_url.startswith("http://"):
            cell.append("\nplain HTTP", style="red")
    if result.status_code and result.status_code >= 400:
        cell.append(f"\nHTTP {result.status_code}", style="yellow")
    return cell


def build_table(results: Sequence[ScanResult]) -> Table:
    table = Table(title="Security Header Audit", show_lines=True)
    table.add_column("Domain", overflow="fold")
    table.add_column("Grade", justify="center", no_wrap=True)
    table.add_column("Present Headers", overflow="fold")
    table.add_column("Missing/Weak Headers", overflow="fold", ratio=1)

    for result in results:
        if result.analysis is None:
            table.add_row(
                _domain_cell(result),
                Text("ERR", style="bold red"),
                Text("-", style="dim"),
                Text(clean(result.error or "Unknown error"), style="red"),
            )
            continue
        grade = result.analysis.grade
        present = _present(result)
        table.add_row(
            _domain_cell(result),
            Text(grade, style=GRADE_STYLES[grade]),
            Text("\n".join(present) if present else "None",
                 style="green" if present else "dim"),
            _problems_cell(result),
        )
    return table


def print_table(results: Sequence[ScanResult], console: Console) -> None:
    console.print(build_table(results))


def to_dict(result: ScanResult) -> dict:
    data = {
        "target": result.target,
        "domain": result.domain,
        "url": result.url,
        "final_url": result.final_url,
        "status_code": result.status_code,
        "grade": None,
        "score": None,
        "headers": [],
        "leaks": [],
        "error": result.error,
    }
    if result.analysis:
        data["grade"] = result.analysis.grade
        data["score"] = result.analysis.score
        data["headers"] = [asdict(f) for f in result.analysis.findings]
        data["leaks"] = [asdict(l) for l in result.analysis.leaks]
    return data


def write_json(results: Sequence[ScanResult], path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"results": [to_dict(r) for r in results]}, handle, indent=2)
        handle.write("\n")


def _csv_safe(value):
    """Stop spreadsheet apps from running a cell as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _csv_row(result: ScanResult) -> dict:
    data = to_dict(result)
    row = {key: data.get(key) for key in CSV_COLUMNS}
    if result.analysis:
        findings = result.analysis.findings
        row["present"] = "; ".join(_present(result))
        row["missing"] = "; ".join(
            _with_note(f) for f in findings if f.status == "missing")
        row["weak"] = "; ".join(
            _with_note(f) for f in findings if f.status == "weak")
        row["leaks"] = "; ".join(
            f"{l.header}: {l.value}" for l in result.analysis.leaks)
    else:
        row["leaks"] = None
    return {key: _csv_safe(value) for key, value in row.items()}


def write_csv(results: Sequence[ScanResult], path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(_csv_row(r) for r in results)
