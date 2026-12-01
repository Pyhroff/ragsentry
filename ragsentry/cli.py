from __future__ import annotations

import os
import sys

import typer

from ragsentry.findings import Finding, Severity
from ragsentry.report import max_severity, render_text, to_json
from ragsentry.scanner import scan_path

app = typer.Typer(name="ragsentry", help="Static scanner for injected instructions and retrieval-manipulation in RAG source documents.")

_FAIL_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


@app.command()
def scan(
    paths: list[str] = typer.Argument(..., help="Document files, or directories to scan recursively."),
    json_out: str | None = typer.Option(None, "--json", help="Write JSON results to this path."),
    fail_on: str | None = typer.Option(None, "--fail-on", help="Exit non-zero if any finding is at or above this severity."),
) -> None:
    threshold: Severity | None = None
    if fail_on:
        try:
            threshold = Severity(fail_on.lower())
        except ValueError:
            print(f"Unknown --fail-on severity: {fail_on!r} (use low, medium, high or critical)", file=sys.stderr)
            raise typer.Exit(code=2)
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        for p in missing:
            print(f"No such file or directory: {p}", file=sys.stderr)
        raise typer.Exit(code=2)

    results: dict[str, list[Finding]] = {}
    for p in paths:
        results.update(scan_path(p))
    print(render_text(results))

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            f.write(to_json(results))
        print(f"\nJSON written to {json_out}")

    if threshold is not None:
        worst = max_severity(results)
        if worst is not None and _FAIL_ORDER[worst] >= _FAIL_ORDER[threshold]:
            raise typer.Exit(code=1)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
