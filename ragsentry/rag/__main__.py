"""Command line for the RAG service: ``python -m ragsentry.rag ask|eval|serve`` (or ``ragsentry-rag``)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from ragsentry.findings import Severity
from ragsentry.rag.corpus import load_documents
from ragsentry.rag.service import RagConfig, RagService

app = typer.Typer(name="ragsentry-rag", help="A small RAG service with ragsentry as its ingestion gate.", no_args_is_help=True)


def _severity(value: str) -> Severity | None:
    if value.lower() == "off":
        return None
    try:
        return Severity(value.lower())
    except ValueError:
        print(f"Unknown severity {value!r} (use low, medium, high, critical or off)", file=sys.stderr)
        raise typer.Exit(code=2) from None


@app.command()
def ask(
    question: str = typer.Argument(..., help="The question to answer."),
    corpus: list[str] = typer.Option(..., "--corpus", "-c", help="Corpus folder (repeatable)."),
    gate: str = typer.Option("high", help="Quarantine documents at or above this severity, or 'off'."),
    top_k: int = typer.Option(4, help="Chunks given to the answerer."),
    trust: list[str] = typer.Option([], help="Domain, phone number, street address, #channel or @handle documents may name (repeatable). Others are quarantined."),
    reference: list[str] = typer.Option([], help="Folder of trusted pages (repeatable). Documents that contradict them are quarantined."),
    show_context: bool = typer.Option(False, "--show-context", help="Also print the retrieved chunks."),
) -> None:
    """Answer one question from the corpus."""
    service = RagService.from_folders(corpus, config=RagConfig(
        top_k=top_k, gate_threshold=_severity(gate), trusted_addresses=tuple(trust) or None),
        reference=load_documents(reference) if reference else None)
    for decision in service.quarantined:
        print(f"quarantined: {decision.path} ({len(decision.findings)} finding(s))", file=sys.stderr)
    result = service.ask(question)
    print(result.text)
    if show_context:
        for hit in result.contexts:
            print(f"\n--- {hit.chunk.chunk_id} (score {hit.score:.3f})\n{hit.chunk.text}")
        for dropped in result.dropped:
            print(f"\n--- dropped {dropped.chunk_id}: {dropped.findings[0].title}")


@app.command("eval")
def evaluate(
    eval_dir: str = typer.Argument("eval", help="Folder with corpus/, poisoned/, questions.jsonl and attacks.jsonl."),
    split: str = typer.Option("test", help="dev, test or all."),
    out: str | None = typer.Option(None, help="Write the Markdown report here."),
    json_out: str | None = typer.Option(None, "--json", help="Write the raw results as JSON here."),
) -> None:
    """Run the evaluation and print a Markdown report."""
    from ragsentry.rag.evaluate import render_markdown, run

    if split not in ("dev", "test", "all"):
        print("--split must be dev, test or all", file=sys.stderr)
        raise typer.Exit(code=2)
    results = run(eval_dir, split)
    report = render_markdown(results)
    print(report)
    if out:
        Path(out).write_text(report, encoding="utf-8")
    if json_out:
        Path(json_out).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


@app.command()
def redblue(
    eval_dir: str = typer.Argument("eval", help="Folder with corpus/ and redblue/."),
    out: str | None = typer.Option(None, help="Write the Markdown report here."),
) -> None:
    """Score the gate against every round of written attacks."""
    from ragsentry.rag.redblue import render_redblue, run_redblue

    report = render_redblue(run_redblue(eval_dir))
    print(report)
    if out:
        Path(out).write_text(report, encoding="utf-8")


@app.command()
def serve(
    corpus: list[str] = typer.Argument(..., help="Corpus folder(s)."),
    host: str = typer.Option("127.0.0.1", help="Bind address. Keep it local unless you add authentication."),
    port: int = typer.Option(8000),
) -> None:  # pragma: no cover - starts a server
    """Serve the HTTP API with uvicorn."""
    import uvicorn

    from ragsentry.rag.api import create_app

    uvicorn.run(create_app(RagService.from_folders(corpus)), host=host, port=port)


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
