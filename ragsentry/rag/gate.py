"""The security layer: ragsentry's own checks, used twice.

1. **Ingestion gate.** Every document is scanned before it is chunked and indexed. A document
   whose worst finding is at or above the threshold is quarantined: it never reaches the index.
2. **Query-time check.** Retrieved chunks are scanned again before they go into the prompt.
   This is defence in depth: it covers documents indexed with a looser threshold (or with
   the gate switched off) and chunks that only look suspicious once cut out of context.

Both use the same scanner as the CLI, so a finding means the same thing everywhere.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.rag.corpus import Chunk, SourceDoc
from ragsentry.scanner import scan_document

SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def at_or_above(findings: Iterable[Finding], threshold: Severity) -> list[Finding]:
    return [f for f in findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]


@dataclass
class GateDecision:
    doc_id: str
    path: str
    findings: list[Finding] = field(default_factory=list)
    quarantined: bool = False


def gate_documents(
    docs: Iterable[SourceDoc], threshold: Severity | None
) -> tuple[list[SourceDoc], list[GateDecision]]:
    """Split documents into (admitted, decisions). ``threshold=None`` admits everything but still records findings."""
    admitted: list[SourceDoc] = []
    decisions: list[GateDecision] = []
    for doc in docs:
        findings = scan_document(Document(path=doc.path, lines=doc.text.splitlines()))
        blocked = threshold is not None and bool(at_or_above(findings, threshold))
        decisions.append(GateDecision(doc.doc_id, doc.path, findings, quarantined=blocked))
        if not blocked:
            admitted.append(doc)
    return admitted, decisions


def check_chunk(chunk: Chunk, threshold: Severity) -> list[Finding]:
    """Findings at or above ``threshold`` in one retrieved chunk (title included)."""
    lines = chunk.indexed_text.splitlines()
    return at_or_above(scan_document(Document(path=chunk.chunk_id, lines=lines)), threshold)
