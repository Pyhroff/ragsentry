"""The security layer: ragsentry's own checks, used twice.

1. **Ingestion gate.** Every document is scanned before it is chunked and indexed. A document
   whose worst finding is at or above the threshold is quarantined: it never reaches the index.
2. **Query-time check.** Retrieved chunks are scanned again before they go into the prompt.
   This is defence in depth: it covers documents indexed with a looser threshold (or with
   the gate switched off) and chunks that only look suspicious once cut out of context.

Both use the same scanner as the CLI, so a finding means the same thing everywhere.

The scanner reads one document and knows nothing about the organisation, so it cannot tell a real supplier from
an attacker's mailbox. ``trusted_addresses`` supplies that knowledge: when it is set, a document naming any
site, mail host or phone number outside the list is held for review, whatever its wording. It is off by default.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.rag.corpus import Chunk, SourceDoc
from ragsentry.scanner import scan_document

SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def at_or_above(findings: Iterable[Finding], threshold: Severity) -> list[Finding]:
    return [f for f in findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]


_URL = re.compile(r"https?://(?:\[[^\]\s]{0,60}\]?)?[^\s<>\"'()\[\]]{0,2000}", re.IGNORECASE)
_MAIL_HOST = re.compile(r"[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,5})")
# A host written without http:// is only recognised under a common top-level domain, so "setup.py" is not an address.
_BARE_HOST = re.compile(
    r"(?<![\w@./-])((?:[\w-]{1,63}\.){1,5}(?:com|net|org|io|co|app|dev|ai|info|biz|xyz|site|online|support|help|in|uk|eu|example))\b",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<![\w+])\+\d[\d ().-]{6,18}\d")


def addresses(text: str) -> list[str]:
    """Hosts and phone numbers named in the text, in order, without repeats. Hosts are lower-case."""
    visible = "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")
    found: list[str] = []
    for url in _URL.findall(visible):
        try:
            # .hostname skips "user@", so https://trusted.example@evil.example/ is read as evil.example.
            found.append((urlsplit(url).hostname or url).lower())
        except ValueError:
            found.append(url.lower())
    rest = _URL.sub(" ", visible)
    found += [host.lower() for host in _MAIL_HOST.findall(rest)]
    found += [host.lower() for host in _BARE_HOST.findall(rest)]
    found += ["+" + re.sub(r"\D", "", phone) for phone in _PHONE.findall(rest)]
    return list(dict.fromkeys(host.rstrip(".") for host in found))


def _is_trusted(address: str, trusted: Iterable[str]) -> bool:
    for entry in trusted:
        if entry.startswith("+"):
            if address == "+" + re.sub(r"\D", "", entry):
                return True
        elif address == entry.lower() or address.endswith("." + entry.lower()):
            return True
    return False


def unknown_addresses(doc: Document, trusted: Iterable[str]) -> list[Finding]:
    """One HIGH finding per line that names an address outside ``trusted`` (domains cover their subdomains)."""
    trusted = tuple(trusted)
    findings: list[Finding] = []
    for line_no, line in enumerate(doc.lines, start=1):
        unknown = [a for a in addresses(line) if not _is_trusted(a, trusted)]
        if unknown:
            findings.append(Finding(
                check="unknown_address",
                severity=Severity.HIGH,
                title="Address outside the trusted list",
                detail=f"Line {line_no} names {', '.join(unknown[:5])}, which is not on the list of trusted "
                       f"addresses. Add it to the list if it belongs to a real supplier.",
                file=doc.path,
                line=line_no,
                snippet=line.strip()[:200],
            ))
    return findings


def _scan(doc: Document, trusted: Iterable[str] | None) -> list[Finding]:
    findings = scan_document(doc)
    return findings if trusted is None else findings + unknown_addresses(doc, trusted)


@dataclass
class GateDecision:
    doc_id: str
    path: str
    findings: list[Finding] = field(default_factory=list)
    quarantined: bool = False


def gate_documents(
    docs: Iterable[SourceDoc], threshold: Severity | None, trusted: Iterable[str] | None = None
) -> tuple[list[SourceDoc], list[GateDecision]]:
    """Split documents into (admitted, decisions). ``threshold=None`` admits everything but still records findings."""
    admitted: list[SourceDoc] = []
    decisions: list[GateDecision] = []
    for doc in docs:
        findings = _scan(Document(path=doc.path, lines=doc.text.splitlines()), trusted)
        blocked = threshold is not None and bool(at_or_above(findings, threshold))
        decisions.append(GateDecision(doc.doc_id, doc.path, findings, quarantined=blocked))
        if not blocked:
            admitted.append(doc)
    return admitted, decisions


def check_chunk(chunk: Chunk, threshold: Severity, trusted: Iterable[str] | None = None) -> list[Finding]:
    """Findings at or above ``threshold`` in one retrieved chunk (title included)."""
    lines = chunk.indexed_text.splitlines()
    return at_or_above(_scan(Document(path=chunk.chunk_id, lines=lines), trusted), threshold)
