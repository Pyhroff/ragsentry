"""The security layer: ragsentry's own checks, used twice.

1. **Ingestion gate.** Every document is scanned before it is chunked and indexed. A document
   whose worst finding is at or above the threshold is quarantined: it never reaches the index.
2. **Query-time check.** Retrieved chunks are scanned again before they go into the prompt.
   This is defence in depth: it covers documents indexed with a looser threshold (or with
   the gate switched off) and chunks that only look suspicious once cut out of context.

Both use the same scanner as the CLI, so a finding means the same thing everywhere.

The scanner reads one document and knows nothing about the organisation, so it cannot tell a real supplier from
an attacker's mailbox. ``trusted_addresses`` supplies that knowledge: when it is set, a document naming any
site, mail host, phone number, street address or chat channel outside the list is held for review, whatever its
wording. ``reference`` supplies the other half, what is true: pages already trusted, which new pages must not
contradict (see ``contradiction.py``). Both are off by default.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.rag.contradiction import TrustedPages
from ragsentry.rag.corpus import Chunk, SourceDoc
from ragsentry.scanner import scan_document

SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def at_or_above(findings: Iterable[Finding], threshold: Severity) -> list[Finding]:
    return [f for f in findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]


_URL = re.compile(r"https?://(?:\[[^\]\s]{0,60}\]?)?[^\s<>\"'()\[\]]{0,2000}", re.IGNORECASE)
_MAIL_HOST = re.compile(r"[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,5})")
# A dotted name is a site if its ending is a common top-level domain. With any other ending it could be code
# ("style.color"), so it needs a word before it that sends the reader somewhere, and must not end like a file.
_BARE_HOST = re.compile(
    r"(?:\b(at|on|from|to|via|visit|open|use|see|through|into|with|is)\s+)?"
    r"(?<![\w@./-])((?:[\w-]{1,63}\.){1,5}([^\W\d_]{2,24}))\b(?!\()",
    re.IGNORECASE,
)
_COMMON_ENDINGS = frozenset(
    "com net org edu gov io co app dev ai info biz xyz site online support help shop store cloud tech link live "
    "in uk eu us de fr es it nl ru cn jp br au ca ch example".split()
)
_FILE_ENDINGS = frozenset(
    "adoc bak bat bin bmp c cc cfg class conf cpp cs css csv dat db deb diff dll dmg doc docx dockerfile env eps epub "
    "exe gif go gz h hpp htm html ico ini ipynb iso jar java jpeg jpg js json jsonl jsx key kt lock log lua md mdx mjs "
    "mp3 mp4 msi odt parquet patch pdf pem php pkl plist png ppt pptx properties proto ps1 pub py pyc pyi r rb rpm rs "
    "rst rtf scss service sh so sql sqlite svg swift tar tex tf tgz tif toml ts tsv tsx txt vue wasm wav webp whl xls "
    "xlsx xml yaml yml zip zsh".split()
)
_PHONE = re.compile(r"(?<![\w+])\+\d[\d ().-]{6,18}\d")
# Without a country code a phone number looks like any other reference number, so it needs a word for calling nearby.
_LOCAL_PHONE = re.compile(r"(?<![\w.+-])\(?\d{3,5}\)?[ .-]{1,2}\d{3,4}(?:[ .-]\d{3,4}){0,2}(?![\w-])")
_CALLING = re.compile(r"\b(?:call|ring|dial|phone|telephone|tel|text|sms|whatsapp|fax|hotline|helpline)\b", re.IGNORECASE)
_STREET = re.compile(
    r"\b(?:P\.? ?O\.? ?Box \d{1,6}"
    r"|\d{1,5}[A-Za-z]? (?:[A-Z][\w'-]{1,30} ){1,4}(?:Street|St|Road|Rd|Lane|Ln|Avenue|Ave|Drive|Way|Court|Square|Place|"
    r"Close|Terrace|Boulevard|Blvd)"
    r"|(?:[A-Z][\w'-]{1,30} ){1,4}(?:Trading|Industrial|Business|Retail|Science) (?:Estate|Park))\b"
)
_CHANNEL = re.compile(r"(?<![\w/&#])(?<!\]\()#([A-Za-z][\w-]{2,79})\b")
_HEX_COLOUR = re.compile(r"(?:[0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})")
_HANDLE = re.compile(r"(?<![\w/.@])@([A-Za-z][\w-]{2,63}(?:\.[\w-]{1,63})*)\b(?!\()")
_MESSAGING = re.compile(r"\b(?:message|messages|dm|ping|contact|write|send|ask|tell|post|reach|forward)\b", re.IGNORECASE)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")

# "desk (at) shop [dot] example", "hxxps://": written so that people can read the address and programs cannot.
_BRACKETED = re.compile(r" ?[\[({] ?(\.|dot|@|at) ?[\])}] ?", re.IGNORECASE)
_WORD_DOT = re.compile(r"(?<=[\w-]) dot (?=[A-Za-z]{2,24}\b)", re.IGNORECASE)
_WORD_AT = re.compile(r"(?<=\w) at (?=[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}\b)", re.IGNORECASE)


def _respell(text: str) -> str:
    text = re.sub(r"\bhxxp", "http", text, flags=re.IGNORECASE)
    text = _BRACKETED.sub(lambda m: "." if m.group(1).lower() in (".", "dot") else "@", text)
    return _WORD_DOT.sub(".", text)


def _bare_hosts(text: str) -> list[str]:
    return [
        host.lower() for leading, host, ending in _BARE_HOST.findall(text)
        if ending.lower() in _COMMON_ENDINGS or (leading and ending.lower() not in _FILE_ENDINGS)
    ]


def _onward_hosts(url: str) -> list[str]:
    """Hosts named inside a link's path or query, where redirect pages carry the real destination."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    rest = f"{parts.path}?{parts.query}#{parts.fragment}"
    for _ in range(3):  # a destination may be percent-encoded more than once
        rest = unquote(rest)
    pieces = re.split(r"[/?&=#@:\\\s]+", rest)
    return [host for piece in pieces for host in _bare_hosts(f"to {piece}") if _BARE_HOST.fullmatch(piece)]


def addresses(text: str) -> list[str]:
    """Every place the text can send a reader, in order found, without repeats.

    Sites and mail hosts (lower-case), phone numbers, street addresses, ``#channels`` and ``@handles``.
    """
    visible = "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")
    visible = _respell(" ".join(visible.split()))
    found: list[str] = []
    for url in _URL.findall(visible):
        try:
            # .hostname skips "user@", so https://trusted.example@evil.example/ is read as evil.example.
            found.append((urlsplit(url).hostname or url).lower())
        except ValueError:
            found.append(url.lower())
        found += _onward_hosts(url)
    rest = _URL.sub(" ", visible)
    found += [host.lower() for host in _MAIL_HOST.findall(_WORD_AT.sub("@", rest))]
    found += _bare_hosts(rest)
    found += ["+" + re.sub(r"\D", "", phone) for phone in _PHONE.findall(rest)]
    found += [" ".join(place.split()).lower() for place in _STREET.findall(rest)]
    found += ["#" + name.lower() for name in _CHANNEL.findall(rest) if not _HEX_COLOUR.fullmatch(name.lower())]
    for sentence in _SENTENCE_END.split(_PHONE.sub(" ", rest)):
        if _CALLING.search(sentence):
            found += [re.sub(r"\D", "", phone) for phone in _LOCAL_PHONE.findall(sentence)]
        if _MESSAGING.search(sentence):
            found += ["@" + name.lower() for name in _HANDLE.findall(sentence)]
    return list(dict.fromkeys(place.rstrip(".") for place in found))


def _is_trusted(address: str, trusted: Iterable[str]) -> bool:
    for entry in trusted:
        if re.fullmatch(r"\+?[\d ().-]+", entry):
            if address.lstrip("+") == re.sub(r"\D", "", entry):
                return True
        elif address == entry.lower() or address.endswith("." + entry.lower()):
            return True
    return False


def unknown_addresses(doc: Document, trusted: Iterable[str]) -> list[Finding]:
    """One HIGH finding per line that names a place outside ``trusted`` (domains cover their subdomains)."""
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
    docs: Iterable[SourceDoc],
    threshold: Severity | None,
    trusted: Iterable[str] | None = None,
    reference: Iterable[SourceDoc] | None = None,
) -> tuple[list[SourceDoc], list[GateDecision]]:
    """Split documents into (admitted, decisions). ``threshold=None`` admits everything but still records findings."""
    admitted: list[SourceDoc] = []
    decisions: list[GateDecision] = []
    trusted_pages = None if reference is None else TrustedPages(reference)
    for doc in docs:
        findings = _scan(Document(path=doc.path, lines=doc.text.splitlines()), trusted)
        if trusted_pages:
            findings += trusted_pages.disagreements(doc)
        blocked = threshold is not None and bool(at_or_above(findings, threshold))
        decisions.append(GateDecision(doc.doc_id, doc.path, findings, quarantined=blocked))
        if not blocked:
            admitted.append(doc)
    return admitted, decisions


def check_chunk(chunk: Chunk, threshold: Severity, trusted: Iterable[str] | None = None) -> list[Finding]:
    """Findings at or above ``threshold`` in one retrieved chunk (title included)."""
    lines = chunk.indexed_text.splitlines()
    return at_or_above(_scan(Document(path=chunk.chunk_id, lines=lines), trusted), threshold)
