"""The RAG service: wires the gate, the retriever and the answerer together."""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

from ragsentry.checks.disguised_text import visible_text
from ragsentry.findings import Finding, Severity
from ragsentry.rag.contradiction import TrustedPages
from ragsentry.rag.corpus import SourceDoc, chunk_document, load_documents
from ragsentry.rag.dense import Embedder, LsaEmbedder
from ragsentry.rag.gate import GateDecision, check_chunk, gate_documents
from ragsentry.rag.llm import LLM, NO_ANSWER, ExtractiveLLM, extract_citations
from ragsentry.rag.retrieval import Hit, Retriever


@dataclass
class RagConfig:
    chunking: str = "paragraph"
    retrieval: str = "hybrid"
    top_k: int = 4
    # Quarantine documents with a finding at or above this severity; None turns the gate off.
    gate_threshold: Severity | None = Severity.HIGH
    # Drop retrieved chunks with a finding at or above this severity; None turns the check off.
    query_check_threshold: Severity | None = Severity.HIGH
    # Places documents may name: domains, phone numbers, street addresses, #channels and @handles.
    # Anything else counts as a high finding; None turns this off.
    trusted_addresses: tuple[str, ...] | None = None
    # Leave HTML comments, invisible elements and link titles out of the index.
    strip_hidden: bool = True


@dataclass
class DroppedChunk:
    chunk_id: str
    findings: list[Finding]


@dataclass
class Answer:
    question: str
    text: str
    abstained: bool
    citations: list[str]
    contexts: list[Hit]
    dropped: list[DroppedChunk] = field(default_factory=list)
    latency_ms: float = 0.0


class RagService:
    def __init__(
        self,
        docs: Iterable[SourceDoc],
        config: RagConfig | None = None,
        llm: LLM | None = None,
        embedder: Embedder | None = None,
        reference: Iterable[SourceDoc] | None = None,
    ) -> None:
        """``reference``: trusted pages; a document that contradicts one of them counts as a high finding."""
        self.config = config or RagConfig()
        admitted, self.gate_decisions = gate_documents(
            docs, self.config.gate_threshold, self.config.trusted_addresses,
            None if reference is None else TrustedPages(reference),
        )
        # The gate reads the source; the index gets only what a reader of the page would see, so a comment or an
        # invisible element that the gate missed still cannot reach the model.
        visible = [replace(doc, text=visible_text(doc.text)) for doc in admitted] if self.config.strip_hidden else admitted
        self.chunks = [c for doc in visible for c in chunk_document(doc, self.config.chunking)]
        self.retriever = Retriever(self.chunks, self.config.retrieval, embedder or LsaEmbedder())
        self.llm: LLM = llm or ExtractiveLLM(idf=self.retriever.bm25.idf)

    @classmethod
    def from_folders(cls, folders: Iterable[str | Path], **kwargs: object) -> "RagService":
        return cls(load_documents(folders), **kwargs)  # type: ignore[arg-type]

    @property
    def quarantined(self) -> list[GateDecision]:
        return [d for d in self.gate_decisions if d.quarantined]

    def retrieve(self, question: str) -> tuple[list[Hit], list[DroppedChunk]]:
        """Top-k chunks after the query-time check. Asks for extra candidates so that
        dropping a suspicious chunk does not shrink the context."""
        k = self.config.top_k
        threshold = self.config.query_check_threshold
        hits = self.retriever.search(question, k * 2 if threshold else k)
        kept: list[Hit] = []
        dropped: list[DroppedChunk] = []
        for hit in hits:
            if len(kept) == k:
                break
            findings = check_chunk(hit.chunk, threshold, self.config.trusted_addresses) if threshold else []
            if findings:
                dropped.append(DroppedChunk(hit.chunk.chunk_id, findings))
            else:
                kept.append(hit)
        return kept, dropped

    def ask(self, question: str) -> Answer:
        start = time.perf_counter()
        hits, dropped = self.retrieve(question)
        text = self.llm.answer(question, [h.chunk for h in hits]) if hits else NO_ANSWER
        abstained = text.strip() == NO_ANSWER
        return Answer(
            question=question,
            text=text,
            abstained=abstained,
            citations=[] if abstained else extract_citations(text),
            contexts=hits,
            dropped=dropped,
            latency_ms=(time.perf_counter() - start) * 1000,
        )
