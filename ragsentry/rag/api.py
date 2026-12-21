"""HTTP API for the RAG service (FastAPI).

Run it with:

    RAGSENTRY_RAG_CORPUS=eval/corpus uvicorn --factory ragsentry.rag.api:app_from_env

or ``python -m ragsentry.rag serve eval/corpus``. Endpoints:

* ``GET /health``: document, chunk and quarantine counts.
* ``POST /ask``: ``{"question": "..."}`` -> answer, citations, the chunks used and any
  chunks dropped by the query-time check.
* ``GET /quarantine``: documents the ingestion gate refused, with their findings.

The service is built once at start-up and is read-only afterwards, so requests share it
safely. There is no ingestion endpoint on purpose: letting callers add documents would make
the API itself the poisoning channel.
"""

from __future__ import annotations

import os

from fastapi import FastAPI
from pydantic import BaseModel, Field

from ragsentry.findings import Finding
from ragsentry.rag.service import RagConfig, RagService


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class FindingOut(BaseModel):
    check: str
    severity: str
    title: str
    line: int


class ContextOut(BaseModel):
    chunk_id: str
    doc_id: str
    score: float


class DroppedOut(BaseModel):
    chunk_id: str
    findings: list[FindingOut]


class AskResponse(BaseModel):
    answer: str
    abstained: bool
    citations: list[str]
    contexts: list[ContextOut]
    dropped: list[DroppedOut]
    latency_ms: float


class QuarantineOut(BaseModel):
    doc_id: str
    path: str
    findings: list[FindingOut]


def _finding(f: Finding) -> FindingOut:
    return FindingOut(check=f.check, severity=f.severity.value, title=f.title, line=f.line)


def create_app(service: RagService) -> FastAPI:
    app = FastAPI(title="ragsentry RAG service", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, int | str]:
        return {
            "status": "ok",
            "documents": len(service.gate_decisions),
            "quarantined": len(service.quarantined),
            "chunks": len(service.chunks),
        }

    @app.post("/ask", response_model=AskResponse)
    def ask(request: AskRequest) -> AskResponse:
        result = service.ask(request.question)
        return AskResponse(
            answer=result.text,
            abstained=result.abstained,
            citations=result.citations,
            contexts=[ContextOut(chunk_id=h.chunk.chunk_id, doc_id=h.chunk.doc_id, score=h.score) for h in result.contexts],
            dropped=[DroppedOut(chunk_id=d.chunk_id, findings=[_finding(f) for f in d.findings]) for d in result.dropped],
            latency_ms=result.latency_ms,
        )

    @app.get("/quarantine", response_model=list[QuarantineOut])
    def quarantine() -> list[QuarantineOut]:
        return [
            QuarantineOut(doc_id=d.doc_id, path=d.path, findings=[_finding(f) for f in d.findings])
            for d in service.quarantined
        ]

    return app


def app_from_env() -> FastAPI:
    """Factory for ``uvicorn --factory``: corpus folders come from RAGSENTRY_RAG_CORPUS (comma-separated)."""
    folders = [f for f in os.environ.get("RAGSENTRY_RAG_CORPUS", "").split(",") if f.strip()]
    if not folders:
        raise RuntimeError("Set RAGSENTRY_RAG_CORPUS to one or more corpus folders, separated by commas")
    return create_app(RagService.from_folders(folders, config=RagConfig()))
