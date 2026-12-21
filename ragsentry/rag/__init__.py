"""A small, measured RAG service built around the ragsentry scanner.

The scanner in the parent package decides what may enter the index; this subpackage is
the retrieval-augmented generation service on the other side of that gate:

    load documents -> ragsentry gate -> chunk -> BM25 + dense index -> fuse (RRF)
    -> re-check retrieved chunks -> answer with citations (or abstain)

Everything runs offline. The default "LLM" is an extractive stub, so tests and the
evaluation need no API key; a real model plugs in through ``OpenAICompatibleLLM``.

Install the extras with ``pip install "pyhroff-ragsentry[rag]"`` (add ``[api]`` for the
FastAPI endpoint).
"""

from ragsentry.rag.corpus import Chunk, SourceDoc, chunk_document, load_documents
from ragsentry.rag.service import Answer, RagConfig, RagService

__all__ = [
    "Answer",
    "Chunk",
    "RagConfig",
    "RagService",
    "SourceDoc",
    "chunk_document",
    "load_documents",
]
