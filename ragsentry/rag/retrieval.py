"""Hybrid retrieval: BM25 and dense search, fused with Reciprocal Rank Fusion.

The two retrievers fail differently. BM25 finds exact identifiers ("LS-4012", "SEV-2") that
an embedding blurs; the embedding finds paraphrases ("leaver" for "offboarding") that share
no words. RRF combines them using ranks only:

    rrf(d) = sum over retrievers r of 1 / (k + rank_r(d))

Ranks are used instead of raw scores because BM25 scores and cosine similarities live on
different scales; adding them would need per-corpus tuning. k = 60 is the value from the
original RRF paper (Cormack et al., 2009) and damps the influence of any single list.
"""

from __future__ import annotations

from dataclasses import dataclass

from ragsentry.rag.bm25 import BM25Index
from ragsentry.rag.corpus import Chunk
from ragsentry.rag.dense import DenseIndex, Embedder, LsaEmbedder
from ragsentry.rag.text import tokenize

MODES = ("bm25", "dense", "hybrid")


@dataclass(frozen=True)
class Hit:
    chunk: Chunk
    score: float
    bm25_rank: int | None
    dense_rank: int | None


def reciprocal_rank_fusion(rankings: list[list[int]], k: int = 60) -> list[tuple[int, float]]:
    """Fuse ranked lists of item ids. Ranks start at 1. Ties break on the smaller id."""
    scores: dict[int, float] = {}
    for ranking in rankings:
        for rank, item in enumerate(ranking, start=1):
            scores[item] = scores.get(item, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))


class Retriever:
    def __init__(
        self,
        chunks: list[Chunk],
        mode: str = "hybrid",
        embedder: Embedder | None = None,
        candidates: int = 20,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"Unknown retrieval mode {mode!r}; use one of {MODES}")
        self.chunks = chunks
        self.mode = mode
        self.candidates = candidates
        texts = [c.indexed_text for c in chunks]
        self.bm25 = BM25Index([tokenize(t) for t in texts])
        self.embedder: Embedder = embedder if embedder is not None else LsaEmbedder()
        self.dense = DenseIndex(self.embedder, texts) if chunks else None

    def search(self, query: str, k: int) -> list[Hit]:
        if not self.chunks:
            return []
        bm25 = self.bm25.search(tokenize(query), self.candidates)
        assert self.dense is not None
        dense = self.dense.search(query, self.candidates)
        bm25_rank = {i: r for r, (i, _) in enumerate(bm25, start=1)}
        dense_rank = {i: r for r, (i, _) in enumerate(dense, start=1)}
        if self.mode == "bm25":
            ranked = bm25
        elif self.mode == "dense":
            ranked = dense
        else:
            ranked = reciprocal_rank_fusion([[i for i, _ in bm25], [i for i, _ in dense]])
        return [
            Hit(self.chunks[i], score, bm25_rank.get(i), dense_rank.get(i))
            for i, score in ranked[:k]
        ]
