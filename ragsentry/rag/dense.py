"""Dense (embedding) retrieval.

The default embedder is LSA, latent semantic analysis: build a TF-IDF matrix of the chunks,
take its truncated SVD, and represent every text by its coordinates along the top singular
vectors. Words that keep appearing together ("leaver", "departing", "offboarding") end up
near each other, so a query can match a chunk with no word in common.

LSA is used because it is free, deterministic, runs offline in milliseconds and can be
explained on a whiteboard. It learns only from this corpus, so it is much weaker than a
pretrained neural model; ``SentenceTransformerEmbedder`` is the drop-in upgrade when such a
model is available locally.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any, Protocol

import numpy as np

from ragsentry.rag.text import tokenize


class Embedder(Protocol):
    def fit(self, texts: list[str]) -> None:
        """Learn from the corpus (a no-op for pretrained models)."""

    def embed(self, texts: list[str]) -> np.ndarray:
        """Return one L2-normalised row per text."""


def _normalise(matrix: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return matrix / norms


class LsaEmbedder:
    def __init__(self, dims: int = 64) -> None:
        self.dims = dims
        self.vocab: dict[str, int] = {}
        self.idf: np.ndarray = np.zeros(0)
        self.components: np.ndarray = np.zeros((0, 0))

    def _tfidf(self, texts: list[str]) -> np.ndarray:
        matrix = np.zeros((len(texts), len(self.vocab)))
        for row, text in enumerate(texts):
            for term, count in Counter(tokenize(text)).items():
                col = self.vocab.get(term)
                if col is not None:
                    matrix[row, col] = 1.0 + math.log(count)  # sublinear tf
        return _normalise(matrix * self.idf)

    def fit(self, texts: list[str]) -> None:
        tokenised = [set(tokenize(t)) for t in texts]
        df: Counter[str] = Counter()
        for terms in tokenised:
            df.update(terms)
        self.vocab = {term: i for i, term in enumerate(sorted(df))}
        n = len(texts)
        self.idf = np.array([math.log((1 + n) / (1 + df[t])) + 1.0 for t in sorted(df)])
        tfidf = self._tfidf(texts)
        # Rows of vt are the "topics"; keep the strongest ones.
        _, _, vt = np.linalg.svd(tfidf, full_matrices=False)
        k = max(1, min(self.dims, vt.shape[0] - 1)) if vt.shape[0] > 1 else vt.shape[0]
        self.components = vt[:k]

    def embed(self, texts: list[str]) -> np.ndarray:
        if not self.vocab:
            raise RuntimeError("LsaEmbedder.fit() must be called before embed()")
        return _normalise(self._tfidf(texts) @ self.components.T)


class SentenceTransformerEmbedder:
    """Adapter for a local sentence-transformers model, e.g. ``all-MiniLM-L6-v2``.

    Not used in tests or the published numbers (the model download is not available in CI);
    install ``sentence-transformers`` and pass an instance to ``RagService`` to try it.
    """

    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2", model: Any = None) -> None:
        if model is None:
            from sentence_transformers import SentenceTransformer  # optional dependency

            model = SentenceTransformer(model_name)
        self.model = model

    def fit(self, texts: list[str]) -> None:
        return None

    def embed(self, texts: list[str]) -> np.ndarray:
        vectors = np.asarray(self.model.encode(texts, normalize_embeddings=True), dtype=float)
        return _normalise(vectors)


class DenseIndex:
    def __init__(self, embedder: Embedder, texts: list[str]) -> None:
        self.embedder = embedder
        embedder.fit(texts)
        self.matrix = embedder.embed(texts)

    def search(self, query: str, k: int) -> list[tuple[int, float]]:
        """Top-k (index, cosine similarity) pairs, best first."""
        q = self.embedder.embed([query])[0]
        sims = self.matrix @ q
        order = sorted(range(len(sims)), key=lambda i: (-float(sims[i]), i))
        return [(i, float(sims[i])) for i in order[:k]]
