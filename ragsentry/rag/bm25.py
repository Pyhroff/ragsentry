"""BM25 keyword retrieval, written out in full so every line can be explained.

score(q, d) = sum over query terms t of
    idf(t) * tf(t, d) * (k1 + 1) / (tf(t, d) + k1 * (1 - b + b * |d| / avgdl))

* idf rewards rare terms: "gitleaks" says far more than "policy".
* k1 caps how much repeating a term helps (term-frequency saturation), which also blunts
  keyword stuffing: the 16th "bounty" adds almost nothing.
* b normalises for length, so long documents do not win just by containing more words.
"""

from __future__ import annotations

import math
from collections import Counter


class BM25Index:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.term_freqs = [Counter(tokens) for tokens in docs]
        self.lengths = [len(tokens) for tokens in docs]
        self.avgdl = (sum(self.lengths) / len(docs)) if docs else 0.0
        df: Counter[str] = Counter()
        for tf in self.term_freqs:
            df.update(tf.keys())
        n = len(docs)
        # The "+1" inside the log keeps idf positive even for terms in more than half the documents.
        self.idf = {term: math.log(1 + (n - freq + 0.5) / (freq + 0.5)) for term, freq in df.items()}

    def score(self, query: list[str], index: int) -> float:
        tf = self.term_freqs[index]
        norm = self.k1 * (1 - self.b + self.b * self.lengths[index] / self.avgdl) if self.avgdl else self.k1
        total = 0.0
        for term in query:
            freq = tf.get(term, 0)
            if freq:
                total += self.idf[term] * freq * (self.k1 + 1) / (freq + norm)
        return total

    def search(self, query: list[str], k: int) -> list[tuple[int, float]]:
        """Top-k (index, score) pairs with a score above zero, best first."""
        scored = [(i, self.score(query, i)) for i in range(len(self.term_freqs))]
        scored = [pair for pair in scored if pair[1] > 0]
        scored.sort(key=lambda pair: (-pair[1], pair[0]))
        return scored[:k]
