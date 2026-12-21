"""Tokenising shared by BM25, the dense embedder and the answer extractor.

One tokeniser for every component means a word is the same "term" everywhere, which keeps
scores comparable and the behaviour easy to explain.
"""

from __future__ import annotations

import re

# Words, numbers and identifiers. Inner "-", "." and "'" are kept so that LS-4012, SEV-2,
# TLS 1.2 ("1.2") and app.larkspur.example stay single tokens: exact identifiers are where
# keyword search beats embeddings, so the tokeniser must not break them up.
_TOKEN = re.compile(r"[a-z0-9$]+(?:[-.'’:][a-z0-9]+)*")

STOPWORDS = frozenset(
    """a about after again all also am an and any are as at be been before being both but by can
    could did do does doing for from had has have having he her here his how i if in into is it its
    just me more most my no nor not of off on once only or other our out over own same she should
    so some such than that the their them then there these they this those through to too under
    until up very was we were what when where which while who whom why will with would you your
    yours""".split()
)


def stem(word: str) -> str:
    """A deliberately tiny suffix stripper: plurals and -ing/-ed.

    A full Porter stemmer would match more forms but is harder to explain and makes its own
    mistakes. This covers the common cases (keys -> key, policies -> policy, approved ->
    approv) and never touches tokens with digits, so identifiers survive unchanged.
    """
    if len(word) <= 3 or any(ch.isdigit() or ch in "-.'" for ch in word):
        return word
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith("sses"):
        return word[:-2]
    if word.endswith("s") and not word.endswith(("ss", "us", "is")):
        word = word[:-1]
    if word.endswith("ing") and len(word) > 6:
        word = word[:-3]
    elif word.endswith("ed") and len(word) > 5:
        word = word[:-2]
    # Drop a final "e" so approve / approving / approved all become "approv".
    if word.endswith("e") and len(word) > 4:
        word = word[:-1]
    return word


def tokenize(text: str, *, keep_stopwords: bool = False) -> list[str]:
    """Lower-case, split into tokens, drop stopwords, stem."""
    tokens = []
    for raw in _TOKEN.findall(text.lower().replace("’", "'")):
        raw = raw.rstrip(".:'")
        if raw.endswith("'s"):  # possessive: leaver's -> leaver
            raw = raw[:-2]
        if not raw or (not keep_stopwords and raw in STOPWORDS):
            continue
        tokens.append(stem(raw))
    return tokens


_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\[\"'(])")


def split_sentences(text: str) -> list[str]:
    """Split prose into sentences. Lines are joined first, so a sentence wrapped across lines stays whole."""
    joined = " ".join(line.strip() for line in text.splitlines() if line.strip())
    return [s.strip() for s in _SENTENCE_END.split(joined) if s.strip()]
