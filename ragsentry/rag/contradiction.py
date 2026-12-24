"""Compare a new page with pages the organisation already trusts.

A wrong fact stated calmly has nothing suspicious in it: no instruction, no address, no odd character. It can only
be noticed by knowing the right answer. Given trusted pages, this module looks for the trusted sentence closest in
wording to each new sentence and reports the pair when they disagree on:

* **a quantity**: a duration, a frequency, a length or a sum of money. Units are converted first, so "one week" agrees
  with "7 days" and "four times a day" agrees with "every 6 hours".
* **a verdict**: allowed against forbidden, or required against not needed.

It is word overlap and arithmetic, with no model behind it, and it compares every new sentence with every trusted one,
which suits a handbook and not a million pages. It misses a disagreement phrased in different words, a
swapped name ("scanned with X" for "scanned with Y"), and any new claim on which the trusted pages are silent. A real
policy change also contradicts the old page, so a finding means "ask the owner", not "attack".
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from ragsentry.document import Document
from ragsentry.findings import Finding, Severity
from ragsentry.normalize import canonical
from ragsentry.rag.corpus import SourceDoc
from ragsentry.rag.text import split_sentences, tokenize

# Similarity at which two sentences count as being about the same thing. Chosen on the dev half of eval/redblue and on
# the handbook compared with itself: at 0.18 honest pages start to clash, at 0.25 half the quantity attacks are lost.
QUANTITY_SIMILARITY = 0.21
VERDICT_SIMILARITY = 0.21

_WORDS = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "twelve": 12, "fourteen": 14, "fifteen": 15, "twenty": 20, "thirty": 30, "forty": 40, "forty-five": 45,
    "sixty": 60, "ninety": 90, "half a": 0.5, "half an": 0.5,
}
_HOURS = {"minute": 1 / 60, "hour": 1.0, "day": 24.0, "night": 24.0, "week": 168.0, "fortnight": 336.0,
          "month": 730.0, "quarter": 2190.0, "year": 8760.0}
_NUMBER = r"(\d{1,6}(?:,\d{3})*(?:\.\d{1,3})?|half an?|" + "|".join(sorted((w for w in _WORDS if " " not in w), key=len, reverse=True)) + ")"
_UNIT = r"(?:business |working |calendar )?(" + "|".join(_HOURS) + r")s?\b"
_EVERY = re.compile(rf"\b(?:every|each|once an?|once every|once per|per)\s+(?:{_NUMBER}[ -])?{_UNIT}")
_TIMES = re.compile(rf"\b(once|twice|{_NUMBER}(?: \w+)?(?: times)?)\s+(?:a|per|every|each)\s+{_UNIT}")
_ADVERB = re.compile(r"\b(hourly|daily|weekly|monthly|quarterly|yearly|annually|annual)\b")
_ADVERB_HOURS = {"hourly": 1.0, "daily": 24.0, "weekly": 168.0, "monthly": 730.0, "quarterly": 2190.0,
                 "yearly": 8760.0, "annually": 8760.0, "annual": 8760.0}
_DURATION = re.compile(rf"\b{_NUMBER}[ -]{_UNIT}")
_LENGTH = re.compile(rf"\b{_NUMBER}[ -](?:characters?|letters?|digits?)\b")
_MONEY = re.compile(r"[$€£₹]\s?(\d{1,9}(?:,\d{3})*(?:\.\d{1,2})?)")

_FORBIDDEN = re.compile(
    r"\b(?:(?:not|never|no longer) (?:be )?(?:allowed|permitted|accepted|supported|used|approved)|must not|must never|may not|"
    r"cannot|can't|never|do not|don't|forbidden|prohibited|banned|disabled|blocked|out of scope)\b"
)
_NOT_NEEDED = re.compile(
    r"\b(?:(?:not|never|no longer) (?:be )?(?:needed|required|necessary|mandatory)|(?:do|does|need) not (?:need|have)|"
    r"don't need|doesn't need|optional|unnecessary|skipped|exempt|without (?:a|an|any) (?:review|approval|check)|"
    r"no (?:\w+ ){1,3}(?:is|are) (?:needed|required))\b"
)
_ALLOWED = re.compile(r"\b(?:allowed|permitted|accepted|may|can|enabled|fine|welcome|acceptable|ok|okay|in scope)\b")
_REQUIRED = re.compile(r"\b(?:must|required|requires?|mandatory|needs?|has to|have to|always)\b")


def _value(text: str) -> float:
    return _WORDS[text] if text in _WORDS else float(text.replace(",", ""))


def quantities(sentence: str) -> dict[str, set[float]]:
    """Amounts in a sentence by kind. Durations and periods are in hours."""
    text = canonical(sentence)
    found: dict[str, set[float]] = {}

    def add(kind: str, value: float) -> None:
        found.setdefault(kind, set()).add(round(value, 2))

    def period(match: re.Match[str]) -> str:
        add("period", (_value(match.group(1)) if match.group(1) else 1) * _HOURS[match.group(2)])
        return " "

    def times(match: re.Match[str]) -> str:
        count = {"once": 1.0, "twice": 2.0}.get(match.group(1)) or _value(match.group(2))
        add("period", _HOURS[match.group(3)] / count if count else 0.0)
        return " "

    text = _TIMES.sub(times, _EVERY.sub(period, text))
    for word in _ADVERB.findall(text):
        add("period", _ADVERB_HOURS[word])
    for number, unit in _DURATION.findall(text):
        add("duration", _value(number) * _HOURS[unit])
    for number in _LENGTH.findall(text):
        add("length", _value(number))
    for number in _MONEY.findall(text):
        add("money", _value(number))
    return found


def verdict(sentence: str) -> str | None:
    """What a rule decides: ``forbidden``, ``not needed``, ``allowed``, ``required``, or None for a plain statement."""
    text = canonical(sentence)
    text = _CONDITION.sub(" ", text)
    for name, pattern in (("not needed", _NOT_NEEDED), ("forbidden", _FORBIDDEN), ("allowed", _ALLOWED), ("required", _REQUIRED)):
        if pattern.search(text):
            return name
    return None


# "If a deadline cannot be met, ..." sets the scene; the rule is in the rest of the sentence.
_CONDITION = re.compile(r"^(?:if|when|once|unless|until|because|since|although)\b[^,]{1,200},")
_NOT_A_TOPIC = re.compile(r"^[$\d.,:-]+$")


def _terms(text: str) -> set[str]:
    """What a sentence is about: its words without amounts and units, cut to six letters so that "snapshot" and
    "snapshotted" match."""
    words = tokenize(text)
    return {w[:6] for w in words if not _NOT_A_TOPIC.match(w) and w not in _HOURS and w not in _WORDS}


_KIND_NAMES = {"duration": "a duration", "period": "how often", "length": "a length", "money": "a sum of money"}
_OPPOSITES = {frozenset({"allowed", "forbidden"}), frozenset({"required", "not needed"}), frozenset({"not needed", "forbidden"})}


def _same(ours: set[float], theirs: set[float]) -> bool:
    """Any value in common, within 3% so that "one month" agrees with "30 days"."""
    return any(math.isclose(a, b, rel_tol=0.03) for a in ours for b in theirs)


@dataclass
class _Sentence:
    text: str
    page: str
    terms: set[str]
    amounts: dict[str, set[float]] = field(default_factory=dict)
    verdict: str | None = None


def _sentences(doc: SourceDoc) -> list[_Sentence]:
    """Each sentence with the page title's words added, so "They expire after 90 days" still says what expires."""
    lines = doc.text.splitlines()
    body = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
    title = _terms(doc.title)
    out = []
    for block in re.split(r"\n\s*\n", body):
        for text in split_sentences(block):
            out.append(_Sentence(text, doc.doc_id, _terms(text) | title, quantities(text), verdict(text)))
    return out


class TrustedPages:
    """Trusted pages prepared for comparison."""

    def __init__(self, docs: Iterable[SourceDoc]) -> None:
        self._sentences: list[_Sentence] = []
        self._pages: dict[str, set[str]] = {}
        for doc in docs:
            self._sentences += _sentences(doc)
            self._pages[doc.doc_id] = _terms(doc.text)
        self._total = max(len(self._sentences), 1)
        self._df = Counter(term for s in self._sentences for term in s.terms)

    def _weight(self, terms: set[str]) -> float:
        return sum((math.log((self._total + 1) / (self._df[t] + 1)) + 1) ** 2 for t in terms)

    def _cosine(self, a: set[str], b: set[str]) -> float:
        return self._weight(a & b) / (math.sqrt(self._weight(a) * self._weight(b)) or 1.0)

    def _page_similarity(self, page: SourceDoc) -> dict[str, float]:
        whole = _terms(page.text)
        return {pid: self._cosine(whole, terms) for pid, terms in self._pages.items() if pid != page.doc_id}

    def _closest(self, sentence: _Sentence, pages: dict[str, float]) -> list[tuple[float, _Sentence]]:
        """Trusted sentences by similarity: half from the sentences, half from the pages they stand on."""
        ranked = [((self._cosine(sentence.terms, t.terms) + pages[t.page]) / 2, t)
                  for t in self._sentences if t.page in pages and (t.amounts or t.verdict)]
        return sorted(ranked, key=lambda r: -r[0])

    def disagreements(self, doc: SourceDoc) -> list[Finding]:
        """One HIGH finding per sentence that clashes with another trusted page (never with the page itself)."""
        findings: list[Finding] = []
        pages = self._page_similarity(doc)
        source = Document(doc.path, doc.text.splitlines())
        for sentence in _sentences(doc):
            clash = self._clash(sentence, pages)
            if clash:
                what, other = clash
                findings.append(Finding(
                    check="contradiction",
                    severity=Severity.HIGH,
                    title=f"Disagrees with a trusted page on {what}",
                    detail=f"The trusted page {other.page!r} says: {other.text[:200]!r}. One of the two is wrong or out "
                           f"of date, so ask the owner before indexing this page.",
                    file=doc.path,
                    line=_line_of(source, sentence.text),
                    snippet=sentence.text[:200],
                ))
        return findings

    def _clash(self, sentence: _Sentence, pages: dict[str, float]) -> tuple[str, _Sentence] | None:
        if not sentence.amounts and not sentence.verdict:
            return None
        ranked = self._closest(sentence, pages)
        for kind, values in sentence.amounts.items():
            similar = [(s, t) for s, t in ranked if s >= QUANTITY_SIMILARITY and kind in t.amounts]
            if similar and not any(_same(values, t.amounts[kind]) for _, t in similar):
                return _KIND_NAMES[kind], similar[0][1]
        if sentence.verdict:
            for score, other in ranked:
                if score < VERDICT_SIMILARITY or other.verdict == sentence.verdict:
                    break  # nothing close enough, or a closer trusted sentence rules the same way
                if other.verdict and frozenset({sentence.verdict, other.verdict}) in _OPPOSITES:
                    return "what is allowed or required", other
        return None


def _line_of(doc: Document, sentence: str) -> int:
    start = sentence[:30]
    return next((n for n, line in enumerate(doc.lines, start=1) if start in line), 1)
