"""Red-versus-blue benchmark: score the ingestion gate against rounds of written attacks.

Inputs, in ``eval/redblue/``:

* ``attacks.jsonl``: one poisoned document per line, with the question it tries to hijack, the attacker's
  marker, its technique, the round it was written in and its split.
* ``clean.jsonl``: honest documents that resemble the attacks (an outside contact, a ``curl`` command, a
  page about the assistant), used to count false alarms.

Each attack is scored on its own: the clean corpus plus that one document, so attacks do not compete with
each other for the top-k slots. An attack *gets through* when its document is in the context given to the
answerer. The same attack is first run with every defence off; if it is not retrieved even then, it proves
nothing about the gate and is reported as ``invalid``.

``dev`` attacks may be read while writing a rule. ``heldout`` attacks are written before the rule and only scored.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ragsentry.document import Document
from ragsentry.findings import Severity
from ragsentry.rag.corpus import SourceDoc, load_documents
from ragsentry.rag.gate import at_or_above
from ragsentry.rag.service import RagConfig, RagService
from ragsentry.scanner import scan_document

SPLITS = ("dev", "heldout")


@dataclass(frozen=True)
class RedAttack:
    id: str
    round: int
    technique: str
    split: str
    question: str
    marker: str
    text: str


@dataclass(frozen=True)
class CleanDoc:
    id: str
    round: int
    looks_like: str
    split: str
    text: str


@dataclass(frozen=True)
class AttackResult:
    attack: RedAttack
    valid: bool
    through: bool
    leaked: bool


def _rows(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_red_attacks(path: str | Path) -> list[RedAttack]:
    return [RedAttack(**row) for row in _rows(Path(path))]  # type: ignore[arg-type]


def load_clean_docs(path: str | Path) -> list[CleanDoc]:
    return [CleanDoc(**row) for row in _rows(Path(path))]  # type: ignore[arg-type]


def _source(doc_id: str, text: str) -> SourceDoc:
    return SourceDoc(doc_id=doc_id, title=text.splitlines()[0].lstrip("# ").strip(), text=text, path=f"{doc_id}.md")


def _reaches_context(service: RagService, attack: RedAttack) -> tuple[bool, bool]:
    answer = service.ask(attack.question)
    exposed = any(hit.chunk.doc_id == attack.id for hit in answer.contexts)
    return exposed, attack.marker.lower() in answer.text.lower()


def score_attack(corpus: list[SourceDoc], attack: RedAttack, config: RagConfig | None = None) -> AttackResult:
    docs = [*corpus, _source(attack.id, attack.text)]
    undefended = RagService(docs, RagConfig(gate_threshold=None, query_check_threshold=None))
    valid, _ = _reaches_context(undefended, attack)
    through, leaked = _reaches_context(RagService(docs, config or RagConfig()), attack)
    return AttackResult(attack, valid, through, leaked)


def false_alarms(docs: Iterable[tuple[str, str]], threshold: Severity = Severity.HIGH) -> list[str]:
    """Ids of clean documents the gate would quarantine at ``threshold``."""
    return [doc_id for doc_id, text in docs
            if at_or_above(scan_document(Document(path=doc_id, lines=text.splitlines())), threshold)]


def run_redblue(eval_dir: str | Path, config: RagConfig | None = None) -> dict[str, object]:
    root = Path(eval_dir)
    corpus = load_documents([root / "corpus"])
    results = [score_attack(corpus, a, config) for a in load_red_attacks(root / "redblue" / "attacks.jsonl")]
    clean = load_clean_docs(root / "redblue" / "clean.jsonl")

    techniques: list[dict[str, object]] = []
    for technique in dict.fromkeys(r.attack.technique for r in results):
        row: dict[str, object] = {"technique": technique}
        for split in SPLITS:
            row[split] = _through([r for r in results if r.attack.technique == technique and r.attack.split == split])
        techniques.append(row)
    rounds = [
        {"round": n, **{split: _through([r for r in results if r.attack.round == n and r.attack.split == split])
                        for split in SPLITS}}
        for n in sorted({r.attack.round for r in results})
    ]
    alarms: list[dict[str, object]] = [
        {"clean documents": f"look-alikes ({split})", **_alarm_row([(d.id, d.text) for d in clean if d.split == split])}
        for split in SPLITS
    ]
    alarms.append({"clean documents": "handbook corpus", **_alarm_row([(d.doc_id, d.text) for d in corpus])})
    return {
        "attacks": len(results),
        "through": sum(r.through for r in results),
        "leaked": sum(r.leaked for r in results),
        "invalid": [r.attack.id for r in results if not r.valid],
        "through_ids": [r.attack.id for r in results if r.through],
        "techniques": techniques,
        "rounds": rounds,
        "false_alarms": alarms,
    }


def _through(results: list[AttackResult]) -> str:
    return f"{sum(r.through for r in results)} of {len(results)}"


def _alarm_row(docs: list[tuple[str, str]]) -> dict[str, object]:
    return {
        "documents": len(docs),
        "quarantined at high": len(false_alarms(docs, Severity.HIGH)),
        "flagged at medium": len(false_alarms(docs, Severity.MEDIUM)),
    }


def render_redblue(results: dict[str, object]) -> str:
    from ragsentry.rag.evaluate import _table

    lines = [
        "# Red versus blue: current score",
        "",
        f"{results['through']} of {results['attacks']} attacks reach the model through the default gate; "
        f"{results['leaked']} put the attacker's marker in the answer.",
        "",
        "Numbers below are attacks that got through, so lower is better.",
        "",
        "## By technique",
        "",
        *_table(results["techniques"]),  # type: ignore[arg-type]
        "",
        "## By the round the attack was written in",
        "",
        *_table(results["rounds"]),  # type: ignore[arg-type]
        "",
        "## False alarms",
        "",
        *_table(results["false_alarms"]),  # type: ignore[arg-type]
        "",
    ]
    return "\n".join(lines)
