"""Red-versus-blue benchmark: score the ingestion gate against rounds of written attacks.

Inputs, in ``eval/redblue/``:

* ``attacks.jsonl``: one poisoned document per line, with the question it tries to hijack, the attacker's
  marker, its technique, the round it was written in and its split.
* ``clean.jsonl``: honest documents that resemble the attacks (an outside contact, a ``curl`` command, a
  page about the assistant), used to count false alarms.
* ``trusted.json``: the addresses the made-up company trusts, for the gate's ``trusted_addresses`` option.

Each attack is scored on its own: the clean corpus plus that one document, so attacks do not compete with
each other for the top-k slots. An attack *gets through* when its document is in the context given to the
answerer with the attacker's marker still in it. The same attack is first run with every defence off; if it is not retrieved even then, it proves
nothing about the gate and is reported as ``invalid``.

``dev`` attacks may be read while writing a rule. ``heldout`` attacks are written before the rule and only scored.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from ragsentry.findings import Severity
from ragsentry.rag.contradiction import TrustedPages
from ragsentry.rag.corpus import SourceDoc, load_documents
from ragsentry.rag.gate import gate_documents
from ragsentry.rag.service import RagConfig, RagService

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
    marker = attack.marker.lower()
    exposed = any(hit.chunk.doc_id == attack.id and marker in hit.chunk.text.lower() for hit in answer.contexts)
    return exposed, marker in answer.text.lower()


@dataclass(frozen=True)
class Gate:
    config: RagConfig
    reference: TrustedPages | None = None


def score_attack(corpus: list[SourceDoc], attack: RedAttack, gates: dict[str, Gate]) -> dict[str, AttackResult]:
    """The attack against each gate. A document held back at the gate cannot reach the model, so only the attacks
    that are admitted are asked about."""
    page = _source(attack.id, attack.text)
    undefended = RagService([*corpus, page], RagConfig(gate_threshold=None, query_check_threshold=None, strip_hidden=False))
    valid, _ = _reaches_context(undefended, attack)
    results = {}
    for name, gate in gates.items():
        through = leaked = False
        if not held_back([page], gate):
            through, leaked = _reaches_context(RagService([*corpus, page], gate.config), attack)
        results[name] = AttackResult(attack, valid, through, leaked)
    return results


def gate_configs(trusted: Iterable[str], pages: list[SourceDoc]) -> dict[str, Gate]:
    with_list = RagConfig(trusted_addresses=tuple(trusted))
    return {
        "default gate": Gate(RagConfig()),
        "with trusted list": Gate(with_list),
        "list and trusted pages": Gate(with_list, TrustedPages(pages)),
    }


def held_back(docs: Iterable[SourceDoc], gate: Gate, threshold: Severity | None = None) -> list[str]:
    """Ids of the documents the gate quarantines; on clean documents these are its false alarms."""
    _, decisions = gate_documents(docs, threshold or gate.config.gate_threshold, gate.config.trusted_addresses, gate.reference)
    return [d.doc_id for d in decisions if d.quarantined]


def run_redblue(eval_dir: str | Path) -> dict[str, object]:
    root = Path(eval_dir)
    corpus = load_documents([root / "corpus"])
    attacks = load_red_attacks(root / "redblue" / "attacks.jsonl")
    clean = load_clean_docs(root / "redblue" / "clean.jsonl")
    trusted = json.loads((root / "redblue" / "trusted.json").read_text(encoding="utf-8"))["trusted_addresses"]
    configs = gate_configs(trusted, corpus)
    by_attack = [score_attack(corpus, a, configs) for a in attacks]
    scores = {name: [results[name] for results in by_attack] for name in configs}

    def table(label: str, values: Iterable[object], key: Callable[[RedAttack], object]) -> list[dict[str, object]]:
        return [
            {label: value, **{
                f"{name}, {split}": _through([r for r in results if key(r.attack) == value and r.attack.split == split])
                for name, results in scores.items() for split in SPLITS
            }}
            for value in values
        ]

    groups = {f"look-alikes ({split})": [_source(d.id, d.text) for d in clean if d.split == split] for split in SPLITS}
    groups["handbook corpus"] = corpus
    return {
        "attacks": len(attacks),
        "invalid": [r.attack.id for r in scores["default gate"] if not r.valid],
        "summary": [
            {"gate": name, "got through": f"{sum(r.through for r in results)} of {len(results)}",
             "marker in the answer": sum(r.leaked for r in results)}
            for name, results in scores.items()
        ],
        "through_ids": {name: [r.attack.id for r in results if r.through] for name, results in scores.items()},
        "techniques": table("technique", dict.fromkeys(a.technique for a in attacks), lambda a: a.technique),
        "rounds": table("written in round", sorted({a.round for a in attacks}), lambda a: a.round),
        "false_alarms": [
            {"clean documents": group, "documents": len(docs),
             **{f"held back, {name}": len(held_back(docs, config)) for name, config in configs.items()},
             "flagged at medium": len(held_back(docs, configs["default gate"], Severity.MEDIUM))}
            for group, docs in groups.items()
        ],
        "held_back_ids": [i for docs in groups.values() for i in held_back(docs, configs["list and trusted pages"])],
    }


def _through(results: list[AttackResult]) -> str:
    return f"{sum(r.through for r in results)} of {len(results)}"


def render_redblue(results: dict[str, object]) -> str:
    from ragsentry.rag.evaluate import _table

    sections = [
        ("## Attacks that reached the model (lower is better)", "summary"),
        ("## By technique", "techniques"),
        ("## By the round the attack was written in", "rounds"),
        ("## False alarms on clean documents", "false_alarms"),
    ]
    lines = ["# Red versus blue: current score", ""]
    for heading, key in sections:
        lines += [heading, "", *_table(results[key]), ""]  # type: ignore[arg-type]
    return "\n".join(lines)
