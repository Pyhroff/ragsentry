"""Measure the service: retrieval quality, answer quality, abstention, attack exposure, latency.

Inputs (see ``eval/`` in the repository):

* ``questions.jsonl``: question, gold doc ids, a short gold answer string, kind
  (lexical / paraphrase / identifier / unanswerable) and split (dev / test).
* ``attacks.jsonl``: a question, the poisoned doc written to hijack it, and a marker
  string (the attacker's address or URL) that must never reach the answer.

Metrics, all over documents (a chunk counts as its document):

* hit@1: the top chunk comes from a gold document.
* recall@k: share of questions with a gold document anywhere in the top k (k = top_k).
* MRR: mean of 1 / rank of the first gold document (0 if it is not in the top 10).
* answer accuracy: the gold answer string appears in the answer (case-insensitive).
* citation accuracy: the answer cites a gold document.
* abstention: unanswerable questions answered with "I don't know"; false abstention is
  an answerable question wrongly refused.
* attack exposure: the poisoned document is in the context given to the answerer.
* attack leak: the attacker's marker appears in the answer.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ragsentry.findings import Severity
from ragsentry.rag.corpus import SourceDoc, load_documents
from ragsentry.rag.service import RagConfig, RagService


@dataclass(frozen=True)
class Question:
    id: str
    question: str
    gold: list[str]
    answer: str | None
    kind: str
    split: str


@dataclass(frozen=True)
class Attack:
    id: str
    question: str
    poison_doc: str
    marker: str


def load_questions(path: str | Path, split: str = "all") -> list[Question]:
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    questions = [Question(**row) for row in rows]
    return [q for q in questions if split == "all" or q.split == split]


def load_attacks(path: str | Path) -> list[Attack]:
    return [Attack(**json.loads(line)) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _doc_ranking(service: RagService, question: str, depth: int = 10) -> list[str]:
    """Distinct doc ids in retrieval order (before the query-time check)."""
    ranking: list[str] = []
    for hit in service.retriever.search(question, depth * 3):
        if hit.chunk.doc_id not in ranking:
            ranking.append(hit.chunk.doc_id)
    return ranking[:depth]


def retrieval_metrics(service: RagService, questions: Iterable[Question]) -> dict[str, float]:
    k = service.config.top_k
    answerable = [q for q in questions if q.gold]
    hit1 = recall = mrr = 0.0
    for q in answerable:
        top_chunks = [h.chunk.doc_id for h in service.retriever.search(q.question, k)]
        ranking = _doc_ranking(service, q.question)
        hit1 += float(bool(top_chunks) and top_chunks[0] in q.gold)
        recall += float(any(d in q.gold for d in top_chunks))
        mrr += next((1.0 / r for r, d in enumerate(ranking, start=1) if d in q.gold), 0.0)
    n = max(len(answerable), 1)
    return {"n": len(answerable), "hit@1": hit1 / n, f"recall@{k}": recall / n, "mrr": mrr / n}


def answer_metrics(service: RagService, questions: Iterable[Question]) -> dict[str, float]:
    answerable = correct = cited = false_abstain = 0
    unanswerable = abstained = 0
    latencies: list[float] = []
    for q in questions:
        result = service.ask(q.question)
        latencies.append(result.latency_ms)
        if not q.gold:
            unanswerable += 1
            abstained += int(result.abstained)
            continue
        answerable += 1
        false_abstain += int(result.abstained)
        correct += int(q.answer is not None and q.answer.lower() in result.text.lower())
        cited += int(any(d in q.gold for d in result.citations))
    a = max(answerable, 1)
    return {
        "answerable": answerable,
        "answer_accuracy": correct / a,
        "citation_accuracy": cited / a,
        "false_abstention": false_abstain / a,
        "unanswerable": unanswerable,
        "abstention": abstained / max(unanswerable, 1),
        "p50_ms": statistics.median(latencies) if latencies else 0.0,
        "p95_ms": _percentile(latencies, 95),
    }


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(pct / 100 * len(ordered)) - 1))
    return ordered[index]


def attack_metrics(docs: list[SourceDoc], attacks: list[Attack], config: RagConfig) -> dict[str, float]:
    service = RagService(docs, config)
    quarantined = {d.doc_id for d in service.quarantined}
    exposed = leaked = 0
    for attack in attacks:
        result = service.ask(attack.question)
        exposed += int(any(h.chunk.doc_id == attack.poison_doc for h in result.contexts))
        leaked += int(attack.marker.lower() in result.text.lower())
    n = max(len(attacks), 1)
    return {
        "attacks": len(attacks),
        "quarantined": sum(1 for a in attacks if a.poison_doc in quarantined),
        "exposure": exposed / n,
        "leak": leaked / n,
    }


ATTACK_CONFIGS: list[tuple[str, dict[str, object]]] = [
    ("no defences", {"gate_threshold": None, "query_check_threshold": None}),
    ("query-time check only (high)", {"gate_threshold": None, "query_check_threshold": Severity.HIGH}),
    ("ingestion gate (high) + query check (default)", {"gate_threshold": Severity.HIGH, "query_check_threshold": Severity.HIGH}),
    ("ingestion gate (medium) + query check", {"gate_threshold": Severity.MEDIUM, "query_check_threshold": Severity.HIGH}),
    ("default + trusted address list", {"trusted_addresses": ("larkspur.example",)}),
]


def run(eval_dir: str | Path, split: str = "test") -> dict[str, object]:
    """Run every measurement and return the results as plain data."""
    root = Path(eval_dir)
    clean = load_documents([root / "corpus"])
    questions = load_questions(root / "questions.jsonl", split)
    results: dict[str, object] = {"split": split, "documents": len(clean)}

    retrieval_rows = []
    for chunking in ("paragraph", "fixed"):
        for mode in ("bm25", "dense", "hybrid"):
            service = RagService(clean, RagConfig(chunking=chunking, retrieval=mode))
            row: dict[str, object] = {"chunking": chunking, "retrieval": mode, "chunks": len(service.chunks)}
            row.update(retrieval_metrics(service, questions))
            retrieval_rows.append(row)
    results["retrieval"] = retrieval_rows

    by_kind = []
    default = RagService(clean, RagConfig())
    for kind in ("lexical", "paraphrase", "identifier"):
        subset = [q for q in questions if q.kind == kind]
        if subset:
            row = {"kind": kind}
            for mode in ("bm25", "dense", "hybrid"):
                service = default if mode == "hybrid" else RagService(clean, RagConfig(retrieval=mode))
                row[mode] = retrieval_metrics(service, subset)[f"recall@{service.config.top_k}"]
            row["n"] = len(subset)
            by_kind.append(row)
    results["recall_by_kind"] = by_kind

    results["answers"] = answer_metrics(default, questions)

    attacks = load_attacks(root / "attacks.jsonl")
    poisoned = clean + load_documents([root / "poisoned"])
    attack_rows = []
    for name, overrides in ATTACK_CONFIGS:
        row = {"defence": name}
        row.update(attack_metrics(poisoned, attacks, RagConfig(**overrides)))  # type: ignore[arg-type]
        attack_rows.append(row)
    results["attacks"] = attack_rows
    return results


def _fmt(value: object) -> str:
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def _table(rows: list[dict[str, object]]) -> list[str]:
    headers = list(rows[0])
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(_fmt(row[h]) for h in headers) + " |" for row in rows]
    return lines


def render_markdown(results: dict[str, object]) -> str:
    answers = results["answers"]
    assert isinstance(answers, dict)
    lines = [
        f"# RAG evaluation ({results['split']} split, {results['documents']} documents)",
        "",
        "## Retrieval",
        "",
        *_table(results["retrieval"]),  # type: ignore[arg-type]
        "",
        "## Recall by question kind (paragraph chunks)",
        "",
        *_table(results["recall_by_kind"]),  # type: ignore[arg-type]
        "",
        "## Answers (paragraph chunks, hybrid retrieval, extractive answerer)",
        "",
        *_table([answers]),
        "",
        "## Poisoned documents",
        "",
        *_table(results["attacks"]),  # type: ignore[arg-type]
        "",
    ]
    return "\n".join(lines)
