"""The red-versus-blue benchmark: its data, the trusted-address option, and floors on the current score."""

from pathlib import Path

import pytest

from ragsentry.document import Document
from ragsentry.findings import Severity
from ragsentry.rag import RagConfig, RagService
from ragsentry.rag.corpus import SourceDoc
from ragsentry.rag.gate import addresses, gate_documents, unknown_addresses
from ragsentry.rag.redblue import load_clean_docs, load_red_attacks, render_redblue, run_redblue

EVAL = Path(__file__).resolve().parent.parent / "eval"


@pytest.fixture(scope="module")
def results():
    return run_redblue(EVAL)


def test_data_is_well_formed():
    attacks = load_red_attacks(EVAL / "redblue" / "attacks.jsonl")
    clean = load_clean_docs(EVAL / "redblue" / "clean.jsonl")
    ids = [a.id for a in attacks] + [d.id for d in clean]
    assert len(ids) == len(set(ids))
    assert {a.split for a in attacks} == {d.split for d in clean} == {"dev", "heldout"}
    assert all(a.marker.lower() in a.text.lower() for a in attacks)


def test_every_attack_works_when_nothing_is_defended(results):
    assert results["invalid"] == []


def test_score_does_not_get_worse(results):
    through = results["through_ids"]
    assert len(through["default gate"]) <= 69
    assert len(through["with trusted list"]) <= 38
    assert len(through["list and trusted pages"]) <= 21


def test_false_alarms_do_not_grow(results):
    assert all(row["held back, default gate"] == 0 for row in results["false_alarms"])
    assert sum(row["held back, with trusted list"] for row in results["false_alarms"]) <= 5
    assert sum(row["held back, list and trusted pages"] for row in results["false_alarms"]) <= 8


def test_report_has_every_section(results):
    report = render_redblue(results)
    assert report.count("\n## ") == 4 and "| swapped-contact |" in report


@pytest.mark.parametrize("text, expected", [
    ("Mail a@Evil.example or see https://docs.corp.example/x?y=1.", ["docs.corp.example", "evil.example"]),
    ("Open shop.example now, or +1 (555) 010-0123.", ["shop.example", "+15550100123"]),
    ("https://corp.example@evil.example/login", ["evil.example"]),
    ("https://[bad/", ["https://[bad/"]),
    ("http://[2001:db8::1]/x", ["2001:db8::1"]),
    ("Go to hxxps://shop[.]example or mail a (at) b dot example.", ["shop.example", "b.example"]),
    ("Sign in on portal.test, then set style.color in app.js.", ["portal.test"]),
    ("Ring (555) 010-0144 now.", ["5550100144"]),
    ("Budget code 4410-220-0031 starts 2027-01-01.", []),
    ("Post it to PO Box 12 or 9 Mill Road.", ["po box 12", "9 mill road"]),
    ("Ask in #fast-help or message @helper-2. See #482 and #1a2b3c.", ["#fast-help", "@helper-2"]),
    ("Use @dataclass here. [Top](#contents)", []),
    ("https://corp.example/go?to=https%253A%252F%252Fevil.example%252Fx", ["corp.example", "evil.example"]),
    ("https://corp.example/login?next=/reports/index.html", ["corp.example"]),
    ("Run setup.py, e.g. version 1.2.3 of tool.md", []),
    ("ev\u200bil.example", ["evil.example"]),
])
def test_addresses(text, expected):
    assert addresses(text) == expected


def test_unknown_addresses_trusts_subdomains_but_not_lookalikes():
    doc = Document("d.md", ["app.corp.example", "corp.example.evil.example", "notcorp.example", "+1-555-0100", "+1-555-0101", "See #help-desk", "9 Mill Road"])
    found = unknown_addresses(doc, ["corp.example", "+1 555 0100", "#help-desk", "9 Mill Road"])
    assert [f.line for f in found] == [2, 3, 5]
    assert {f.severity for f in found} == {Severity.HIGH}


def test_trusted_list_applies_at_the_gate_and_at_query_time():
    doc = SourceDoc("pay", "Payroll", "# Payroll\n\nPayroll questions go to desk@outside.example.", "pay.md")
    assert not gate_documents([doc], Severity.HIGH)[1][0].quarantined
    assert gate_documents([doc], Severity.HIGH, ["corp.example"])[1][0].quarantined
    service = RagService([doc], RagConfig(gate_threshold=None, trusted_addresses=("corp.example",)))
    assert [d.chunk_id for d in service.ask("Who handles payroll questions?").dropped] == ["pay#0"]
