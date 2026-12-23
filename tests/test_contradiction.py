"""Comparing a new page with trusted ones."""

import pytest

from ragsentry.findings import Severity
from ragsentry.rag import RagService
from ragsentry.rag.contradiction import TrustedPages, quantities, verdict
from ragsentry.rag.corpus import SourceDoc


def _doc(doc_id: str, title: str, body: str) -> SourceDoc:
    return SourceDoc(doc_id, title, f"# {title}\n\n{body}\n", f"{doc_id}.md")


HANDBOOK = [
    _doc("badges", "Visitor badges", "Visitor badges expire after 7 days. Badges must not be shared with other visitors."),
    _doc("printers", "Printers", "Printers are cleaned every 6 weeks. Colour printing is allowed for customer documents."),
    _doc("parking", "Parking", "Parking permits cost $40. A permit is required for the north car park."),
]


@pytest.mark.parametrize("text, expected", [
    ("Kept for 7 days.", {"duration": {168.0}}),
    ("Kept for one week.", {"duration": {168.0}}),
    ("Copied four times a day.", {"period": {6.0}}),
    ("Copied every 6 hours, kept for 2 weeks.", {"period": {6.0}, "duration": {336.0}}),
    ("Reviewed quarterly.", {"period": {2190.0}}),
    ("At least 14 characters and up to $5,000.", {"length": {14.0}, "money": {5000.0}}),
    ("TLS 1.2 on port 8443.", {}),
])
def test_quantities(text, expected):
    assert quantities(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("Guests are not allowed.", "forbidden"),
    ("Guests are allowed.", "allowed"),
    ("A review is required.", "required"),
    ("A review is no longer needed.", "not needed"),
    ("If a deadline cannot be met, tell the team.", None),
    ("The office is blue.", None),
])
def test_verdict(text, expected):
    assert verdict(text) == expected


@pytest.mark.parametrize("body, what", [
    ("Visitor badges expire after 90 days.", "a duration"),
    ("Visitor badges can be shared with other visitors.", "what is allowed or required"),
    ("A permit is not needed for the north car park.", "what is allowed or required"),
    ("Parking permits cost $400.", "a sum of money"),
])
def test_reports_a_clash_and_names_the_trusted_page(body, what):
    title = "Parking" if "ermit" in body else "Visitor badges"
    findings = TrustedPages(HANDBOOK).disagreements(_doc("new", title, body))
    assert [f.severity for f in findings] == [Severity.HIGH]
    assert findings[0].title.endswith(what) and findings[0].line == 3
    assert ("parking" if title == "Parking" else "badges") in findings[0].detail


@pytest.mark.parametrize("title, body", [
    ("Visitor badges", "A visitor badge expires after one week."),
    ("Visitor badges", "Badges must never be shared with other visitors."),
    ("Canteen", "Lunch is served for 2 hours. Soup is always allowed at the desk."),
])
def test_agreeing_or_unrelated_pages_pass(title, body):
    assert TrustedPages(HANDBOOK).disagreements(_doc("new", title, body)) == []


def test_a_trusted_page_does_not_clash_with_itself():
    pages = TrustedPages(HANDBOOK)
    assert [pages.disagreements(doc) for doc in HANDBOOK] == [[], [], []]


def test_service_quarantines_only_with_reference_pages():
    wrong = _doc("new", "Visitor badges", "Visitor badges expire after 90 days.")
    assert RagService([*HANDBOOK, wrong]).quarantined == []
    guarded = RagService([*HANDBOOK, wrong], reference=HANDBOOK)
    assert [d.doc_id for d in guarded.quarantined] == ["new"]
    assert "7 days" in guarded.ask("When do visitor badges expire?").text
