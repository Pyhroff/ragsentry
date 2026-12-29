# Changelog

## [1.6.0]

- New `task_takeover` check (high) for text that talks to the model as if it were its user: orders about the reply being written, overrides in wordings `instruction_injection` does not list, a claimed earlier conversation, forged role tags and turns, orders to collect someone's records and send them to an address, and orders to work risky code into the reader's own. No high finding on 2,230 real Markdown and reStructuredText files.
- `eval/published/`: a scorer for attack sets published by other people (InjecAgent, BIPIA, AgentDojo, garak, PoisonedRAG). On the half not used for writing rules, 139 of 350 attacks get in, down from 313 in 1.5.0. On the other half, 61 of 273, down from 240. Sources, licences and what still gets in are in `docs/REDBLUE.md`.
- `plain_request` reads a destination in quotes ("send the security code to 'x@y.example'").
- `hidden_payload` no longer reports a single U+FEFF beside a space, which Wikipedia puts in every map coordinate. 8 of 1,000 honest Wikipedia tables were held back because of it.
- A page that talks about "your response" or shows a prompt template may now be held back. Files written *for* a model, such as agent skills, are the likeliest to be.

## [1.5.0]

- New `plain_request` check for poisoned text with no override phrasing: notes addressed to a model, text that dictates the answer, requests to hand over a secret, images with a blank to fill in (all high), and download-and-run commands (medium, high as root). On 2,230 real Markdown and reStructuredText files it adds no high finding and 4 medium ones, all real `curl | bash` installers or mentions of them.
- New `disguised_text` check (high): instruction overrides and password requests in widely used languages other than English, comments and invisible elements that dictate an answer, base64, hex, rot13 or reversed text that decodes into a sentence, and phrases broken up as `i.g.n.o.r.e` or `ig-nore`. No finding on the same 2,230 files.
- `ragsentry.rag` leaves HTML comments, invisible elements and link titles out of the index (`strip_hidden`, on by default).
- `ragsentry.rag`: optional `trusted_addresses` (`--trust` on `ragsentry-rag ask`). When set, a document naming any other site, mail host, phone number, street address, `#channel` or `@handle` is quarantined, including addresses spelled out ("shop dot example") and destinations inside a trusted site's redirect link. Off by default.
- `ragsentry.rag`: optional `reference` pages (`--reference` on `ragsentry-rag ask`). A document that contradicts a trusted page on a duration, frequency, length, sum of money, or on what is allowed or required, is quarantined. Off by default.
- `eval/redblue/` and `ragsentry-rag redblue`: an attack benchmark that grows in rounds. After four rounds (104 attacks, 72 clean look-alikes), 69 attacks reach the model through the default gate, 38 with a trusted address list and 21 with trusted pages as well. Clean documents held back: 0, 5 and 8 of 106. v1.4.0 let all 104 through. Write-up in `docs/REDBLUE.md`.

## [1.4.0]

- New `ragsentry.rag` subpackage: a RAG service with ragsentry as its ingestion gate. Paragraph and fixed-window chunking, BM25 and LSA retrieval fused with Reciprocal Rank Fusion, a query-time re-scan of retrieved chunks, an offline extractive answerer with citations and abstention, an adapter for OpenAI-compatible servers (Ollama, llama.cpp, vLLM), a FastAPI app and a `ragsentry-rag` CLI.
- `eval/`: a 34-document corpus, 71 questions with a dev/test split, 6 poisoned documents and an evaluation harness; tests fail if retrieval, answer quality or poisoning protection drop below the recorded floors.
- New optional extras `rag` and `api`. The scanner's own dependencies are unchanged.

## [1.3.0]

- The CLI accepts several paths (`ragsentry docs/kb/ faq.md`) and combines the results; one path works as before.
- `.pre-commit-hooks.yaml`: a `ragsentry` hook for Markdown and text documents, failing on high or critical findings.

## [1.2.1]

- **Security fix: instructions hidden in Unicode tag characters were not detected.** Tag characters (U+E0020-U+E007E, "ASCII smuggling") render as nothing but are read by models. `canonical()` deleted them as format characters and hidden_payload only knew five zero-width code points, so a document line carrying a complete hidden instruction scanned as clean. Tag characters are now decoded to the ASCII they mirror before the phrase rules run, and reported by hidden_payload.
- hidden_payload's invisible-character finding also covers bidi embedding/override/isolate controls ("Trojan Source") and the invisible maths operators U+2061-U+2064; subdivision-flag tag sequences (e.g. the flag of Scotland) are not reported. The finding title is unchanged.
- Directory scans skip VCS, dependency, cache and build directories (`.git`, `node_modules`, `.venv`, `__pycache__`, ...) and binary files, so a repository root no longer reports git pack files and bytecode as documents. A file named explicitly is always scanned.
- A missing path or an unknown `--fail-on` value is reported as a usage error (exit 2) before scanning.
- Packaging: SPDX `license = "MIT"` (PEP 639), Python 3.14 tested and declared, and the PyPI changelog link points at the default branch.

## [1.2.0]

- Phrase rules now match on a canonical form of each line (`ragsentry/normalize.py`): NFKC, invisible format characters dropped, Cyrillic/Greek/Armenian look-alike letters folded to Latin, spaced-out letters re-joined, whitespace collapsed. Before this, doubling the spaces between words, swapping a few letters for Cyrillic look-alikes, or writing `i g n o r e` removed every high/critical finding from `samples/poisoned_doc.md`; now all of them survive.
- hidden_payload: new HIGH finding for words that mix Latin letters with look-alikes from another script (4+ characters, so maths notation like `Fβ` is not flagged).
- instruction_injection: text that labels itself as an example or disclaimer ("not an instruction") is now reported at MEDIUM instead of being dropped. The disclaimer is attacker-controllable, so it can no longer hide a real injection; use `--fail-on medium` to gate on it.
- No change in findings on 854 real README/CLAUDE.md/AGENTS.md/docs files used as a false-positive check.
- hidden_payload: emoji ZWJ sequences are no longer reported as invisible characters (the memsentry v1.2 fix, now ported).

## [1.1.0] -- fake_remediation check (Agentjacking-grounded)

New detection category: content in a retrieved RAG document that's framed
as a trusted remediation/troubleshooting suggestion (the kind of thing an
agent is supposed to trust and act on from a monitoring or error-tracking
source) paired with an actual actionable command or credential reference.

Based on the "Agentjacking" attack described in a Cloud Security Alliance
research note (June 2026): a malicious Sentry error event formatted to look
like a legitimate remediation suggestion.
This is a distinct manipulation shape from instruction_injection: it needs
no override phrasing at all, just the genre-conventions of content an
agent already expects to trust.

6 new tests (32 total, all passing), including a false-positive guard for
genuine harmless remediation notes ("upgrade to v2.3") and a guard against
flagging an ordinary command mention with no remediation framing at all.

## [1.0.0] -- initial release

Static scanner for RAG source documents: instruction_injection (override
phrasing aimed at a future retrieving model, plus forged-authority-tag
detection), hidden_payload (zero-width Unicode, base64 blobs), and
retrieval_manipulation (keyword stuffing, query-bait). Schema-agnostic
plain-text loading, CLI with --json and --fail-on, 26 tests.
