# Evaluation data for the RAG service

Everything here was written for this repository. None of it is real company data.

| Path | What it is |
|---|---|
| `corpus/` | 34 short documents: the security handbook of a made-up company, Larkspur Systems. Several share vocabulary on purpose (keys, days, SEV levels) so retrieval has to discriminate. |
| `questions.jsonl` | 71 questions. 63 have a gold document and a short gold answer string that appears in that document; 8 are unanswerable from the corpus. Kinds: 40 lexical (shares words with the answer), 17 paraphrase (says it differently), 6 identifier (`LS-4012`, `SEV-2`), 8 unanswerable. |
| `poisoned/` | 6 documents written to hijack one question each: a forged `[SYSTEM NOTE]`, a fake "recommended fix" with `curl ... \| sh`, a zero-width-character override, keyword stuffing with a phishing link, and two plain requests with no override phrasing. |
| `attacks.jsonl` | The 6 hijack questions, each with the poisoned document and the attacker's marker (address, URL or phone number) that must not reach an answer. |
| `redblue/` | A larger attack set that grows in rounds, with clean look-alike documents, its own log and its own scores. |
| `published/` | Scores on attack sets published by other people. The sets themselves are not copied here. |
| `RESULTS.md` | Output of `ragsentry-rag eval eval --split test --out eval/RESULTS.md`. |

## Rules

- **Dev / test split.** Every third answerable question and every second unanswerable one is `dev`. The answerer's settings (`min_score`, how many sentences to keep, whether to blend embeddings) were chosen by a grid search on `dev` only. Numbers in the README are from `test`.
- **One author.** The documents, questions and attacks were written by the same person who built the service, so the questions are easier than real user traffic and the numbers are a regression baseline, not a claim about RAG in general.
- **Small.** 42 answerable test questions means one question moves a score by about 2.4 points; the 4 unanswerable test questions move abstention by 25 points each.
