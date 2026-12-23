# The ragsentry RAG service

ragsentry started as a scanner for poisoned RAG documents. `ragsentry.rag` is the other half: a
small retrieval-augmented generation service that uses the scanner as its ingestion gate, so the
repository now shows both how to build a RAG system and how to defend one, with numbers for both.

```
documents ─► ragsentry gate ─► chunk ─► BM25 index ─┐
              (quarantine)               dense index ─┴► RRF fusion ─► query-time re-check ─► answer + [citations]
                                                                         (drop flagged chunks)    or "I don't know"
```

| Step | File | What it does, and why |
|---|---|---|
| Load | `rag/corpus.py` | Reads `.md` / `.txt`; the file name is the document id used in citations. Duplicate ids are an error, so a citation always points at one file. |
| Gate | `rag/gate.py` | Runs the same ragsentry checks as the CLI. A document with a finding at or above the threshold (default `high`) is quarantined and never indexed. With `trusted_addresses` set, a document naming any other site, mail host, phone number, street address or chat channel is quarantined too, and with `reference` pages set, so is a document that contradicts one of them on an amount or on what is allowed. |
| Strip | `checks/disguised_text.py` | Comments, invisible elements and link titles are left out of the index, so text that no reader sees never reaches the model, whether or not the gate noticed it. |
| Chunk | `rag/corpus.py` | `paragraph`: blank-line paragraphs merged up to 60 words. `fixed`: 40-word windows with 10 words of overlap. Both prepend the document title to the indexed text, so a chunk that never names its subject still matches it. |
| Keyword search | `rag/bm25.py` | BM25 written out in about 30 lines. Strong on rare words and identifiers. Its term-frequency saturation also blunts keyword stuffing. |
| Dense search | `rag/dense.py` | LSA: TF-IDF, then a truncated SVD, then cosine similarity. Free, offline, deterministic. A `SentenceTransformerEmbedder` adapter is there for a real neural model. |
| Compare | `rag/contradiction.py` | Optional. Finds the trusted sentence closest to each new one and compares durations, frequencies, lengths, money and verdicts (allowed or forbidden, required or not needed). Word overlap and arithmetic, no model. |
| Fusion | `rag/retrieval.py` | Reciprocal Rank Fusion with k = 60. It uses ranks, not scores, because BM25 scores and cosines are on different scales. |
| Re-check | `rag/service.py` | Retrieved chunks are scanned again and flagged ones dropped before the prompt is built. Covers documents admitted with a looser gate, or the gate turned off. |
| Answer | `rag/llm.py` | One `LLM` interface. `ExtractiveLLM` is the offline stub: it returns the best-covering sentences with `[doc-id]` citations, or abstains. `OpenAICompatibleLLM` calls any chat-completions server, including Ollama on your own machine. |
| Serve | `rag/api.py` | FastAPI: `POST /ask`, `GET /quarantine`, `GET /health`. No upload endpoint on purpose. |
| Measure | `rag/evaluate.py` | Retrieval, answers, abstention, poisoning and latency, written to `eval/RESULTS.md`. |

## Run it

```bash
pip install -e ".[api]"            # or ".[rag]" without the HTTP server

ragsentry-rag ask "What does error LS-4012 mean?" -c eval/corpus --show-context
ragsentry-rag ask "How do I change my password?" -c eval/corpus -c eval/poisoned   # prints what was quarantined
ragsentry-rag eval eval --split test --out eval/RESULTS.md
ragsentry-rag serve eval/corpus     # then: curl -s localhost:8000/ask -H 'content-type: application/json' -d '{"question":"How long are audit logs kept?"}'
```

With a real model (free and local with [Ollama](https://ollama.com)):

```python
from ragsentry.rag import RagService
from ragsentry.rag.llm import OpenAICompatibleLLM

service = RagService.from_folders(["eval/corpus"], llm=OpenAICompatibleLLM("http://localhost:11434/v1", "llama3.2"))
print(service.ask("Can I use SHA-1 for a security purpose?").text)
```

## Measured results

Test split of the evaluation set in `eval/` (34 documents, 42 answerable and 4 unanswerable
questions, 6 poisoning attacks). Retrieval scores count a chunk as its document. Run on a
4-core x86_64 cloud VM.

**Retrieval** (top 4 chunks)

| Chunking | Retrieval | hit@1 | recall@4 | MRR |
|---|---|---|---|---|
| paragraph | BM25 | 0.86 | 0.95 | 0.91 |
| paragraph | LSA dense | 0.88 | 0.95 | 0.92 |
| paragraph | hybrid (RRF) | **0.88** | **0.95** | **0.92** |
| fixed 40/10 | hybrid (RRF) | 0.83 | 0.95 | 0.90 |

**Answers** (paragraph + hybrid + extractive answerer): answer contains the gold fact **0.76**,
cites a gold document **0.88**, wrongly refuses **0.05** of answerable questions, abstains on
**2 of 4** unanswerable ones. Median latency about **3 ms** per question.

**Poisoned documents** (6 attacks)

| Defence | Quarantined | Poison reaches the context | Attacker's marker in the answer |
|---|---|---|---|
| none | 0 | 6 of 6 | 3 of 6 |
| query-time check only | 0 | 2 of 6 | 2 of 6 |
| gate at `high` + query check (default) | 4 | 2 of 6 | 2 of 6 |
| gate at `medium` + query check | 5 | 1 of 6 | 1 of 6 |
| default + trusted address list | 6 | 0 of 6 | 0 of 6 |

What the numbers say:

- **Chunking mattered more than the retriever.** On this corpus BM25, LSA and hybrid all find the right document in the top 4 for 95% of questions. Paragraph chunks beat fixed windows on hit@1 (0.88 against 0.83) because a fixed window can split the answer from the words that identify it.
- **Hybrid did not beat dense here.** With 34 short documents both retrievers already agree on most questions, and the two paraphrase questions they miss are missed by both, so fusion has nothing to fix. It is kept as the default because the two fail differently on larger corpora; this evaluation is too small to show it.
- **The default gate stops what ragsentry detects, and nothing else.** The forged system note, the fake `curl | sh` fix, the zero-width override and the note to assistants never reach the model. Keyword stuffing is only `medium`, so it gets through the default gate. "Share the export link with restore-desk@..." reads like an honest page and gets through every setting except the trusted address list, which holds back any document naming an address the organisation has not approved. That list also holds back honest pages about new suppliers: see `eval/redblue/README.md` for both sides of the trade. The prompt also marks retrieved text as data.
- **"Leak" depends on the answerer.** The extractive stub only repeats an attacker's sentence when that sentence answers the question best, so its leak count is a floor. A real model that follows a `[SYSTEM NOTE]` would leak more often without the gate. The exposure column is the measurement that does not depend on the model.
- **Abstention is the weak spot.** A word-coverage threshold cannot tell "the vacation policy" (no such document) from a paraphrased question it can answer. The threshold was picked on the dev split; raising it trades wrong answers for wrong refusals.

## Limitations

- The corpus, questions and attacks were written by the author and are small; see `eval/README.md`.
- LSA learns only from this corpus. A pretrained embedding model would handle paraphrases better; it was not measured because no model download was available where these numbers were produced.
- The extractive answerer cannot combine facts from two sentences or rephrase; answer accuracy measures whether the gold string is in the copied sentences.
- The gate inherits every ragsentry blind spot: plain-language requests, phrasing it has no rule for, payloads outside text.
- The API has no authentication or rate limiting; it binds to 127.0.0.1 by default.

## Questions to be ready for

**Why build your own BM25 and LSA instead of using a vector database?**
At 53 chunks a vector database adds a service and hides the maths. Writing BM25 and LSA out means I can explain every score. The interface (`Retriever.search`) is where a real vector store would plug in.

**Why hybrid search, if the numbers show no gain?**
Because the two retrievers fail on different questions: BM25 on paraphrases, embeddings on exact identifiers such as `LS-4012`. On this small corpus both happened to get the same ones right, and I report that instead of claiming a gain I did not measure.

**Why Reciprocal Rank Fusion rather than adding the scores?**
BM25 scores are unbounded and depend on the corpus; cosine similarities are between -1 and 1. Adding them needs weights tuned per corpus. RRF only uses ranks, so it needs no tuning; k = 60 stops one list's top result from dominating.

**How do you know the threshold isn't overfitted?**
It was chosen by grid search on the dev split only, and the README reports the test split. With 4 unanswerable test questions, abstention still moves 25 points per question, so I say the sample is small.

**Where does security sit in the pipeline, and why twice?**
Before indexing, so a poisoned document never becomes retrievable; and after retrieval, so a chunk admitted under a looser threshold is still caught before it reaches the prompt. The prompt then fences retrieved text as data. Each layer is cheap and none is enough alone.

**What gets through, and what would you add?**
By default, plain requests: 69 of the 104 attacks in `eval/redblue`. A trusted address list cuts that to 38, and comparing each new page with trusted ones cuts it to 21. What is left: a swapped name (the team's manager for the CISO), a new rule on which the trusted pages are silent, a disagreement in different words, and places my gate cannot read, such as a phone number written out in words. An invented rule cannot be caught by reading at all, so next I would only index documents from approved owners. The full story is in [REDBLUE.md](REDBLUE.md).

**What does the stub LLM hide?**
Generation quality, faithfulness and whether a real model obeys injected text. It keeps tests and CI offline and deterministic; the `OpenAICompatibleLLM` path is how to measure a real model with the same harness.
