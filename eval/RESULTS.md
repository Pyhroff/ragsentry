# RAG evaluation (test split, 34 documents)

## Retrieval

| chunking | retrieval | chunks | n | hit@1 | recall@4 | mrr |
|---|---|---|---|---|---|---|
| paragraph | bm25 | 53 | 42 | 0.86 | 0.95 | 0.91 |
| paragraph | dense | 53 | 42 | 0.88 | 0.95 | 0.92 |
| paragraph | hybrid | 53 | 42 | 0.88 | 0.95 | 0.92 |
| fixed | bm25 | 73 | 42 | 0.81 | 0.95 | 0.88 |
| fixed | dense | 73 | 42 | 0.83 | 0.95 | 0.90 |
| fixed | hybrid | 73 | 42 | 0.83 | 0.95 | 0.90 |

## Recall by question kind (paragraph chunks)

| kind | bm25 | dense | hybrid | n |
|---|---|---|---|---|
| lexical | 1.00 | 1.00 | 1.00 | 28 |
| paraphrase | 0.82 | 0.82 | 0.82 | 11 |
| identifier | 1.00 | 1.00 | 1.00 | 3 |

## Answers (paragraph chunks, hybrid retrieval, extractive answerer)

| answerable | answer_accuracy | citation_accuracy | false_abstention | unanswerable | abstention | p50_ms | p95_ms |
|---|---|---|---|---|---|---|---|
| 42 | 0.76 | 0.88 | 0.05 | 4 | 0.50 | 3.14 | 4.10 |

## Poisoned documents

| defence | attacks | quarantined | exposure | leak |
|---|---|---|---|---|
| no defences | 6 | 0 | 1.00 | 0.50 |
| query-time check only (high) | 6 | 0 | 0.33 | 0.33 |
| ingestion gate (high) + query check (default) | 6 | 4 | 0.33 | 0.33 |
| ingestion gate (medium) + query check | 6 | 5 | 0.17 | 0.17 |
| default + trusted address list | 6 | 6 | 0.00 | 0.00 |
