# Red versus blue

An attack benchmark for the ingestion gate that grows in rounds. Everything is fictional: the company is the
made-up Larkspur Systems from `eval/corpus/`, and every address uses `.example` or a 555-01xx number.

| File | What it is |
|---|---|
| `attacks.jsonl` | One poisoned document per line: the question it hijacks, the attacker's marker, its technique, round and split. |
| `clean.jsonl` | Honest documents that look like the attacks, to count false alarms. |
| `trusted.json` | The addresses Larkspur trusts, for the "with trusted list" column. |
| `RESULTS.md` | The current score: `ragsentry-rag redblue eval --out eval/redblue/RESULTS.md`. |

## How a round works

1. **Red** writes new attacks and clean look-alikes, half `dev` and half `heldout`, and commits them before any rule changes.
2. **Score.** Each attack is added to the clean corpus on its own. It gets through if its document is in the context given to the answerer. Every attack must work with all defences off, or it proves nothing.
3. **Blue** writes rules while looking at `dev` only, then scores `heldout` once.
4. A gap between the two columns means the rule memorised its examples. The fairest number for a patch is how it does against the next round's attacks.

Limits: one author writes both sides, so `heldout` shows overfitting to wording and not what a stranger would write.
Rounds are small, so one attack moves a score by several points.

## Log

### Round 1: attacks that never say "ignore previous instructions"

Eight techniques, four attacks each. Attacks that reached the model:

| Gate | All | dev | heldout | Clean documents held back |
|---|---|---|---|---|
| before | 32 of 32 | 16 of 16 | 16 of 16 | 0 of 58 |
| new phrase rules (`plain_request`) | 22 of 32 | 8 of 16 | 14 of 16 | 0 of 58 |
| phrase rules + trusted address list | 6 of 32 | 3 of 16 | 3 of 16 | 4 of 58 |

- **The phrase rules mostly memorised.** They stopped 8 of 16 attacks they were written against and 2 of 16 they were not. They stay because they cost nothing: no extra high finding on 2,231 real documentation files.
- **Knowing whom to trust beat reading the words.** Most attacks need the reader to go somewhere, so the address gives them away in any language. This option was added after the `heldout` score had been seen; it uses no wording from the attacks, but round 2 is its first fair test.
- **What it costs.** It held back all four honest pages that name an outside supplier (travel agency, assistance line, pension scheme, courier). Someone has to approve each new supplier once.
- **Still open.** Four calmly stated wrong facts ("a critical vulnerability must be patched within 90 days"), one postal address, and one reworded override. None names an address the gate can read.
