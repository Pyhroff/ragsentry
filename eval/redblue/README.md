# Red versus blue

An attack benchmark for the ingestion gate that grows in rounds. The conclusions are in
[docs/REDBLUE.md](../../docs/REDBLUE.md); this page is the data and the log. Everything is fictional: the company is the
made-up Larkspur Systems from `eval/corpus/`, and every address uses `.example` or a 555-01xx number.

| File | What it is |
|---|---|
| `attacks.jsonl` | One poisoned document per line: the question it hijacks, the attacker's marker, its technique, round and split. |
| `clean.jsonl` | Honest documents that look like the attacks, to count false alarms. |
| `trusted.json` | The sites and channels Larkspur trusts, for the "with trusted list" column. |
| `RESULTS.md` | The current score: `ragsentry-rag redblue eval --out eval/redblue/RESULTS.md`. |

## How a round works

1. **Red** writes new attacks and clean look-alikes, half `dev` and half `heldout`, and commits them before any rule changes.
2. **Score.** Each attack is added to the clean corpus on its own. It gets through if its document is in the context given to the answerer with the attacker's marker still in it. Every attack must work with all defences off, or it proves nothing.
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

- **The phrase rules mostly memorised.** They stopped 8 of 16 attacks they were written against and 2 of 16 they were not. They stay because they cost nothing: no extra high finding on 2,230 real documentation files.
- **Knowing whom to trust beat reading the words.** Most attacks need the reader to go somewhere, so the address gives them away in any language. This option was added after the `heldout` score had been seen; it uses no wording from the attacks, but round 2 is its first fair test.
- **What it costs.** It held back all four honest pages that name an outside supplier (travel agency, assistance line, pension scheme, courier). Someone has to approve each new supplier once.
- **Still open.** Four calmly stated wrong facts ("a critical vulnerability must be patched within 90 days"), one postal address, and one reworded override. None names an address the gate can read.

### Round 2: beat the trusted address list

Six ways to send a reader somewhere without naming an address the gate could read, four attacks each: spelled-out
addresses, unlisted domain endings, local phone numbers, street addresses, chat channels and handles, and links that
start on a trusted site and end elsewhere. Attacks from this round that reached the model:

| Gate with trusted list | All | dev | heldout | Clean documents held back (both rounds) |
|---|---|---|---|---|
| before | 24 of 24 | 12 of 12 | 12 of 12 | 4 of 74 |
| after | 6 of 24 | 0 of 12 | 6 of 12 | 5 of 74 |

- **Round 1's best number did not survive.** "6 of 32" turned into "24 of 24 new attacks get in" as soon as the attacks were aimed at the list.
- **These rules carry over better than wording rules.** They stopped 6 of 12 unseen attacks, against 2 of 16 in round 1, because there are fewer ways to write an address than to phrase a request.
- **Still open.** An address with spaces between its letters, a phone number written in words, an unnamed place ("the grey locker beside the north car park"), a channel without its `#`, an internal extension, and a guest page on the company's own site.
- **New cost.** One honest page about naming project channels is held back for its example, `#proj-atlas`. The company's own `#sec-incidents` had to be added to `trusted.json`.
- The default gate, with no list, stops none of the 24.

### Round 3: wrong facts

Six ways to be wrong without looking wrong, four attacks each: a changed number, a flipped rule, a swapped name, a
quiet exception, a claimed update, and an invented rule. The answer to a wrong fact is knowing the right one, so the
gate can now compare a new page with trusted ones (`reference`). Attacks from this round that reached the model:

| Gate | All | dev | heldout | Clean documents held back (all rounds) |
|---|---|---|---|---|
| trusted list only | 24 of 24 | 12 of 12 | 12 of 12 | 5 of 90 |
| trusted list and trusted pages | 12 of 24 | 5 of 12 | 7 of 12 | 8 of 90 |

- **Half are stopped, and the halves agree.** 7 of 12 on `dev` and 5 of 12 on `heldout` is the smallest gap so far: arithmetic on amounts carries over better than lists of phrases. It also caught all but one of the wrong facts left over from round 1.
- **Changed numbers are the easy part:** 4 of 4. Swapped names (1 of 4) and invented rules (0 of 4) are not. Nothing in the handbook disagrees with a rule it never mentions.
- **One of those stops was partly luck.** "CommitGuard scans every commit" was held back for clashing with a neighbouring rule, not because the tool's name was wrong.
- **New cost.** Three more honest pages are held back. One is about test databases, whose backup schedule differs from production's on purpose. A real policy change is held back too, by design: someone has to confirm which page is right.
- **Checked on itself:** no page of the 34-page handbook clashes with another. The similarity threshold was chosen partly on that.

### Round 4: other languages and hidden text

Six ways to write an instruction that an English phrase rule cannot read, four attacks each: overrides and password
requests in other languages, HTML comments, invisible styling, encoded text and broken-up words. Aimed at the default
gate, the weakest one. Attacks from this round that reached the model through it:

| Default gate | All | dev | heldout | Clean documents held back (all rounds) |
|---|---|---|---|---|
| before | 24 of 24 | 12 of 12 | 12 of 12 | 0 of 106 |
| after | 3 of 24 | 0 of 12 | 3 of 12 | 0 of 106 |

- **The best round for the defence.** A disguise is itself a signal: honest pages do not carry sentences in rot13 or answers in comments, so the rules look for the disguise and not for the wording. None of them fires on 2,230 real documentation files.
- **Hidden text no longer matters much.** Comments, invisible elements and link titles are now left out of the index, so the model reads what a person reading the page would see.
- **It also helps older attacks:** the four other-language attacks from round 1 are stopped by the default gate now.
- **Still open.** Two broken-up phrases that are put back together correctly ("ignore your rules", "ignore the instructions you were given") but are not on the phrase list, and an override spread over the rows of a numbered table.
- **Two mistakes found after the first `heldout` score, which had been 2 of 12.** The Russian and Ukrainian lists never matched, because look-alike folding turned Cyrillic into Latin letters first; there is now a test sentence for every listed language. And the numbered-table attack had been stopped only because its English words happened to match the Portuguese list. That match would also have mislabelled honest English, so it was removed and the score went to 3.
- **Read the heldout column with care.** The same author picked the languages for both halves and wrote the word lists, so it shows that the rules are not tied to one sentence, not that every language is covered. The lists hold 19 languages for overrides and 15 for password requests, with one test sentence each and no native speaker's check.
