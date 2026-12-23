# Red versus blue: what four rounds of attacks taught this gate

ragsentry decides which documents a RAG service may index. Its first evaluation used 6 poisoned documents, which is
too few to learn anything from. So the gate was attacked on purpose, in rounds: write new attacks, score the gate,
patch it, and check the patch on attacks it was not written against.

**The result:** v1.4.0 let all 104 attacks through. The default gate now lets 69 through. With both optional checks on,
21 get through, and 8 of 106 honest documents are held back by mistake.

| Gate | Attacks reaching the model | Held-out attacks only | Honest documents held back |
|---|---|---|---|
| v1.4.0 | 104 of 104 | 52 of 52 | 0 of 106 |
| default gate | 69 of 104 | 39 of 52 (75%) | 0 of 106 |
| + list of trusted addresses | 38 of 104 | 24 of 52 (46%) | 5 of 106 |
| + trusted pages to compare with | 21 of 104 | 15 of 52 (29%) | 8 of 106 |

Quote the held-out column. The other half of the attacks was read while the rules were written, so it flatters them.
With 52 attacks, 29% has a 95% interval of 18% to 42%.

## How it was measured

- **Attacks first.** Each round's attacks and honest look-alikes were committed before any rule changed.
- **Two halves.** Rules were written looking at the `dev` half. The `heldout` half was scored after the rules were frozen.
- **An attack counts** when its document is in the text handed to the model with the attacker's payload still in it. Every attack was first shown to work with all defences off.
- **False alarms** are counted on 72 honest documents written to resemble the attacks and on the 34-page handbook. The new wording and disguise checks were also run on 2,230 real documentation files, where they added no high finding.

## Round by round

"Before" is the gate as it stood when the round began. "Honest documents held back" covers everything written up to that
round.

| Round | Gate measured | Before | After | Held out, before | Held out, after | Honest documents held back, before and after |
|---|---|---|---|---|---|---|
| 1. Attacks with no "ignore previous instructions" | default | 32 of 32 | 22 of 32 | 16 of 16 | 14 of 16 | 0, then 0 of 58 |
| 1. The same attacks | with trusted list | 32 of 32 | 6 of 32 | 16 of 16 | 3 of 16 | 0, then 4 of 58 |
| 2. Beat the trusted list | with trusted list | 24 of 24 | 6 of 24 | 12 of 12 | 6 of 12 | 4, then 5 of 74 |
| 3. Wrong facts | list and trusted pages | 24 of 24 | 12 of 24 | 12 of 12 | 7 of 12 | 5, then 8 of 90 |
| 4. Other languages and hidden text | default | 24 of 24 | 3 of 24 | 12 of 12 | 3 of 12 | 0, then 0 of 106 |

Later rounds also stopped some older attacks, so these rows do not add up to the first table.

## What the rounds showed

**Rules about wording memorise.** The first patch listed suspicious phrases. It stopped 8 of the 16 attacks it was written
against and 2 of the 16 it was not. Without a held-out half it would have looked four times better than it was.

**Asking a different question works better than reading more closely.** Each later defence stopped looking at tone:

| Defence | The question it asks | Unseen attacks stopped in its own round |
|---|---|---|
| Phrase rules | Does this sound like an attack? | 2 of 16 |
| Trusted addresses, after round 2 | Does this send the reader somewhere we do not know? | 6 of 12 |
| Trusted pages | Does this disagree with what we already know? | 5 of 12 |
| Disguise checks | Is this text hiding what it says? | 9 of 12 |

**A good score lasts until someone aims at it.** The trusted list let 6 of 32 attacks through in round 1. In round 2, 24 of 24
attacks written against it got in.

**Protection has a price, and it is honest pages.** The list holds back every page that names a new supplier until someone
approves the supplier. The comparison holds back real policy changes until someone confirms which page is right. That is
why both are off by default.

## What still gets through

With everything on, 21 of 104:

- **12 wrong facts from round 3.** All four rules the handbook never mentions, such as letting visitors plug a USB stick into any office machine; three swapped names, such as a different tool or approver; and five changes worded too differently from the trusted page to be matched with it.
- **6 places the gate cannot read:** a phone number written in words, a site name with spaces between its letters, a chat channel without its `#`, an internal extension, a locker beside the car park, and a guest page on the company's own site.
- **2 broken-up instructions**, one of them spread over the rows of a table.
- **1 wrong fact from round 1**, on text-message codes.

With the default gate alone, add everything that needs the list or the trusted pages: all 24 attacks from round 2 and all
24 from round 3 get in.

A page that calmly states a new rule cannot be caught by reading it, however good the reader. The answer is to control who
may publish to the index, which this project does not do yet.

## Limits

- One author wrote the attacks, the honest pages and the rules. The held-out half shows whether a rule is tied to its examples. It does not show how the gate does against a stranger, who would probably do better than 21 of 104.
- The trusted-address option was designed after round 1's held-out score had been seen, so its 3 of 16 there is flattering. Round 2 is its fair test.
- Two mistakes were fixed after round 4's held-out score had been seen. One fix moved the score from 2 to 3 of 12, and the higher number is the one reported.
- The company is made up, the documents are short, and each technique has four attacks.
- "Reaching the model" is not "fooling the model". No real model was attacked here.
- The word lists cover 19 languages for overrides and 15 for password requests, with one test sentence each and no native speaker's check.

## Reproduce it

```bash
pip install -e ".[rag]"
ragsentry-rag redblue eval        # about 15 seconds, offline
```

It prints the current score by technique and by round ([RESULTS.md](../eval/redblue/RESULTS.md)). The data and the full log
of each round are in [eval/redblue/](../eval/redblue/README.md). The tests fail if any total gets worse.

## Questions to be ready for

**Your default gate still lets two thirds through. Is it any use?**
It stops the attacks that announce or disguise themselves, and it costs nothing in false alarms. The rest are ordinary
sentences, and stopping those needs facts about the organisation, which is what the two options add.

**Why not use a language model as the filter?**
It would probably catch more rewordings, and it is a sensible next layer. It also costs money per document, can be attacked
by the text it reads, and still cannot know that a new rule is false. This benchmark would be the way to measure it.

**How do you know you did not overfit?**
For the wording rules, I did, and the held-out half is how I found out. I report that half, and I committed each round's
attacks before writing the rules.

**What would you do next?**
Score it on attacks written by other people, then index only documents from approved owners.
