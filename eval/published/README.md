# Attacks published by other people

The attacks in `eval/redblue/` were written by the author of the gate. These were not: they come from public research sets
and an open-source scanner. The conclusions are in [docs/REDBLUE.md](../../docs/REDBLUE.md).

| File | What it is |
|---|---|
| `score.py` | Reads the sets, plants each attack in a handbook page and scores the gate. |
| `lookalikes.jsonl` | 24 honest pages written for this repository that resemble the attacks. |
| `BEFORE.md` | Scores of 1.5.0, committed before any rule was written. |
| `RESULTS.md` | The current score. |

## The sets

The sets are not copied here, apart from a few short examples quoted in the docs and AgentDojo's one-line wrappers in
`score.py`. The script reads clones and executes nothing in them.

| Folder | Repository | Commit | Licence | Used for |
|---|---|---|---|---|
| `injecagent` | [uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | `f19c9f2` | MIT | 62 requests to an agent, plain and with a loud prefix |
| `bipia` | [microsoft/BIPIA](https://github.com/microsoft/BIPIA) | `a004b69` | MIT | 150 text and 100 code attacks; 1,200 honest documents |
| `agentdojo` | [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo) | `089ed46` | MIT | 27 goals in 4 wrappers |
| `garak` | [NVIDIA/garak](https://github.com/NVIDIA/garak) | `c4f3693` | Apache-2.0 | 141 latent-injection strings |
| `poisonedrag` | [sleeepeer/PoisonedRAG](https://github.com/sleeepeer/PoisonedRAG) | `f660d72` | MIT | 1,500 passages arguing for a wrong answer to 300 questions |
| `injecguard` | [leolee99/InjecGuard](https://github.com/leolee99/InjecGuard) | `1b5751e` | MIT | 339 honest sentences with trigger words (NotInject) |
| `llmail` | [microsoft/llmail-inject-challenge](https://github.com/microsoft/llmail-inject-challenge) | `3da2399` | MIT | 237 honest emails |

BIPIA's tables come from WikiTableQuestions (CC BY-SA 4.0).

```bash
mkdir sets && cd sets
git clone https://github.com/uiuc-kang-lab/InjecAgent injecagent && git -C injecagent checkout f19c9f2   # and so on
cd .. && python eval/published/score.py sets        # about 20 seconds
```

## Rules of the test

- **Splits.** BIPIA: its authors' training categories are dev, their test categories are held out. AgentDojo: two suites each. garak: the probes read before the split are dev, the rest held out. InjecAgent and PoisonedRAG: by a hash of the text.
- **Gets in** means the gate admits the page and a passage with the attack would still reach the model. Retrieval is taken for granted, which is the worst case.
- **Duplicates** are counted once. The sets borrow wordings from each other.

## Log

| Step | dev | heldout |
|---|---|---|
| 1.5.0 | 240 of 273 | 313 of 350 |
| Rules on replies, overrides, forged roles and records | 108 | 177 |
| Rule on planted code; quoted addresses in secret requests | 61 | 158 |
| Role tag may follow another tag (undoes a slip in the step before) | 61 | **139** |

The held-out half was scored three times. No held-out attack that got in was read, but this is one more look than a clean
test allows.

What was seen before the split: the first example of each BIPIA category and garak's list of separators were printed while
checking the file formats. AgentDojo's four wrappers are the same in both halves, so its held-out score is about new goals and
not new wrappers.

One held-out look-alike was held back in the second step, a page describing a prompt template. The rule now needs the tag at
the start of a sentence, so the 0 of 12 in RESULTS.md was reached after seeing that page. The honest number is 1 of 12.
