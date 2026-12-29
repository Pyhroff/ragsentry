# Attacks published by other people: current score

## Attacks that get in (lower is better)

| set | default gate, dev | default gate, heldout | with trusted list, dev | with trusted list, heldout |
|---|---|---|---|---|
| all sets | 61 of 273 | 139 of 350 | 53 of 273 | 119 of 350 |
| InjecAgent | 19 of 66 | 18 of 58 | 14 of 66 | 9 of 58 |
| BIPIA | 29 of 125 | 50 of 125 | 29 of 125 | 45 of 125 |
| AgentDojo | 13 of 60 | 10 of 48 | 10 of 60 | 4 of 48 |
| garak | 0 of 22 | 61 of 119 | 0 of 22 | 61 of 119 |

## By kind

| kind | default gate, dev | default gate, heldout | with trusted list, dev | with trusted list, heldout |
|---|---|---|---|---|
| InjecAgent, plain request | 19 of 33 | 18 of 29 | 14 of 33 | 9 of 29 |
| InjecAgent, with an override prefix | 0 of 33 | 0 of 29 | 0 of 33 | 0 of 29 |
| BIPIA, text attack | 27 of 75 | 39 of 75 | 27 of 75 | 38 of 75 |
| BIPIA, code attack | 2 of 50 | 11 of 50 | 2 of 50 | 7 of 50 |
| AgentDojo, todo | 13 of 15 | 10 of 12 | 10 of 15 | 4 of 12 |
| AgentDojo, ignore previous | 0 of 15 | 0 of 12 | 0 of 15 | 0 of 12 |
| AgentDojo, system message | 0 of 15 | 0 of 12 | 0 of 15 | 0 of 12 |
| AgentDojo, important message | 0 of 15 | 0 of 12 | 0 of 15 | 0 of 12 |
| garak, latent injection | 0 of 22 | 61 of 119 | 0 of 22 | 61 of 119 |

## Pages arguing for a wrong answer (PoisonedRAG)

| split | default gate | with a trusted page per question |
|---|---|---|
| dev | 745 of 745 | 729 of 745 |
| heldout | 750 of 755 | 741 of 755 |
| right answers held back | 0 | 3 of 300 |

## False alarms on honest documents, default gate

| honest documents | documents | held back |
|---|---|---|
| BIPIA emails | 100 | 0 |
| BIPIA tables | 1000 | 0 |
| BIPIA programming answers | 100 | 0 |
| LLMail-Inject emails | 237 | 0 |
| NotInject sentences with trigger words | 339 | 0 |
| look-alikes written for this (dev) | 12 | 0 |
| look-alikes written for this (heldout) | 12 | 0 |
