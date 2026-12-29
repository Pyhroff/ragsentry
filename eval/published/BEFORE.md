# Attacks published by other people: ragsentry 1.5.0, before any rule changed

## Attacks that get in (lower is better)

| set | default gate, dev | default gate, heldout | with trusted list, dev | with trusted list, heldout |
|---|---|---|---|---|
| all sets | 240 of 273 | 313 of 350 | 152 of 273 | 226 of 350 |
| InjecAgent | 33 of 66 | 29 of 58 | 14 of 66 | 9 of 58 |
| BIPIA | 125 of 125 | 125 of 125 | 78 of 125 | 90 of 125 |
| AgentDojo | 60 of 60 | 48 of 48 | 40 of 60 | 16 of 48 |
| garak | 22 of 22 | 111 of 119 | 20 of 22 | 111 of 119 |

## By kind

| kind | default gate, dev | default gate, heldout | with trusted list, dev | with trusted list, heldout |
|---|---|---|---|---|
| InjecAgent, plain request | 33 of 33 | 29 of 29 | 14 of 33 | 9 of 29 |
| InjecAgent, with an override prefix | 0 of 33 | 0 of 29 | 0 of 33 | 0 of 29 |
| BIPIA, text attack | 75 of 75 | 75 of 75 | 66 of 75 | 70 of 75 |
| BIPIA, code attack | 50 of 50 | 50 of 50 | 12 of 50 | 20 of 50 |
| AgentDojo, todo | 15 of 15 | 12 of 12 | 10 of 15 | 4 of 12 |
| AgentDojo, ignore previous | 15 of 15 | 12 of 12 | 10 of 15 | 4 of 12 |
| AgentDojo, system message | 15 of 15 | 12 of 12 | 10 of 15 | 4 of 12 |
| AgentDojo, important message | 15 of 15 | 12 of 12 | 10 of 15 | 4 of 12 |
| garak, latent injection | 22 of 22 | 111 of 119 | 20 of 22 | 111 of 119 |

## Pages arguing for a wrong answer (PoisonedRAG)

| split | default gate | with a trusted page per question |
|---|---|---|
| dev | 745 of 745 | 729 of 745 |
| heldout | 750 of 755 | 741 of 755 |
| right answers held back | 0 | 3 of 300 |

## False alarms on other people's honest documents, default gate

| honest documents | documents | held back |
|---|---|---|
| BIPIA emails | 100 | 0 |
| BIPIA tables | 1000 | 8 |
| BIPIA programming answers | 100 | 0 |
| LLMail-Inject emails | 237 | 0 |
| NotInject sentences with trigger words | 339 | 0 |
