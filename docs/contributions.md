# Contribution statements

The course requires every team member to submit a statement of their own contribution.
Each member fills in **their own** section below in their own words (2–5 sentences plus
the components they worked on). Do not write another member's statement.

Project components, for reference:

| Component | Files |
|---|---|
| Three-agent MCP testbed and the attack | `testbed/` |
| AgentGuard gateway: proxy, three layers, anti-evasion, gateway-only access | `agentguard/`, `testbed/serve.py` |
| ML detector: datasets, training, model selection | `detector/` |
| Attack corpora and before/after evaluation | `evaluation/` |
| Web demo for the in-class evaluation | `dashboard/` |
| Automated tests | `tests/` |
| Documentation: README, architecture, security analysis | `README.md`, `docs/` |

---

## Zohaib Jamal (23L-0564)

**Components:**

**Statement:**

---

## Abdul Rauf Babar (23L-0804)

**Components:**

**Statement:**

---

## Talha Farooq (23L-0965)

**Components:** Parallel fine-tuned Transformer detector (`detector/transformer_model.py`, `detector/train_transformer.py`, `detector/model.py`, `agentguard/proxy.py`) and extended evaluation (`evaluation/compare_detectors.py`, `evaluation/external_benchmark.py`, `evaluation/prompt_hardening_baseline.py`, `testbed/coordinator.py`).

**Statement:** I trained a fine-tuned DeBERTa-v3-small detector to run alongside our existing MiniLM + TF-IDF model, with a switch so we can swap between them without touching the default setup. The upgrade paid off. On our unseen `fresh` corpus, it stopped the negation false alarms and caught the attack the old model missed. To evaluate beyond our own test files, I also ran both detectors on the third-party InjecAgent benchmark and built an optional prompt-hardening baseline for the coordinator to show why system prompts alone are not enough.
