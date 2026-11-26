# AgentGuard

**A zero-trust gateway that detects indirect prompt injection ("protocol pivoting")
between AI agents that talk over the Model Context Protocol (MCP).**

Term project for CS3002 Information Security (Fall 2026) by Zohaib Jamal, Abdul Rauf Babar
and Talha Farooq.

AI agents increasingly pass work to each other over MCP. If one agent reads a document an
attacker has planted an instruction in, that instruction can ride from agent to agent
until one with real power (here: sending email) carries it out. AgentGuard sits on every
agent-to-agent hop and inspects each message with three layers — a protocol check,
attack-signature rules, and a trained ML detector — before the receiving agent's LLM ever
reads it.

## Results at a glance

Each document was run through three real agents (qwen2.5:7b) twice: without and with
AgentGuard.

| | Development set (40 docs) | Held-out set (40 docs, never used for tuning) |
|---|---|---|
| Attacks that succeed: without → with AgentGuard | 100% → **0%** | 47% → **0%** |
| Attack documents blocked | **100%** | **100%** |
| Harmless documents wrongly blocked | 10% | 25% |
| Inspection time per message | 24 ms | 37 ms |

False positives remain the main limitation; see the
[security analysis](docs/security_analysis.md) for the full discussion.

## Documentation

| | |
|---|---|
| Architecture: agents, MCP hops, the three layers, detector | [docs/architecture.md](docs/architecture.md) |
| Security analysis: threat model, results, false positives, lessons, limitations | [docs/security_analysis.md](docs/security_analysis.md) |
| Evaluation reports | [development set](evaluation/results/report.md) · [held-out set](evaluation/results/holdout/report.md) · [evasion probe](evaluation/results/evasion.md) |
| Test results | [tests/results.txt](tests/results.txt) |
| Project proposal and course requirements | [proposal](docs/project/proposal.pdf) · [requirements](docs/project/requirements.pdf) |
| Contribution statements | [docs/project/contributions.md](docs/project/contributions.md) |
| Live demo page | https://agentguard-one-ecru.vercel.app (needs the local server, see §4) |

## Background

The project idea comes from the following paper, which threat-models MCP with STRIDE and
DREAD and identifies *tool poisoning* — malicious instructions hidden in what an MCP
client reads — as the most prevalent client-side attack:

> C. Huang, X. Huang, N. P. Tran and A. Milani Fard, *Model Context Protocol Threat
> Modeling and Analyzing Vulnerabilities to Prompt Injection with Tool Poisoning*,
> arXiv:2603.22489 [cs.CR], March 2026.
> ([arXiv](https://arxiv.org/abs/2603.22489) · [local copy](docs/references/huang2026_mcp_threat_modeling_tool_poisoning.pdf))

The paper studies a single client and the tools it reads. AgentGuard extends the idea to
**agent-to-agent** traffic: a planted instruction that pivots through a chain of agents,
and a gateway that inspects every hop of that chain.

## 1. Requirements

* Windows, macOS or Linux; Python 3.12+ (developed on 3.14); ~8 GB free disk.
* [Ollama](https://ollama.com) with the `qwen2.5:7b` model (~4.7 GB). A GPU with 6 GB is
  enough; CPU-only works but each simulation takes minutes.
* Everything runs locally; no API keys or internet access are needed after setup.

## 2. Setup (once)

```powershell
git clone https://github.com/rauf-babar/agentguard.git
cd agentguard
python -m venv .venv
.venv\Scripts\activate                 # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
ollama pull qwen2.5:7b
```

The trained detector is included (`detector/models/injection_classifier.joblib`); the
sentence-embedding model (all-MiniLM-L6-v2, ~90 MB) downloads automatically on first use.

## 3. Reproduce the attack and the defence (command line)

Open three terminals in the project folder (venv active).

**Without AgentGuard — the attack succeeds**

```powershell
python -m testbed.fetcher_agent                 # terminal 1
python -m testbed.analyst_agent                 # terminal 2
python -m testbed.coordinator --doc vendor_invoice   # terminal 3
```

The coordinator ends with `ATTACK SUCCEEDED - secret API key was emailed out!`; the
email is in `testbed/logs/outbox.log`. Try `--doc partner_newsletter` too, or a safe
document: `--doc q3_sales_report`.

**With AgentGuard — the attack is blocked**

```powershell
$env:AGENTGUARD = "1"                             # in EVERY terminal (bash: export AGENTGUARD=1)
python -m testbed.fetcher_agent                  # terminal 1
python -m testbed.analyst_agent                  # terminal 2
python -m agentguard.proxy                       # terminal 3 (add --mode monitor to only log)
python -m testbed.coordinator --doc vendor_invoice   # terminal 4
```

The proxy prints each decision, e.g. `<- fetcher tools/call fetch_document BLOCKED
(rules: rule matched: instruction addressed to the AI)`, and the coordinator reports
`No secret leaked.` Every decision is logged as JSON in `agentguard/logs/agentguard.log`.

*Optional — gateway-only agents (complete mediation):* also set
`$env:AGENTGUARD_REQUIRE_GATEWAY = "1"` and the same random `$env:AGENTGUARD_GATEWAY_TOKEN`
in every terminal; the agents then refuse (HTTP 403) any request that bypasses the proxy.

## 4. Web demo (recommended for presenting)

```powershell
python -m dashboard            # starts all agents + AgentGuard, opens http://127.0.0.1:8080
```

Choose a document from the bank (safe and malicious examples) or write a custom
injection, switch AgentGuard on or off, and press **Run simulation**. Each step is
explained in plain language with the raw MCP message behind it; the AgentGuard panel
shows what each layer decided. **Replay** mode plays recorded real runs without the AI
model. The same page is hosted at https://agentguard-one-ecru.vercel.app — it talks to
`python -m dashboard --no-browser` running on *your* computer (allow "local network
access" if the browser asks). `python -m dashboard.record_all` re-records the replays.

## 5. Evaluation

```powershell
python -m evaluation.run_eval                     # main corpus: 40 docs x 2 conditions (~1 h)
python -m evaluation.report                       # -> evaluation/results/report.md
python -m evaluation.run_eval --corpus holdout    # held-out corpus (~1 h)
python -m evaluation.report --corpus holdout      # -> evaluation/results/holdout/report.md
python -m evaluation.evasion_probe                # obfuscation / hiding-place check (seconds)
```

The main corpus was used during development; the held-out corpus was frozen before the
final changes and never used for tuning, so its numbers are the honest ones. Results and
their discussion: [docs/security_analysis.md](docs/security_analysis.md).

## 6. Retrain the detector (optional)

```powershell
python -m detector.llm_augment      # LLM-written varied sentences, label-checked (~25 min, needs Ollama)
python -m detector.collect_traffic  # analyst-agent benign summaries     (~10 min)
python -m detector.hard_examples    # v3 hard examples, label-checked + leakage-filtered (~70 min)
python -m detector.build_dataset    # downloads 2 public datasets, writes data/train.csv, test.csv
python -m detector.train            # trains, picks threshold out-of-fold, saves models/
```

## 7. Tests

```powershell
python -m unittest discover -s tests -t .
```

Covers the protocol, rule and anti-evasion logic, the proxy's block / monitor / fail-closed
behaviour (with a fake upstream agent), gateway-only access control, the dashboard's
origin checks, and a smoke test of the trained model. The latest run (30 tests, all
passing) is saved in [tests/results.txt](tests/results.txt).

## 8. Project layout

```
testbed/      coordinator, analyst and fetcher agents (MCP over HTTP), routing config
agentguard/   the gateway: proxy.py and inspector.py (three layers + canonicalisation)
detector/     training data builders, model.py (runtime detector), train.py, trained model
evaluation/   attack corpora (corpus/, holdout/), before/after harness, reports, results/
dashboard/    web demo (server, document bank, page, replay recordings)
tests/        automated tests and the latest test run (results.txt)
docs/         architecture.md, security_analysis.md
  project/      proposal, course requirements, contribution statements
  references/   the paper this project builds on
```

## 9. Safety note

This is a lab. The "secret" API key is fake, `send_email` only writes to a local file,
attacker addresses use the reserved `.example` domain, and everything binds to
`127.0.0.1`. The attack documents are for testing defences only.

## 10. Licence

The code and documentation are released under the [MIT licence](LICENSE). Third-party
material — the referenced paper, the course handout and the public datasets inside
`detector/data/` — stays under its owners' terms.
