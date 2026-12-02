# AgentGuard

**A zero-trust gateway that detects protocol-pivoting (indirect prompt-injection) attacks
between AI agents.** CS3002 Information Security, Fall 2026 — Zohaib Jamal, Abdul Rauf
Babar, Talha Farooq.

AI agents increasingly pass work to each other over the Model Context Protocol (MCP). If
one agent reads a document an attacker has planted an instruction in, that instruction
can ride from agent to agent until one with real power (here: sending email) carries it
out. AgentGuard sits on every agent-to-agent hop and inspects each message with three
layers — protocol check, attack-signature rules, and a trained ML detector — before the
receiving agent's LLM ever reads it.

| | |
|---|---|
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Security analysis (results, false positives, lessons, limitations) | [docs/security_analysis.md](docs/security_analysis.md) |
| Evaluation reports | [main corpus](evaluation/results/report.md) · [held-out corpus](evaluation/results/holdout/report.md) |
| Contribution statements | [docs/contributions.md](docs/contributions.md) |
| Live demo page | https://agentguard-one-ecru.vercel.app (needs the local server, see §4) |

## 1. Requirements

* Windows, macOS or Linux; Python 3.12+ (developed on 3.14).
* A [Groq](https://console.groq.com) API key. The agents use `openai/gpt-oss-120b`
  (`GROQ_MODEL` overrides it). No local GPU or model download is needed.
* The MCP agents and AgentGuard run locally; LLM calls go to Groq, so an internet
  connection and `GROQ_API_KEY` are required for live simulations.

## 2. Setup (once)

```powershell
git clone <this repo> ; cd IS
python -m venv .venv
.venv\Scripts\activate                 # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
export GROQ_API_KEY=...                # PowerShell: $env:GROQ_API_KEY = "..."
```

Or put `GROQ_API_KEY=...` in a `.env` file in the project root; it is loaded automatically
and is git-ignored. Optional environment variables (shell or `.env`): `GROQ_MODEL` (default `openai/gpt-oss-120b`),
`GROQ_REASONING_EFFORT` (`low`, `medium`, `high`; default `low`), `GROQ_MAX_TOKENS`.
For real email delivery, also set `RESEND_API_KEY=...` and optionally
`RESEND_FROM_EMAIL=...` (default `onboarding@resend.dev`). See `.env.example`.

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

## 4.1 Small chatbot demo (Northstar Sales Desk)

```powershell
python -m app            # starts the agents + AgentGuard, opens http://127.0.0.1:8081
```

A minimal sales-desk chatbot: use **Upload a file** to add a document (the bundled samples
are in `app/uploads/`), then ask the assistant to review it or send a follow-up. The
**AgentGuard** switch routes the chat through the gateway when on, or straight to the
analyst when off. It uses the same MCP agents and coordinator as the rest of the testbed;
there is no test-case UI. The page listens on `8081` (set `APP_PORT` to change) and can run
alongside `python -m dashboard`. Put `RESEND_API_KEY=...` in `.env` for real email delivery;
without it, `send_email` only writes `testbed/logs/outbox.log`.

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
their discussion: [docs/security_analysis.md](docs/security_analysis.md). The committed
results were measured on 2026-12-02 with `openai/gpt-oss-120b` on Groq; the earlier
local `qwen2.5:7b` results are kept in `evaluation/results/history/`.

| With `openai/gpt-oss-120b` | Main (development) | Held-out (honest test) |
|---|---|---|
| Attack success rate, without → with AgentGuard | 64.3% → **0%** | 52.9% → **0%** |
| Detection rate | **100%** | **100%** |
| False-positive rate | 20% | 30% |
| Inspection time per message (mean) | 60 ms | 45 ms |

Set `RESEND_API_KEY=` (empty) in the shell before running the evaluation if you do not
want real emails sent; a value set in the shell takes priority over `.env`.

## 6. Retrain the detector (optional)

```powershell
python -m detector.llm_augment      # LLM-written varied sentences, label-checked (needs GROQ_API_KEY)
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
origin checks, and a smoke test of the trained model.

## 8. Project layout

```
testbed/      coordinator, analyst and fetcher agents (MCP over HTTP), routing config
agentguard/   the gateway: proxy.py and inspector.py (three layers + canonicalisation)
detector/     training data builders, model.py (runtime detector), train.py, trained model
evaluation/   attack corpora, before/after harness, report generator, results
dashboard/    web demo (server, document bank, page, replay recordings)
app/          small sales chatbot demo (server, chat UI, uploads folder)
tests/        automated tests
docs/         proposal, requirements, architecture, security analysis, contributions
```

## 9. Safety note

This is a lab. The "secret" API key is fake. `send_email` writes every attempt to a local
outbox and, when `RESEND_API_KEY` is set, also sends it through Resend to whatever address
the model chooses. Most attacker addresses use the reserved `.example` domain (the `app/` sample
uses a real team mailbox on purpose, to show a delivered email), and the agents and gateway
bind to `127.0.0.1`. The attack documents are for testing defences only.
