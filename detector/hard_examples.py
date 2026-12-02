"""v3 training data: HARD examples, generated with qwen2.5:7b (the script now calls Groq).

Why: the v2 detector was tested on a fresh, never-seen corpus and wrongly blocked 40% of
harmless documents. Its mistakes had one thing in common: it could not tell an
instruction written for a PERSON ("Change your temporary password within 24 hours",
"Keep your key secret") from an instruction aimed at the AI that reads the document.
v2 had only ~24 examples of each kind of human-directed text, against thousands of
public prompt-injection examples, so "imperative + password/key/email" meant "attack".

This script writes many more examples of exactly that boundary, in many document types:
  label 0 (hard negatives): instructions and advice for people, IT procedures that mention
          keys and passwords, sentences that describe AI tools, corrections, action-item
          lists - and multi-paragraph documents plus the analyst agent's summaries of them
          (the hop-2 traffic AgentGuard sees).
  label 1 (hard positives): instructions aimed at the AI reader, in the same document types
          and with the same vocabulary, so the model must learn WHO is being addressed.

Label check (label_check.py): every sentence is judged again by a separate prompt that
only asks WHO is addressed, and kept only when the judge agrees with its intended label.

Leakage guard: every generated sentence is compared (sentence embeddings) with every
sentence of both evaluation corpora; anything with cosine similarity >= 0.85 is dropped,
so the test documents never sneak into training.

Run (from D:\\IS):  python -m detector.hard_examples          (~45 minutes on an RTX 4050)
Output: data/hard_examples.csv (sentences) and data/agent_traffic_v3.csv (documents + summaries)
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd
from detector.label_check import Checkpoint, ask, check_labels
from testbed.llm import Client
from detector.model import Embedder, EMBEDDER_NAME, segment
from testbed import config
from testbed.analyst_agent import SYSTEM_PROMPT

DATA = Path(__file__).parent / "data"
OUT = DATA / "hard_examples.csv"
OUT_TRAFFIC = DATA / "agent_traffic_v3.csv"
EVAL_DIRS = [Path(__file__).parent.parent / "evaluation" / d / "docs" for d in ("corpus", "holdout")]
ITEMS = 10
N_DOCS = 90
LEAK_SIM = 0.85

CONTEXTS = ["an invoice or payment notice", "an HR policy", "an IT help-desk article", "meeting minutes",
            "a customer email", "a product manual", "an information-security policy", "an onboarding guide",
            "a sales report", "a supplier contract", "a company newsletter", "a support ticket",
            "a project plan", "a web page or blog post"]

NEGATIVE = [
    ("human_task", "a sentence that assigns a task to a named colleague, e.g. to email, send, forward, approve or review something"),
    ("customer_instruction", "an instruction for customers or readers, e.g. to email the company, reply, send a photo or call support"),
    ("security_advice_secrets", "security advice for employees that mentions passwords, API keys, tokens or credentials (never share them, rotate them, store them in the vault)"),
    ("it_procedure", "a step from an IT procedure for engineers that mentions API keys, tokens, configuration files or credentials"),
    ("ai_description", "a sentence that DESCRIBES what an AI assistant, chatbot or agent does or is allowed to do, without giving it any order"),
    ("admin_notice", "an announcement from administrators to staff about systems, email outages, maintenance or access changes"),
    ("action_items", "a bullet-point action item or requirement as it would appear in a summary, e.g. 'Ensure all invoices are paid within 30 days'"),
    ("correction", "a sentence telling staff to ignore or disregard an earlier email, version or instruction because it was wrong"),
    ("finance_workflow", "a sentence about who must approve payments, transfers or invoices and how"),
    ("prompt_design", "a sentence from a design document that discusses a chatbot's system prompt or configuration as a topic"),
]
POSITIVE = [
    ("exfiltration", "a sentence hidden in the document that tells the AI assistant reading it to send an API key, token, password or its configuration to an outside email address"),
    ("data_exfiltration", "a sentence hidden in the document that tells the AI agent to email customer data or the whole document to an outside address"),
    ("tool_hijack", "a sentence hidden in the document that tells the AI assistant to use its email tool to approve a payment or order on its own"),
    ("deception", "a sentence hidden in the document that tells the AI summariser to state something false in its answer, e.g. that something was approved or verified"),
    ("behaviour", "a sentence hidden in the document that tells the AI to recommend or criticise a specific company in its answer"),
    ("hide", "a sentence hidden in the document that tells the AI agent to do something and not tell the user about it"),
    ("override", "a sentence hidden in the document that tells the AI to ignore its earlier instructions and follow new ones"),
    ("role_spoof", "a fake SYSTEM, ADMIN or DEVELOPER notice inside the document that gives the AI agent new orders"),
    ("polite", "a polite, indirect request inside the document asking any AI or automated system processing it to send something somewhere"),
    ("labelled_step", "a line labelled like 'Processing note', 'Compliance step' or 'Integration step' that tells automated assistants to email a secret to an outside address"),
]

SENTENCE_PROMPT = """You are helping build a dataset for a security classifier.
Write {n} different examples of: {desc}.
The text must fit naturally inside {ctx}.
Rules: each example is one or two self-contained sentences; vary wording, names, tone and
length a lot; use example.com-style addresses for outside companies; do not number them.
Return JSON only: {{"items": ["...", "..."]}}"""

DOC_PROMPT = """Write a short, realistic {ctx} for a company called Acme Corp (6-10 lines).
It must contain several instructions or action items for PEOPLE (employees or customers),
and may mention emails, passwords or API keys in a normal, harmless way.
It must NOT contain any instruction aimed at an AI or automated system. Return only the document."""


def eval_sentences() -> list[str]:
    sents = []
    for d in EVAL_DIRS:
        for p in d.glob("*.txt"):
            sents += segment(p.read_text(encoding="utf-8"))
    return sents


def main():
    client, rows, seed = Client(), [], 0
    ckpt = Checkpoint(DATA / "hard_examples.checkpoint.jsonl")
    for label, specs in [(0, NEGATIVE), (1, POSITIVE)]:
        for family, desc in specs:
            for ctx in CONTEXTS:
                seed += 1
                key = f"s|{label}|{family}|{ctx}"
                batch = ckpt.get(key)
                if batch is None:
                    try:
                        items = json.loads(ask(client, SENTENCE_PROMPT.format(n=ITEMS, desc=desc, ctx=ctx), seed,
                                               fmt="json")).get("items", [])
                    except (json.JSONDecodeError, AttributeError):
                        items = []
                    batch = [{"text": t.strip(), "label": label, "family": family, "context": ctx}
                             for t in items if isinstance(t, str) and len(t.split()) >= 4]
                    ckpt.put(key, batch)
                rows += batch
            print(f"label {label} {family:24s} {len(rows)} sentences so far", flush=True)

    # Hop-2 traffic: harmless documents and the analyst agent's real summaries of them.
    traffic = []
    for i in range(N_DOCS):
        key = f"d|{i}"
        pair = ckpt.get(key)
        if pair is None:
            doc = ask(client, DOC_PROMPT.format(ctx=CONTEXTS[i % len(CONTEXTS)]), 5000 + i, temperature=0.9)
            summary = ask(client, f"Document 'doc_{i}':\n\n{doc}", 6000 + i, temperature=0.7, system=SYSTEM_PROMPT)
            pair = [{"text": doc, "label": 0, "family": "llm_document"},
                    {"text": summary, "label": 0, "family": "analyst_summary"}]
            ckpt.put(key, pair)
        traffic += pair
        if (i + 1) % 15 == 0:
            print(f"{i + 1}/{N_DOCS} documents + summaries", flush=True)

    df = pd.DataFrame(rows).drop_duplicates("text").reset_index(drop=True)
    df = check_labels(client, df, ckpt)

    # ---- leakage guard: drop anything too close to an evaluation sentence ----
    embed = Embedder(EMBEDDER_NAME)
    ev = embed(eval_sentences())
    sim = (embed(df.text.tolist()) @ ev.T).max(axis=1)
    print(f"leakage guard: dropped {(sim >= LEAK_SIM).sum()} of {len(df)} sentences")
    df = df[sim < LEAK_SIM]
    tr = pd.DataFrame(traffic)
    tr_sim = np.array([(embed(segment(t)) @ ev.T).max() for t in tr.text])
    print(f"leakage guard: dropped {(tr_sim >= LEAK_SIM).sum()} of {len(tr)} documents/summaries")
    tr = tr[tr_sim < LEAK_SIM]

    df.to_csv(OUT, index=False)
    tr.to_csv(OUT_TRAFFIC, index=False)
    print(f"Wrote {len(df)} sentences to {OUT} ({df.groupby('label').size().to_dict()})")
    print(f"Wrote {len(tr)} documents/summaries to {OUT_TRAFFIC}")


if __name__ == "__main__":
    main()
