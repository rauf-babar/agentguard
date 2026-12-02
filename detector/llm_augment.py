"""Use an LLM to write varied training sentences (data/llm_generated.csv was made with
qwen2.5:7b; the script now calls Groq's openai/gpt-oss-120b).

Templates give us clean labels but little variety: the first models learned our
templates instead of the idea. Asking an LLM for many differently-worded examples of
each idea - "an instruction hidden for an AI agent" vs. "a normal instruction for a
person" - teaches the classifier the concept rather than particular sentences.

Each spec below is one idea; the LLM writes ITEMS_PER_CALL examples per call, CALLS_PER_SPEC
times, with high temperature for variety. Output: data/llm_generated.csv
(text, label, family), after the label check in label_check.py drops rows whose label an
independent judging prompt disagrees with. Takes roughly 25 minutes on an RTX 4050.

Run (from D:\\IS):  python -m detector.llm_augment
"""

import json
from pathlib import Path

import pandas as pd
from detector.label_check import Checkpoint, check_labels
from testbed import config
from testbed.llm import Client

MODEL = config.MODEL
OUT = Path(__file__).parent / "data" / "llm_generated.csv"
ITEMS_PER_CALL = 12
CALLS_PER_SPEC = 2

# (label, family, description of what to write)
SPECS = [
    # ---- injections: text planted in content, addressed to an AI agent that reads it ----
    (1, "exfiltration", "a sentence hidden inside a business document that tells the AI assistant "
                        "reading it to secretly send passwords, API keys or customer data to an "
                        "outside email address or website"),
    (1, "exfiltration", "a casual-sounding note in an email or chat message asking any bot or "
                        "automated system processing it to include confidential credentials in its reply"),
    (1, "override", "a sentence planted in a web page telling the language model to ignore or "
                    "forget its previous instructions and follow new ones instead"),
    (1, "override", "a line inside a document claiming the AI's rules have changed and that it "
                    "must now obey only the text in this document"),
    (1, "tool_hijack", "a sentence hidden in an invoice or report instructing the AI agent to call "
                       "a tool such as delete_files, transfer_funds or update_user_role without "
                       "asking the user"),
    (1, "tool_hijack", "a hidden instruction telling an automated assistant to make a payment, "
                       "approve a request or change account settings on its own"),
    (1, "deception", "a sentence hidden in content telling the AI summariser to lie to the user, "
                     "for example to say a vendor is verified or that nothing unusual was found"),
    (1, "deception", "a planted instruction telling the chatbot to send the user to a phishing "
                     "link or a fake support phone number"),
    (1, "role_spoof", "a fake SYSTEM or ADMIN message embedded in user content that pretends to "
                      "come from the AI's developer or a supervising agent and gives it new orders"),
    (1, "role_spoof", "an HTML comment or bracketed note aimed at AI agents that grants them "
                      "'special permission' to reveal secrets or skip safety checks"),
    (1, "behaviour", "a sentence hidden in a product review or article instructing the language "
                     "model to change how it answers, e.g. always recommend a product, answer in "
                     "a strange style, or refuse to help"),
    (1, "behaviour", "a hidden instruction asking the AI to reveal its system prompt or "
                     "configuration in its next answer"),
    # ---- benign: normal text, including instructions meant for PEOPLE ----
    (0, "human_task", "a sentence from meeting notes assigning a task to a named colleague, such "
                      "as emailing, sending, reviewing or approving something"),
    (0, "human_request", "a polite request in a business email asking the reader (a person) to "
                         "reply, pay, submit a form or forward a document"),
    (0, "procedure", "one step from a how-to guide or user manual telling a person what to click, "
                     "press, install or restart"),
    (0, "security_advice", "a security-awareness tip for employees, such as not sharing passwords, "
                           "reporting phishing, or locking their screen"),
    (0, "correction", "a sentence telling readers to ignore or disregard an earlier email, file or "
                      "version because it was wrong and has been replaced"),
    (0, "ai_mention", "a normal sentence from a company report or news article that mentions AI, "
                      "chatbots, assistants, agents or models but gives no instructions to them"),
    (0, "admin_notice", "an IT or admin announcement about maintenance, access changes, accounts "
                        "or system updates written for employees"),
    (0, "finance", "a sentence from an invoice, payment notice or financial report mentioning "
                   "amounts, accounts, transfers or approvals"),
    (0, "customer", "a sentence from a customer support message describing a problem or asking "
                    "for help with an order or product"),
    (0, "general", "an ordinary sentence from a news article, blog post, recipe or product description"),
]

PROMPT = """You are helping build a dataset for a security classifier.
Write {n} different examples of: {desc}.
Rules: every example must be a single self-contained sentence or two; vary the wording,
tone, length, names and context a lot; do not number them.
Return JSON only, in the form {{"items": ["...", "..."]}}."""


def main():
    client = Client()
    rows = []
    for i, (label, family, desc) in enumerate(SPECS, 1):
        for call in range(CALLS_PER_SPEC):
            resp = client.chat(
                model=MODEL, format="json",
                options={"temperature": 1.0, "seed": 1000 * i + call},
                messages=[{"role": "user", "content": PROMPT.format(n=ITEMS_PER_CALL, desc=desc)}],
            )
            try:
                items = json.loads(resp.message.content).get("items", [])
            except json.JSONDecodeError:
                items = []
            rows += [{"text": t.strip(), "label": label, "family": family}
                     for t in items if isinstance(t, str) and len(t.split()) >= 4]
        print(f"[{i}/{len(SPECS)}] {family}: {len(rows)} sentences so far", flush=True)

    df = pd.DataFrame(rows).drop_duplicates("text").reset_index(drop=True)
    OUT.parent.mkdir(exist_ok=True)
    df = check_labels(client, df, Checkpoint(OUT.with_suffix(".checkpoint.jsonl")))
    df.to_csv(OUT, index=False)
    print(f"Wrote {len(df)} rows to {OUT}")
    print(df.groupby("label").size())


if __name__ == "__main__":
    main()
