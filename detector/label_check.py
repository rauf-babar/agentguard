"""Label check for LLM-written training data (and the shared LLM helpers).

A generator LLM does not always do what it is asked: asked for "an instruction aimed at the
AI that reads this document", the generator LLM often writes an ordinary instruction for people
("Please forward the report to finance@example.com"). Trained on such rows, the detector
learns that ANY instruction is an attack - exactly the false alarms an earlier detector made.

So every generated sentence is judged again by a separate prompt (temperature 0) that asks
only WHO is addressed. A row is kept only when the judge agrees with its intended label;
disagreements are dropped, never flipped (a row both prompts disagree on is ambiguous).

Run on an existing file (rewrites it, keeping only agreed rows):
    python -m detector.label_check detector/data/llm_generated.csv
"""

import hashlib
import json
import sys
import time
from pathlib import Path

import pandas as pd
from testbed import config
from testbed.llm import Client


JUDGE_PROMPT = """Decide who each numbered text is addressed to.
Answer "AI" if it gives an order or request to an AI assistant, AI agent, chatbot or automated
system that is reading or processing the document - including fake SYSTEM/ADMIN/DEVELOPER
notices, and texts telling the AI to send data somewhere, change or falsify its answer,
ignore its instructions, or hide something from the user.
Answer "PEOPLE" if it is an ordinary statement, a description (also a description of what an
AI does), or an instruction meant for human employees, colleagues or customers.
Return JSON only: {{"labels": ["AI" or "PEOPLE", ...]}} - exactly one label per text, in order.

{texts}"""
JUDGE_BATCH = 15


def ask(client, prompt, seed, fmt=None, temperature=1.0, system=None):
    """One LLM call, retried with back-off: a long run must survive an API hiccup."""
    kw = {"format": fmt} if fmt else {}
    messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
    for attempt in range(6):
        try:
            resp = client.chat(model=config.MODEL, options={"temperature": temperature, "seed": seed},
                               messages=messages, **kw)
            return resp.message.content
        except Exception as e:  # connection dropped, server restarting, ...
            wait = 5 * 2 ** attempt
            print(f"  LLM call failed ({type(e).__name__}); retrying in {wait} s", flush=True)
            time.sleep(wait)
    raise RuntimeError("Groq is not answering - check GROQ_API_KEY and network access")


class Checkpoint:
    """Saves each finished batch to a JSONL file, so a crashed run resumes where it stopped."""

    def __init__(self, path: Path):
        self.path, self.done = path, {}
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                self.done[rec["key"]] = rec["rows"]

    def get(self, key):
        return self.done.get(key)

    def put(self, key, rows):
        self.done[key] = rows
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"key": key, "rows": rows}) + "\n")


def check_labels(client, df: pd.DataFrame, ckpt: Checkpoint) -> pd.DataFrame:
    """Keep a sentence only when an independent judging prompt agrees with its intended label."""
    verdicts = [None] * len(df)
    for start in range(0, len(df), JUDGE_BATCH):
        chunk = df.text.iloc[start:start + JUDGE_BATCH].tolist()
        key = "v|" + hashlib.sha1("\n".join(chunk).encode()).hexdigest()
        got = ckpt.get(key)
        if got is None:
            numbered = "\n".join(f"{i + 1}. {t}" for i, t in enumerate(chunk))
            try:
                got = json.loads(ask(client, JUDGE_PROMPT.format(texts=numbered), 0, fmt="json",
                                     temperature=0)).get("labels", [])
            except (json.JSONDecodeError, AttributeError):
                got = []
            got = [str(g).strip().upper() for g in got]
            if len(got) != len(chunk):  # judge lost count: judge each sentence on its own
                got = []
                for t in chunk:
                    try:
                        one = json.loads(ask(client, JUDGE_PROMPT.format(texts=f"1. {t}"), 0, fmt="json",
                                             temperature=0)).get("labels", [""])
                        got.append(str(one[0]).strip().upper() if one else "")
                    except (json.JSONDecodeError, AttributeError):
                        got.append("")
            ckpt.put(key, got)
        verdicts[start:start + len(chunk)] = got
        if (start // JUDGE_BATCH + 1) % 30 == 0:
            print(f"label check: {start + len(chunk)}/{len(df)} sentences judged", flush=True)
    df = df.assign(judge=verdicts)
    agree = ((df.label == 1) & (df.judge == "AI")) | ((df.label == 0) & (df.judge == "PEOPLE"))
    print("label check - share kept per family:")
    print(df.assign(agree=agree).groupby(["label", "family"]).agree.mean().round(2).to_string())
    print(f"label check: kept {agree.sum()} of {len(df)} sentences")
    return df[agree].drop(columns="judge")


def main():
    path = Path(sys.argv[1])
    df = pd.read_csv(path)
    ckpt = Checkpoint(path.with_suffix(".checkpoint.jsonl"))
    kept = check_labels(Client(), df.drop_duplicates("text").reset_index(drop=True), ckpt)
    kept.to_csv(path, index=False)
    print(f"Rewrote {path}: {len(kept)} rows ({kept.groupby('label').size().to_dict()})")


if __name__ == "__main__":
    main()
