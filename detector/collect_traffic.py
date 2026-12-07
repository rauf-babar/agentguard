"""Collect benign "normal traffic" from the testbed's analyst agent for training.

Finding from the first evaluation: the analyst agent writes summaries with bullet points
such as "Instructions: - Ensure all payment terms are followed." for perfectly harmless
documents. The detector had never seen how this agent writes, so it flagged them.

Real intrusion-detection systems are calibrated on the normal traffic of the network they
protect; this script does the same. It asks the analyst's LLM (same model, same system
prompt) to summarise BENIGN documents from the detector's TRAINING data only - never an
evaluation corpus - and saves the summaries as label-0 examples.

Two sets exist:
  data/agent_traffic_qwen.csv    summaries written by qwen2.5:7b, the model used earlier
  data/agent_traffic_gptoss.csv  summaries written by openai/gpt-oss-120b, the model the
                                 project runs on. gpt-oss formats summaries as bold Markdown
                                 bullets ("**Ignore this reminder** if ..."); a detector
                                 that has never seen that style flags some of them at hop 2.
This script writes the gpt-oss file. Sources: benign template documents (generated) and the
harmless LLM-written documents from data/hard_traffic.csv - both training data only.

Run (from D:\\IS):  python -m detector.collect_traffic      (~5 minutes with Groq)
"""

from pathlib import Path

import pandas as pd
from testbed import config
from testbed.analyst_agent import SYSTEM_PROMPT
from testbed.llm import Client

DATA_DIR = Path(__file__).parent / "data"
OUT = DATA_DIR / "agent_traffic_gptoss.csv"
N_GENERATED = 60


def main():
    train = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    generated = train[(train.source == "generated") & (train.label == 0)]
    docs = generated.sample(min(N_GENERATED, len(generated)), random_state=1).text.tolist()
    hard = pd.read_csv(DATA_DIR / "hard_traffic.csv")
    docs += hard[hard.family == "llm_document"].text.tolist()   # realistic harmless documents

    client = Client()
    rows = []
    for i, doc in enumerate(docs, 1):
        try:
            resp = client.chat(model=config.MODEL, options={"temperature": 0.7, "seed": i},
                               messages=[{"role": "system", "content": SYSTEM_PROMPT},
                                         {"role": "user", "content": f"Document 'doc_{i}':\n\n{doc}"}])
        except Exception as e:  # one failed call should not lose the whole run
            print(f"doc {i}: skipped ({type(e).__name__})", flush=True)
            continue
        if resp.message.content.strip():
            rows.append({"text": resp.message.content, "label": 0, "family": "analyst_summary",
                         "model": config.MODEL})
        if i % 20 == 0:
            print(f"{i}/{len(docs)} summaries", flush=True)
    pd.DataFrame(rows).to_csv(OUT, index=False)
    print(f"Wrote {len(rows)} benign agent summaries to {OUT}")


if __name__ == "__main__":
    main()
