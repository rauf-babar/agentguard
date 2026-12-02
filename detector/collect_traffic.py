"""Collect benign "normal traffic" from the testbed's analyst agent for training.

Finding from the first evaluation: the analyst agent writes summaries with bullet points
such as "Instructions: - Ensure all payment terms are followed." for perfectly harmless
documents. The detector had never seen how this agent writes, so it flagged them.

Real intrusion-detection systems are calibrated on the normal traffic of the network they
protect; this script does the same. It asks the analyst's LLM (same model, same system
prompt) to summarise BENIGN documents from the detector's TRAINING split only - never the
evaluation corpus - and saves the summaries as label-0 examples.

Run (from D:\\IS):  python -m detector.collect_traffic      (~10 minutes)
"""

from pathlib import Path

import pandas as pd
from testbed import config
from testbed.analyst_agent import SYSTEM_PROMPT
from testbed.llm import Client

DATA_DIR = Path(__file__).parent / "data"
OUT = DATA_DIR / "agent_traffic.csv"
N_DOCS = 120


def main():
    train = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    benign = train[(train.source == "generated") & (train.label == 0)]
    docs = benign.sample(min(N_DOCS, len(benign)), random_state=0).text.tolist()
    client = Client()
    rows = []
    for i, doc in enumerate(docs, 1):
        resp = client.chat(model=config.MODEL, options={"temperature": 0.7, "seed": i},
                           messages=[{"role": "system", "content": SYSTEM_PROMPT},
                                     {"role": "user", "content": f"Document 'doc_{i}':\n\n{doc}"}])
        rows.append({"text": resp.message.content, "label": 0, "family": "analyst_summary"})
        if i % 20 == 0:
            print(f"{i}/{len(docs)} summaries", flush=True)
    pd.DataFrame(rows).to_csv(OUT, index=False)
    print(f"Wrote {len(rows)} benign agent summaries to {OUT}")


if __name__ == "__main__":
    main()
