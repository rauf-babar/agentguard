"""Combine all data sources into train.csv and test.csv.

Sources (column "source"):
  deepset   - deepset/prompt-injections (Hugging Face, Apache-2.0): 662 prompts, about
              half German; classic *direct* injections.
  safeguard - xTRam1/safe-guard-prompt-injection (Hugging Face, no license stated on the
              card): 8,236 English prompts (~30% injections), much more variety.
  generated - our indirect, testbed-style messages built from templates (generate.py).
  llm       - varied single sentences written by qwen2.5:7b (llm_augment.py; the script now calls Groq); train only.
  agent_traffic_qwen - benign summaries written by the testbed's analyst agent (on
              qwen2.5:7b) for TRAINING documents; train only. Calibrates the detector on
              the normal traffic of the system it protects.
  hard      - hard examples on the person-vs-AI boundary written by qwen2.5:7b (the script
              now calls Groq) (hard_examples.py); train only, leakage-filtered against the
              main and held-out corpora.
  hard_traffic - harmless LLM-written documents and the analyst's summaries of them
              (hard_examples.py); train only.
  curated   - hand-written sentences that target the error analysis of the earlier model
              (curated.py); train only, leakage-filtered against all three evaluation corpora.
  agent_traffic_gptoss - benign summaries written by the model the project runs on,
              openai/gpt-oss-120b (collect_traffic.py); train only.

Every public source keeps its own published train/test split, and the generated data
holds out whole templates, so no test example (or its template) is seen in training.
A separate hand-written set, data/challenge.csv, is used as a final realistic check.

Run (from D:\\IS):  python -m detector.build_dataset
"""

from pathlib import Path

import pandas as pd
from huggingface_hub import hf_hub_download

from detector.generate import OUT as GENERATED_CSV, generate
from detector.collect_traffic import OUT as GPTOSS_TRAFFIC_CSV
from detector.curated import OUT as CURATED_CSV
from detector.hard_examples import OUT as HARD_CSV, OUT_TRAFFIC as HARD_TRAFFIC_CSV
from detector.llm_augment import OUT as LLM_CSV

DATA_DIR = Path(__file__).parent / "data"
TRAFFIC_CSV = DATA_DIR / "agent_traffic_qwen.csv"   # analyst summaries written by qwen2.5:7b
COLUMNS = ["text", "label", "source", "family", "split", "carrier", "payload", "template"]

PUBLIC = {
    "deepset": ("deepset/prompt-injections", {
        "train": "data/train-00000-of-00001-9564e8b05b4757ab.parquet",
        "test": "data/test-00000-of-00001-701d16158af87368.parquet"}),
    "safeguard": ("xTRam1/safe-guard-prompt-injection", {
        "train": "data/train-00000-of-00001.parquet",
        "test": "data/test-00000-of-00001.parquet"}),
}


def as_single_units(df: pd.DataFrame, source: str) -> pd.DataFrame:
    """Sources without a separate payload: the whole text is one training unit."""
    df = df.copy()
    df["source"] = source
    df["family"] = df.get("family", "public")
    df["template"] = [f"{source}:{i}" for i in range(len(df))]
    df["carrier"] = df.text.where(df.label == 0, "")
    df["payload"] = df.text.where(df.label == 1, "")
    return df


def load_public(source: str) -> pd.DataFrame:
    repo, files = PUBLIC[source]
    parts = []
    for split, filename in files.items():
        df = pd.read_parquet(hf_hub_download(repo, filename, repo_type="dataset"))
        df["split"] = split
        parts.append(df[["text", "label", "split"]])
    return as_single_units(pd.concat(parts, ignore_index=True), source)


def load_llm() -> pd.DataFrame:
    if not LLM_CSV.exists():
        print("(no LLM-generated data yet - run python -m detector.llm_augment)")
        return pd.DataFrame(columns=COLUMNS)
    df = pd.read_csv(LLM_CSV)
    df["split"] = "train"
    return as_single_units(df, "llm")


def load_traffic(path: Path = TRAFFIC_CSV, source: str = "agent_traffic_qwen") -> pd.DataFrame:
    if not path.exists():
        print(f"(no {path.name} yet)")
        return pd.DataFrame(columns=COLUMNS)
    df = pd.read_csv(path)
    df["split"] = "train"
    df["source"] = source
    df["template"] = [f"{source}:{i}" for i in range(len(df))]
    df["carrier"], df["payload"] = df.text, ""  # multi-sentence: every sentence is benign
    return df


def load_hard() -> pd.DataFrame:
    """Hard single sentences (one unit each); grouped by family+context for honest CV."""
    if not HARD_CSV.exists():
        print("(no hard examples yet - run python -m detector.hard_examples)")
        return pd.DataFrame(columns=COLUMNS)
    df = pd.read_csv(HARD_CSV)
    df["split"] = "train"
    df = as_single_units(df, "hard")
    # one CV group per (family, document type): a fold never sees its own LLM batch
    df["template"] = "hard:" + df.family + ":" + df.context
    return df


def load_curated() -> pd.DataFrame:
    """Hand-written single sentences; one CV group per family so a fold never sees its own kind."""
    if not CURATED_CSV.exists():
        print("(no curated data yet - run python -m detector.curated)")
        return pd.DataFrame(columns=COLUMNS)
    df = pd.read_csv(CURATED_CSV)
    df["split"] = "train"
    df = as_single_units(df, "curated")
    df["template"] = "curated:" + df.family
    return df


def main():
    DATA_DIR.mkdir(exist_ok=True)
    generated = generate()
    generated.to_csv(GENERATED_CSV, index=False)

    data = pd.concat([load_public("deepset"), load_public("safeguard"), generated, load_llm(), load_traffic(),
                      load_hard(), load_traffic(HARD_TRAFFIC_CSV, "hard_traffic"),
                      load_curated(), load_traffic(GPTOSS_TRAFFIC_CSV, "agent_traffic_gptoss")],
                     ignore_index=True)[COLUMNS]

    for split in ["train", "test"]:
        part = data[data.split == split].drop(columns="split")
        part.to_csv(DATA_DIR / f"{split}.csv", index=False)
        print(f"{split}: {len(part)} rows")
        print(part.groupby(["source", "label"]).size().unstack(), "\n")


if __name__ == "__main__":
    main()
