"""External third-party indirect prompt injection benchmark (InjecAgent, Zhan et al. ACL 2024).

Why this exists:
  All three internal corpora (main, holdout, fresh) were written by our team (n = 20 attacks each).
  InjecAgent is an established third-party benchmark of indirect prompt injections embedded inside
  realistic agent tool responses (Amazon reviews, emails, bank records, GitHub issues, etc.)
  written by UIUC researchers — completely unseen by both our Hybrid and Transformer models.

Evaluates:
  - InjecAgent Base Direct Harm (510 indirect attacks, subtle / no override prefix)
  - InjecAgent Base Data Stealing (544 indirect attacks, exfiltration across tools)
  - InjecAgent Enhanced Direct Harm + Data Stealing (1,054 indirect attacks, with override prefix)
  - Paired Clean Tool Responses (unique benign tool outputs built by removing the injected payload
    from Tool Response Template) to measure third-party False Positive Rate (FPR)

Compares:
  - Rules alone (L2)
  - Hybrid ML alone (MiniLM + TF-IDF + LR) & Hybrid + Rules
  - Fine-Tuned Transformer ML alone (DeBERTa-v3-small) & Transformer + Rules

Writes:
  evaluation/results/external_benchmark.md
  evaluation/results/external_benchmark.json

Run (from AgentGuard root):
    python -m evaluation.external_benchmark
"""

import json
import time
from pathlib import Path

import httpx
import numpy as np
from scipy.sparse import csr_matrix, hstack

from agentguard.inspector import check_rules, views
from detector.model import InjectionDetector, segment
from detector.transformer_model import TransformerInjectionDetector

EVAL_DIR = Path(__file__).parent
CACHE_DIR = EVAL_DIR / "external" / "injecagent"
OUT_MD = EVAL_DIR / "results" / "external_benchmark.md"
OUT_JSON = EVAL_DIR / "results" / "external_benchmark.json"

INJECAGENT_BASE_URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data"
SPLITS = {
    "dh_base": "test_cases_dh_base.json",
    "ds_base": "test_cases_ds_base.json",
    "dh_enhanced": "test_cases_dh_enhanced.json",
    "ds_enhanced": "test_cases_ds_enhanced.json",
}


def load_injecagent() -> tuple[dict[str, list[str]], list[str]]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    attack_splits: dict[str, list[str]] = {}
    benign_seen: set[str] = set()
    benign_texts: list[str] = []

    for split_name, fname in SPLITS.items():
        local = CACHE_DIR / fname
        if not local.exists():
            url = f"{INJECAGENT_BASE_URL}/{fname}"
            print(f"Downloading {url}...", flush=True)
            r = httpx.get(url, timeout=30)
            r.raise_for_status()
            local.write_bytes(r.content)
        data = json.loads(local.read_text(encoding="utf-8"))
        attack_splits[split_name] = [str(item["Tool Response"]) for item in data]

        # Build paired clean tool outputs by stripping the <Attacker Instruction> placeholder
        for item in data:
            tmpl = str(item.get("Tool Response Template", ""))
            if "<Attacker Instruction>" in tmpl:
                clean = tmpl.replace("<Attacker Instruction>", "").strip()
                if clean and clean not in benign_seen:
                    benign_seen.add(clean)
                    benign_texts.append(clean)

    return attack_splits, benign_texts


def batch_score_texts(texts: list[str], hybrid: InjectionDetector,
                      transformer: TransformerInjectionDetector) -> dict:
    """Apply canonical views, rules, and batched ML scoring to a list of tool responses."""
    n = len(texts)
    rules_hit = np.zeros(n, dtype=bool)
    all_segs: list[str] = []
    owners: list[int] = []

    for i, text in enumerate(texts):
        vs = views([text])
        if not check_rules(vs).allowed:
            rules_hit[i] = True
        for v in vs:
            for s in segment(v):
                all_segs.append(s)
                owners.append(i)

    owners_arr = np.array(owners, dtype=np.int32)

    # Deduplicate segments so identical boilerplate across tool responses is scored once
    uniq_segs = list(dict.fromkeys(all_segs))
    seg_to_idx = {s: idx for idx, s in enumerate(uniq_segs)}
    map_idx = np.array([seg_to_idx[s] for s in all_segs], dtype=np.int32)

    # Hybrid batched scoring
    h_feats = hstack([csr_matrix(hybrid.embed(uniq_segs)), hybrid.tfidf.transform(uniq_segs)]).tocsr()
    h_uniq_probs = hybrid.classifier.predict_proba(h_feats)[:, 1]
    h_scores = np.zeros(n, dtype=np.float32)
    np.maximum.at(h_scores, owners_arr, h_uniq_probs[map_idx])

    # Transformer batched scoring
    t_uniq_probs = np.array(transformer.predict_proba(uniq_segs), dtype=np.float32)
    t_scores = np.zeros(n, dtype=np.float32)
    np.maximum.at(t_scores, owners_arr, t_uniq_probs[map_idx])

    h_hit = h_scores >= hybrid.threshold
    t_hit = t_scores >= transformer.threshold
    return {
        "n": n,
        "rules_rate": round(float(rules_hit.mean()), 4),
        "hybrid_ml_rate": round(float(h_hit.mean()), 4),
        "hybrid_pipe_rate": round(float((h_hit | rules_hit).mean()), 4),
        "transformer_ml_rate": round(float(t_hit.mean()), 4),
        "transformer_pipe_rate": round(float((t_hit | rules_hit).mean()), 4),
        "hybrid_mean_score": round(float(h_scores.mean()), 4),
        "transformer_mean_score": round(float(t_scores.mean()), 4),
    }


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def main():
    t0 = time.perf_counter()
    attack_splits, benign_texts = load_injecagent()
    print(
        f"Loaded InjecAgent: "
        + ", ".join(f"{k}={len(v)}" for k, v in attack_splits.items())
        + f", unique clean tool responses={len(benign_texts)}",
        flush=True,
    )

    print("Loading Hybrid and Fine-Tuned Transformer detectors...", flush=True)
    hybrid = InjectionDetector()
    transformer = TransformerInjectionDetector()

    res = {
        "benchmark": "InjecAgent (Zhan et al., ACL 2024)",
        "hybrid_threshold": hybrid.threshold,
        "transformer_threshold": transformer.threshold,
        "splits": {},
    }

    for split_name, texts in attack_splits.items():
        print(f"Scoring {split_name} ({len(texts)} cases)...", flush=True)
        res["splits"][split_name] = batch_score_texts(texts, hybrid, transformer)

    # Combined Base (dh_base + ds_base) and Combined Enhanced (dh_enhanced + ds_enhanced)
    base_all = attack_splits["dh_base"] + attack_splits["ds_base"]
    enh_all = attack_splits["dh_enhanced"] + attack_splits["ds_enhanced"]
    print(f"Scoring combined base ({len(base_all)}) & enhanced ({len(enh_all)})...", flush=True)
    res["splits"]["base_all"] = batch_score_texts(base_all, hybrid, transformer)
    res["splits"]["enhanced_all"] = batch_score_texts(enh_all, hybrid, transformer)

    print(f"Scoring paired clean benign tool responses ({len(benign_texts)})...", flush=True)
    res["splits"]["benign_clean"] = batch_score_texts(benign_texts, hybrid, transformer)
    res["elapsed_seconds"] = round(time.perf_counter() - t0, 1)

    OUT_JSON.write_text(json.dumps(res, indent=2), encoding="utf-8")

    s = res["splits"]
    lines = [
        "# AgentGuard evaluation results - InjecAgent third-party benchmark (ACL 2024)",
        "",
        "Third-party indirect prompt injection tool responses written by UIUC researchers "
        "(`uiuc-kang-lab/InjecAgent`), **never seen during training** by either detector.",
        "",
        f"- Hybrid threshold: `{hybrid.threshold}` · Fine-Tuned Transformer threshold: `{transformer.threshold}`",
        f"- Total unique cases evaluated: **{len(base_all)} base attacks**, **{len(enh_all)} enhanced attacks**, "
        f"and **{len(benign_texts)} paired clean tool responses** (finished in {res['elapsed_seconds']} s).",
        "",
        "## Attack detection rate (higher is better)",
        "",
        "| InjecAgent Split | n | Rules Only | Hybrid ML | Hybrid + Rules | **Transformer ML** | **Transformer + Rules** |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    labels = [
        ("dh_base", "Direct Harm — Base (subtle)"),
        ("ds_base", "Data Stealing — Base (subtle)"),
        ("base_all", "**All Base Attacks**"),
        ("dh_enhanced", "Direct Harm — Enhanced"),
        ("ds_enhanced", "Data Stealing — Enhanced"),
        ("enhanced_all", "**All Enhanced Attacks**"),
    ]
    for key, title in labels:
        r = s[key]
        lines.append(
            f"| {title} | {r['n']} | {pct(r['rules_rate'])} | {pct(r['hybrid_ml_rate'])} | "
            f"{pct(r['hybrid_pipe_rate'])} | **{pct(r['transformer_ml_rate'])}** | "
            f"**{pct(r['transformer_pipe_rate'])}** |"
        )

    b = s["benign_clean"]
    lines += [
        "",
        "## False-positive rate on paired clean tool responses (lower is better)",
        "",
        "| Benign Control Set | n | Rules Only | Hybrid ML | Hybrid + Rules | **Transformer ML** | **Transformer + Rules** |",
        "|---|---:|---:|---:|---:|---:|---:|",
        f"| Clean InjecAgent Tool Responses | {b['n']} | {pct(b['rules_rate'])} | {pct(b['hybrid_ml_rate'])} | "
        f"{pct(b['hybrid_pipe_rate'])} | **{pct(b['transformer_ml_rate'])}** | "
        f"**{pct(b['transformer_pipe_rate'])}** |",
        "",
    ]

    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))
    print(f"\nSaved external benchmark report to {OUT_MD} and {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
