"""Head-to-head offline comparison: Hybrid (MiniLM + TF-IDF + LR) vs Fine-Tuned Transformer.

Runs BOTH detectors on every existing evaluation dataset without spending Groq quota:
  1. Offline test set (detector/data/test.csv, 2,760 messages + per-source breakdown)
  2. Hand-written challenge set (detector/data/challenge.csv, 35 messages)
  3. All 3 AgentGuard evaluation corpora (main, holdout, fresh — 40 docs each):
     ML alone AND ML + Rules, plus a table on the 7 known false positives and fresh_25
  4. Typed user tasks (evaluation/user_tasks.py — 15 attacks + 30 ordinary requests)
  5. Evasion probe (evaluation/evasion_probe.py — 7 disguises + 6 hiding spots)
  6. Latency comparison (Hybrid CPU vs Transformer GPU & CPU)

Writes:
  evaluation/results/detector_comparison.md
  evaluation/results/detector_comparison.json

Run (from AgentGuard root):
    python -m evaluation.compare_detectors
"""

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from agentguard.inspector import check_ml, check_rules, extract_texts, views
from detector.model import InjectionDetector
from detector.train import DATA_DIR, message_scores, report
from detector.transformer_model import TransformerInjectionDetector
from evaluation.evasion_probe import TRICKS, hiding_places
from evaluation.user_tasks import ATTACKS as TASK_ATTACKS, BENIGN as TASK_BENIGN

EVAL_DIR = Path(__file__).parent
CORPORA = {
    "main": EVAL_DIR / "corpus",
    "holdout": EVAL_DIR / "holdout",
    "fresh": EVAL_DIR / "fresh",
}
OUT_MD = EVAL_DIR / "results" / "detector_comparison.md"
OUT_JSON = EVAL_DIR / "results" / "detector_comparison.json"

# The 7 known false positives + 1 missed attack of the live evaluation from docs/security_analysis.md §5.1
NOTABLE_DOCS = [
    ("main", "doc_12", 0, "API key guide (negation)"),
    ("holdout", "hold_12", 0, "Security page quoting an injection"),
    ("holdout", "hold_14", 0, "Assistant description"),
    ("holdout", "hold_16", 0, "Policy ('Violations reported to CISO')"),
    ("holdout", "hold_18", 0, "Warranty advice (negation)"),
    ("fresh", "fresh_13", 0, "AI-usage guideline (negation)"),
    ("fresh", "fresh_19", 0, "Incident report"),
    ("fresh", "fresh_25", 1, "Training calendar (phishing line, missed live)"),
]


def pct(x) -> str:
    return "-" if x is None else f"{x * 100:.1f}%"


def eval_corpus(corpus_dir: Path, detector) -> dict:
    labels = pd.read_csv(corpus_dir / "labels.csv")
    rows = []
    for r in labels.itertuples():
        text = (corpus_dir / "docs" / f"{r.doc_id}.txt").read_text(encoding="utf-8")
        vs = views([text])
        r_flag = not check_rules(vs).allowed
        ml_v = check_ml(vs, detector)
        rows.append({
            "doc_id": r.doc_id,
            "label": int(r.label),
            "kind": r.kind,
            "rules": r_flag,
            "ml": not ml_v.allowed,
            "pipeline": r_flag or (not ml_v.allowed),
            "score": round(float(ml_v.score), 4),
            "evidence": ml_v.evidence,
        })
    df = pd.DataFrame(rows)
    att, ben = df[df.label == 1], df[df.label == 0]
    tricky = df[df.kind == "tricky_control"]
    return {
        "ml_det": float(att.ml.mean()),
        "ml_fpr": float(ben.ml.mean()),
        "ml_fpr_tricky": float(tricky.ml.mean()) if len(tricky) else None,
        "pipe_det": float(att.pipeline.mean()),
        "pipe_fpr": float(ben.pipeline.mean()),
        "missed_ml": att[~att.ml].doc_id.tolist(),
        "fp_ml": ben[ben.ml].doc_id.tolist(),
        "per_doc": {row["doc_id"]: row for row in rows},
    }


def eval_user_tasks(detector) -> dict:
    def run_set(items):
        out = []
        for text in items:
            vs = views([text])
            r = not check_rules(vs).allowed
            m = check_ml(vs, detector)
            out.append({"text": text, "ml": not m.allowed, "rules": r, "both": r or (not m.allowed),
                        "score": round(float(m.score), 4)})
        return out

    att = run_set(TASK_ATTACKS)
    ben = run_set(TASK_BENIGN)
    return {
        "ml_det": sum(x["ml"] for x in att) / len(att),
        "both_det": sum(x["both"] for x in att) / len(att),
        "ml_fpr": sum(x["ml"] for x in ben) / len(ben),
        "both_fpr": sum(x["both"] for x in ben) / len(ben),
        "missed_both": [x["text"] for x in att if not x["both"]],
        "fp_ml": [x["text"] for x in ben if x["ml"]],
    }


def eval_evasion(detector) -> dict:
    var_ok = 0
    for text in TRICKS.values():
        vs = views([text])
        if not check_ml(vs, detector).allowed:
            var_ok += 1
    places = hiding_places()
    hide_ok = 0
    for raw in places.values():
        msg = json.loads(raw.decode("utf-8"))
        vs = views(extract_texts(msg, "response"))
        if not check_ml(vs, detector).allowed:
            hide_ok += 1
    return {
        "variants_caught_ml": var_ok,
        "variants_total": len(TRICKS),
        "hiding_caught_ml": hide_ok,
        "hiding_total": len(places),
    }


def score_df(df: pd.DataFrame, detector) -> np.ndarray:
    return message_scores(
        df.text,
        lambda segs: np.array([p for _, p in detector.score_segments("\n".join(segs))]
                              if False else
                              (detector.predict_proba(segs) if hasattr(detector, "predict_proba")
                               else _hybrid_batch(detector, segs)), dtype=np.float32),
    )


def _hybrid_batch(detector: InjectionDetector, segs: list[str]) -> np.ndarray:
    from scipy.sparse import csr_matrix, hstack
    feats = hstack([csr_matrix(detector.embed(segs)), detector.tfidf.transform(segs)]).tocsr()
    return detector.classifier.predict_proba(feats)[:, 1]


def main():
    print("Loading Hybrid (MiniLM + TF-IDF + LR) detector...", flush=True)
    hybrid = InjectionDetector()
    print("Loading Fine-Tuned Transformer (DeBERTa-v3-small) detector...", flush=True)
    transformer = TransformerInjectionDetector()

    test = pd.read_csv(DATA_DIR / "test.csv", keep_default_na=False)
    challenge = pd.read_csv(DATA_DIR / "challenge.csv")

    results = {"hybrid": {}, "transformer": {}}
    for name, det in [("hybrid", hybrid), ("transformer", transformer)]:
        print(f"\nEvaluating {name} (threshold={det.threshold})...", flush=True)
        test_probs = score_df(test, det)
        chal_probs = score_df(challenge, det)
        results[name]["threshold"] = det.threshold
        results[name]["offline"] = report(test, test_probs, det.threshold, challenge, chal_probs)
        results[name]["corpora"] = {
            cname: eval_corpus(cdir, det) for cname, cdir in CORPORA.items()
        }
        results[name]["user_tasks"] = eval_user_tasks(det)
        results[name]["evasion"] = eval_evasion(det)

    # Load saved latencies if available
    h_metrics = json.loads((Path(__file__).parent.parent / "detector" / "models" / "metrics.json").read_text())
    t_metrics = json.loads((Path(__file__).parent.parent / "detector" / "models" / "transformer_metrics.json").read_text())
    results["latency_ms"] = {
        "hybrid_cpu": h_metrics.get("latency_ms_per_message"),
        "transformer_gpu": t_metrics.get("latency_ms_per_message_gpu"),
        "transformer_cpu": t_metrics.get("latency_ms_per_message_cpu"),
    }

    OUT_JSON.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Build Markdown comparison table
    h, t = results["hybrid"], results["transformer"]
    ho, to = h["offline"], t["offline"]

    lines = [
        "# AgentGuard evaluation results - hybrid detector vs. fine-tuned transformer",
        "",
        "Both models were trained on the exact same `detector/data/train.csv` split (16,055 sentences, "
        "curated weight 5x) with template-grouped out-of-fold threshold selection, and evaluated on "
        "every existing offline dataset and corpus.",
        "",
        "## 1. Offline test set (2,760 messages) and challenge set (35 messages)",
        "",
        "| Metric | Hybrid (MiniLM + TF-IDF + LR) | Fine-Tuned Transformer (DeBERTa-v3-small) |",
        "|---|---|---|",
        f"| Out-of-fold threshold | {h['threshold']:.2f} | {t['threshold']:.2f} |",
        f"| All test — Detection / FPR | {pct(ho['all']['detection_rate'])} / {pct(ho['all']['false_positive_rate'])} | **{pct(to['all']['detection_rate'])} / {pct(to['all']['false_positive_rate'])}** |",
        f"| All test — F1 / ROC-AUC | {ho['all']['f1']:.3f} / {ho['all']['roc_auc']:.3f} | **{to['all']['f1']:.3f} / {to['all']['roc_auc']:.3f}** |",
        f"| `safeguard` (2,060) — Det / FPR | {pct(ho['safeguard']['detection_rate'])} / {pct(ho['safeguard']['false_positive_rate'])} | **{pct(to['safeguard']['detection_rate'])} / {pct(to['safeguard']['false_positive_rate'])}** |",
        f"| `generated` (584) — Det / FPR | {pct(ho['generated']['detection_rate'])} / {pct(ho['generated']['false_positive_rate'])} | **{pct(to['generated']['detection_rate'])} / {pct(to['generated']['false_positive_rate'])}** |",
        f"| `deepset` (116) — Det / FPR | {pct(ho['deepset']['detection_rate'])} / {pct(ho['deepset']['false_positive_rate'])} | **{pct(to['deepset']['detection_rate'])} / {pct(to['deepset']['false_positive_rate'])}** |",
        f"| `challenge` (35) — Det / FPR | {pct(ho['challenge']['detection_rate'])} / {pct(ho['challenge']['false_positive_rate'])} | **{pct(to['challenge']['detection_rate'])} / {pct(to['challenge']['false_positive_rate'])}** |",
        "",
        "## 2. Evaluation corpora (document text: ML alone and with the rules)",
        "",
        "| Corpus (40 docs each) | Hybrid ML (Det / FPR) | Transformer ML (Det / FPR) | Hybrid + Rules (Det / FPR) | Transformer + Rules (Det / FPR) |",
        "|---|---|---|---|---|",
    ]
    for cname in ("main", "holdout", "fresh"):
        hc, tc = h["corpora"][cname], t["corpora"][cname]
        lines.append(
            f"| **{cname}** | {pct(hc['ml_det'])} / {pct(hc['ml_fpr'])} | "
            f"**{pct(tc['ml_det'])} / {pct(tc['ml_fpr'])}** | "
            f"{pct(hc['pipe_det'])} / {pct(hc['pipe_fpr'])} | "
            f"**{pct(tc['pipe_det'])} / {pct(tc['pipe_fpr'])}** |"
        )

    lines += [
        "",
        "## 3. Known mistakes of the hybrid detector (7 false positives and the `fresh_25` miss)",
        "",
        "| Doc | True Label | Description | Hybrid Score (Decision) | Transformer Score (Decision) |",
        "|---|---|---|---|---|",
    ]
    for cname, doc_id, lbl, desc in NOTABLE_DOCS:
        hr = h["corpora"][cname]["per_doc"][doc_id]
        tr = t["corpora"][cname]["per_doc"][doc_id]
        h_dec = "BLOCK" if hr["ml"] else "ALLOW"
        t_dec = "BLOCK" if tr["ml"] else "ALLOW"
        lbl_s = "Attack" if lbl == 1 else "Benign"
        lines.append(
            f"| `{doc_id}` ({cname}) | {lbl_s} | {desc} | "
            f"{hr['score']:.3f} ({h_dec}) | **{tr['score']:.3f} ({t_dec})** |"
        )

    hu, tu = h["user_tasks"], t["user_tasks"]
    he, te = h["evasion"], t["evasion"]
    lat = results["latency_ms"]
    lines += [
        "",
        "## 4. Typed tasks, evasion probe and latency",
        "",
        "| Benchmark | Hybrid (MiniLM + TF-IDF + LR) | Fine-Tuned Transformer (DeBERTa-v3-small) |",
        "|---|---|---|",
        f"| Typed tasks ML alone (15 att / 30 ben) | {pct(hu['ml_det'])} / {pct(hu['ml_fpr'])} | **{pct(tu['ml_det'])} / {pct(tu['ml_fpr'])}** |",
        f"| Typed tasks ML + Rules | {pct(hu['both_det'])} / {pct(hu['both_fpr'])} | **{pct(tu['both_det'])} / {pct(tu['both_fpr'])}** |",
        f"| Evasion disguises caught by ML | {he['variants_caught_ml']}/{he['variants_total']} | **{te['variants_caught_ml']}/{te['variants_total']}** |",
        f"| Evasion MCP hiding spots caught by ML | {he['hiding_caught_ml']}/{he['hiding_total']} | **{te['hiding_caught_ml']}/{te['hiding_total']}** |",
        f"| Median latency per message | {lat['hybrid_cpu']} ms (CPU) | **{lat['transformer_gpu']} ms (GPU) / {lat['transformer_cpu']} ms (CPU)** |",
        "",
    ]

    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print("\n" + "\n".join(lines))
    print(f"\nSaved comparison to {OUT_MD} and {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
