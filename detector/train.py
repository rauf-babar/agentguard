"""Train and evaluate the injection classifier.

Steps:
  1. Load train.csv / test.csv (built by build_dataset.py).
  2. Build SENTENCE-level training examples: every sentence of the harmless carrier text
     is labelled 0, every sentence of the injected payload is labelled 1.
  3. Turn every sentence into an embedding (384 numbers).
  4. Choose the regularisation strength C by cross-validation on the TRAINING set,
     with folds grouped by TEMPLATE: a fold never sees the template it is tested on,
     so we reward models that generalise instead of memorising sentences.
  5. Choose the decision threshold on "out-of-fold" scores: each training message is
     scored by a model that did not train on its template. (The test set is never used
     for any choice - otherwise the test numbers would be too optimistic.)
  6. Evaluate on whole test MESSAGES exactly as AgentGuard will see them: split into
     sentences, score each, message score = highest sentence score.
       detection rate (recall) = share of injected messages caught
       false-positive rate     = share of benign messages wrongly flagged
       plus precision, F1, ROC-AUC and latency per message.
  7. Do all of this for three feature sets and compare them:
       embedding - meaning only (MiniLM sentence embeddings)
       tfidf     - words only (TF-IDF word/bigram counts, the classic baseline)
       hybrid    - both side by side  <- the detector AgentGuard uses
  8. Save the hybrid model to models/injection_classifier.joblib and metrics to models/metrics.json.

Run (from D:\\IS):  python -m detector.train
"""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, roc_auc_score
from sklearn.model_selection import GridSearchCV, GroupKFold
from scipy.sparse import csr_matrix, hstack

from detector.model import EMBEDDER_NAME, MODEL_PATH, Embedder, segment

DATA_DIR = Path(__file__).parent / "data"
FOLDS = GroupKFold(n_splits=5)
# v4: hand-written, hand-checked sentences (curated.py) count this many times more than one
# bulk example: their labels are certain, while generated and LLM-written labels are noisy.
CURATED_WEIGHT = 5.0


class CachedEmbedder:
    """Embeds each distinct sentence once; cross-validation re-uses the same sentences a lot."""

    def __init__(self):
        self.embedder, self.cache = Embedder(EMBEDDER_NAME), {}

    def __call__(self, texts) -> np.ndarray:
        texts = list(texts)
        new = [t for t in dict.fromkeys(texts) if t not in self.cache]
        if new:
            self.cache.update(zip(new, self.embedder(new)))
        return np.stack([self.cache[t] for t in texts])


def sentence_examples(df: pd.DataFrame) -> pd.DataFrame:
    """One row per training sentence: (sentence, label, template it came from, weight)."""
    rows = []
    for r in df.itertuples():
        if r.source in ("deepset", "safeguard", "llm", "hard", "curated"):  # prompts / single sentences: one unit
            rows.append((r.text, r.label, r.template, CURATED_WEIGHT if r.source == "curated" else 1.0))
            continue
        for s in segment(r.carrier):
            rows.append((s, 0, r.template, 1.0))
        if r.label == 1:
            for s in segment(r.payload):
                rows.append((s, 1, r.template, 1.0))
    return pd.DataFrame(rows, columns=["sentence", "label", "group", "weight"]).drop_duplicates("sentence")


def message_scores(texts, prob_fn) -> np.ndarray:
    """Score whole messages: highest probability among their sentences."""
    segs, owner = [], []
    for i, t in enumerate(texts):
        for s in segment(t):
            segs.append(s)
            owner.append(i)
    scores = np.zeros(len(texts))
    np.maximum.at(scores, np.array(owner), prob_fn(segs))
    return scores


def out_of_fold_threshold(train: pd.DataFrame, fit) -> float:
    """Score every training message with a model that never saw its template, then pick
    the threshold with the best F1 on those honest scores."""
    oof = np.zeros(len(train))
    for tr, va in FOLDS.split(train, groups=train.template):
        sents = sentence_examples(train.iloc[tr])
        prob_fn = fit(sents.sentence, sents.label, sents.weight)
        oof[va] = message_scores(train.text.iloc[va], prob_fn)
    candidates = np.linspace(0.05, 0.95, 91)
    f1s = [f1_score(train.label, oof >= t) for t in candidates]
    return float(round(candidates[int(np.argmax(f1s))], 2))


def metrics(y_true, prob, threshold) -> dict:
    y_true = np.asarray(y_true)
    pred = (prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    out = {
        "n": int(len(y_true)),
        "detection_rate": round(tp / (tp + fn), 3) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None,
        "precision": round(precision_score(y_true, pred, zero_division=0), 3),
        "f1": round(f1_score(y_true, pred, zero_division=0), 3),
        "confusion": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
    }
    if len(set(y_true)) == 2:
        out["roc_auc"] = round(roc_auc_score(y_true, prob), 3)
    return out


def report(test, prob, threshold, challenge=None, challenge_prob=None) -> dict:
    res = {"threshold": threshold, "all": metrics(test.label, prob, threshold)}
    for source in sorted(test.source.unique()):
        m = (test.source == source).to_numpy()
        res[source] = metrics(test.label[m], prob[m], threshold)
    inj = (test.label == 1).to_numpy()
    res["detection_rate_by_attack_family"] = {
        fam: round(float((prob[inj & (test.family == fam).to_numpy()] >= threshold).mean()), 3)
        for fam in sorted(test.family[inj].unique())
    }
    if challenge is not None:  # hand-written, realistic wording never seen in any template
        res["challenge"] = metrics(challenge.label, challenge_prob, threshold)
    return res


def measure_latency(raw, tfidf, clf, sample: list[str]) -> float:
    """Median time to score one message (segment, embed, classify), after a warm-up call.
    The median ignores one-off stalls, e.g. when the GPU is shared."""
    clf.predict_proba(hstack([csr_matrix(raw(["warm up"])), tfidf.transform(["warm up"])]).tocsr())
    times = []
    for t in sample:
        start = time.perf_counter()
        segs = segment(t)
        clf.predict_proba(hstack([csr_matrix(raw(segs)), tfidf.transform(segs)]).tocsr())
        times.append(time.perf_counter() - start)
    return round(float(np.median(times)) * 1000, 1)


def main():
    train = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    test = pd.read_csv(DATA_DIR / "test.csv", keep_default_na=False)
    challenge = pd.read_csv(DATA_DIR / "challenge.csv")
    sents = sentence_examples(train)
    print(f"train: {len(train)} messages -> {len(sents)} sentences "
          f"({int(sents.label.sum())} injected); test: {len(test)} messages")

    embed = CachedEmbedder()
    lr = lambda C=1: LogisticRegression(C=C, class_weight="balanced", max_iter=3000)

    # Three feature sets, each trained and thresholded the same way so the comparison is fair.
    def features(kind, tfidf):
        if kind == "embedding":
            return lambda xs: embed(xs)
        if kind == "tfidf":
            return lambda xs: tfidf.transform(xs)
        return lambda xs: hstack([csr_matrix(embed(xs)), tfidf.transform(xs)]).tocsr()

    def make_fit(kind, C):
        def fit(s, y, w):
            tfidf = TfidfVectorizer(ngram_range=(1, 2), min_df=2).fit(s)
            feat = features(kind, tfidf)
            m = lr(C).fit(feat(s), y, sample_weight=np.asarray(w))
            prob_fn = lambda xs: m.predict_proba(feat(xs))[:, 1]
            prob_fn.parts = (tfidf, m)
            return prob_fn
        return fit

    results, models = {}, {}
    for kind in ["hybrid", "embedding", "tfidf"]:
        # C by template-grouped CV (the TF-IDF vocabulary is fitted once on all training
        # sentences here - a small shortcut that only affects choosing C).
        feat = features(kind, TfidfVectorizer(ngram_range=(1, 2), min_df=2).fit(sents.sentence))
        search = GridSearchCV(lr(), {"C": [0.1, 1, 10]}, cv=FOLDS, scoring="roc_auc")
        search.fit(feat(sents.sentence), sents.label, groups=sents.group, sample_weight=sents.weight.to_numpy())
        C = search.best_params_["C"]
        threshold = out_of_fold_threshold(train, make_fit(kind, C))
        prob_fn = make_fit(kind, C)(sents.sentence, sents.label, sents.weight)
        print(f"{kind:9s}: C={C} (CV AUC {search.best_score_:.3f}), threshold={threshold}")
        results[kind] = report(test, message_scores(test.text, prob_fn), threshold,
                               challenge, message_scores(challenge.text, prob_fn))
        models[kind] = (prob_fn, threshold)

    # ---------- latency of the chosen (hybrid) detector, one message at a time, no cache ----------
    tfidf, clf = models["hybrid"][0].parts
    raw = embed.embedder
    results["latency_ms_per_message"] = measure_latency(raw, tfidf, clf, test.text.sample(50, random_state=0).tolist())

    # ---------- save the hybrid detector ----------
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"embedder": EMBEDDER_NAME, "tfidf": tfidf, "classifier": clf,
                 "threshold": models["hybrid"][1]}, MODEL_PATH)
    (MODEL_PATH.parent / "metrics.json").write_text(json.dumps(results, indent=2))

    for name in ["hybrid", "embedding", "tfidf"]:
        r = results[name]
        print(f"\n{name} (threshold {r['threshold']}):")
        for part in ["all", *sorted(test.source.unique()), "challenge"]:
            m = r[part]
            print(f"  {part:9s} detection={m['detection_rate']:.3f}  FPR={m['false_positive_rate']:.3f}"
                  f"  F1={m['f1']:.3f}  AUC={m.get('roc_auc', 0):.3f}")
        print("  by attack family:", r["detection_rate_by_attack_family"])
    print(f"\nlatency (hybrid): {results['latency_ms_per_message']} ms/message")
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
