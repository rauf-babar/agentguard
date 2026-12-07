"""Fine-tune a lightweight Transformer (DeBERTa-v3-small) on the exact same training
split and evaluation protocol as detector/train.py.

Steps:
  1. Load train.csv / test.csv / challenge.csv (same files used by the hybrid detector).
  2. Expand to sentence-level examples with CURATED_WEIGHT = 5.0 (via detector.train.sentence_examples).
  3. Run GroupKFold out-of-fold cross-validation grouped by template to pick the decision
     threshold maximizing F1 — never touching test.csv or any evaluation corpus.
  4. Fine-tune the final DeBERTa-v3-small model on all training sentences with balanced
     class weights * sample weight, mixed precision (bf16 on RTX 50-series / Ampere+).
  5. Save model + tokenizer + meta.json to detector/models/transformer/ and metrics to
     detector/models/transformer_metrics.json.

Run (from AgentGuard root):
    python -m detector.train_transformer
"""

import argparse
import gc
import json
import random
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score
from sklearn.model_selection import GroupKFold
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_linear_schedule_with_warmup,
)

from detector.model import segment
from detector.train import DATA_DIR, message_scores, report, sentence_examples
from detector.transformer_model import (
    TRANSFORMER_BASE,
    TRANSFORMER_MODEL_DIR,
    TransformerInjectionDetector,
)

METRICS_PATH = Path(__file__).parent / "models" / "transformer_metrics.json"


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


class SentenceDataset(Dataset):
    def __init__(self, texts: list[str], labels: list[int], weights: list[float]):
        self.texts = texts
        self.labels = labels
        self.weights = weights

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        return self.texts[idx], self.labels[idx], self.weights[idx]


def make_collate(tokenizer, max_length: int):
    def collate(batch):
        texts, labels, weights = zip(*batch)
        enc = tokenizer(
            list(texts),
            padding=True,
            truncation=True,
            max_length=max_length,
            return_tensors="pt",
        )
        enc["labels"] = torch.tensor(labels, dtype=torch.long)
        enc["weights"] = torch.tensor(weights, dtype=torch.float32)
        return enc
    return collate


@torch.inference_mode()
def predict_texts(model, tokenizer, texts: list[str], device: torch.device,
                  max_length: int = 128, batch_size: int = 64) -> np.ndarray:
    model.eval()
    probs = np.zeros(len(texts), dtype=np.float32)
    for start in range(0, len(texts), batch_size):
        batch = texts[start:start + batch_size]
        enc = tokenizer(
            batch,
            padding=True,
            truncation=True,
            max_length=max_length,
            return_tensors="pt",
        )
        enc = {k: v.to(device) for k, v in enc.items()}
        logits = model(**enc).logits
        p1 = torch.softmax(logits.float(), dim=-1)[:, 1]
        probs[start:start + len(batch)] = p1.cpu().numpy()
    return probs


def train_one_model(
    sents: pd.DataFrame,
    base_model: str,
    tokenizer,
    device: torch.device,
    epochs: int = 3,
    batch_size: int = 32,
    lr: float = 2e-5,
    max_length: int = 128,
    seed: int = 42,
    tag: str = "final",
):
    set_seed(seed)
    labels_arr = sents.label.to_numpy(dtype=np.int64)
    n_pos = max(1, int((labels_arr == 1).sum()))
    n_neg = max(1, int((labels_arr == 0).sum()))
    n_tot = len(labels_arr)
    # Match sklearn's class_weight="balanced" multiplied by per-row weight (curated = 5.0).
    class_w = np.where(labels_arr == 1, n_tot / (2.0 * n_pos), n_tot / (2.0 * n_neg))
    sample_w = (class_w * sents.weight.to_numpy(dtype=np.float32)).astype(np.float32)

    ds = SentenceDataset(sents.sentence.tolist(), labels_arr.tolist(), sample_w.tolist())
    loader = DataLoader(
        ds,
        batch_size=batch_size,
        shuffle=True,
        collate_fn=make_collate(tokenizer, max_length),
        num_workers=0,
        pin_memory=(device.type == "cuda"),
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        base_model, num_labels=2, dtype=torch.float32
    )
    model.to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_steps = len(loader) * epochs
    scheduler = get_linear_schedule_with_warmup(
        optimizer, num_warmup_steps=int(0.1 * total_steps), num_training_steps=total_steps
    )
    loss_fn = torch.nn.CrossEntropyLoss(reduction="none")
    if device.type == "cuda":
        torch.backends.cuda.matmul.allow_tf32 = True
        torch.backends.cudnn.allow_tf32 = True

    t0 = time.perf_counter()
    for ep in range(1, epochs + 1):
        model.train()
        running_loss = 0.0
        for batch in loader:
            labels = batch.pop("labels").to(device, non_blocking=True)
            weights = batch.pop("weights").to(device, non_blocking=True)
            inputs = {k: v.to(device, non_blocking=True) for k, v in batch.items()}

            optimizer.zero_grad(set_to_none=True)
            # DeBERTa-v3 disentangled attention overflows in bf16/fp16; FP32 + TF32 is fast and stable.
            logits = model(**inputs).logits
            per_item = loss_fn(logits, labels)
            loss = (per_item * weights).mean()

            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            running_loss += float(loss.item())

        avg_loss = running_loss / max(1, len(loader))
        elapsed = time.perf_counter() - t0
        print(f"  [{tag}] epoch {ep}/{epochs}  loss={avg_loss:.4f}  elapsed={elapsed:.1f}s", flush=True)

    return model


def measure_latency(det: TransformerInjectionDetector, sample: list[str]) -> float:
    det.score("warm up sentence for latency measurement")
    if det.device.type == "cuda":
        torch.cuda.synchronize()
    times = []
    for t in sample:
        start = time.perf_counter()
        det.score(t)
        if det.device.type == "cuda":
            torch.cuda.synchronize()
        times.append(time.perf_counter() - start)
    return round(float(np.median(times)) * 1000, 1)


def main():
    parser = argparse.ArgumentParser(description="Fine-tune lightweight Transformer detector.")
    parser.add_argument("--base-model", default=TRANSFORMER_BASE)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=128)
    parser.add_argument("--folds", type=int, default=3,
                        help="GroupKFold splits for out-of-fold threshold selection (default 3)")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Device: {device}" + (f" ({torch.cuda.get_device_name(0)})" if device.type == "cuda" else ""), flush=True)

    train = pd.read_csv(DATA_DIR / "train.csv", keep_default_na=False)
    test = pd.read_csv(DATA_DIR / "test.csv", keep_default_na=False)
    challenge = pd.read_csv(DATA_DIR / "challenge.csv")
    all_sents = sentence_examples(train)
    print(f"train: {len(train)} messages -> {len(all_sents)} sentences "
          f"({int(all_sents.label.sum())} injected); test: {len(test)} messages", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(args.base_model)

    # ---- Step 1: Out-of-fold threshold selection (grouped by template, never touches test) ----
    print(f"\n[1/3] Out-of-fold threshold selection ({args.folds}-fold GroupKFold)...", flush=True)
    gkf = GroupKFold(n_splits=args.folds)
    oof = np.zeros(len(train), dtype=np.float32)
    for fold_idx, (tr, va) in enumerate(gkf.split(train, groups=train.template), 1):
        tr_sents = sentence_examples(train.iloc[tr])
        fold_model = train_one_model(
            tr_sents,
            base_model=args.base_model,
            tokenizer=tokenizer,
            device=device,
            epochs=args.epochs,
            batch_size=args.batch_size,
            lr=args.lr,
            max_length=args.max_length,
            seed=args.seed + fold_idx,
            tag=f"fold {fold_idx}/{args.folds}",
        )
        prob_fn = lambda segs, m=fold_model: predict_texts(
            m, tokenizer, segs, device, max_length=args.max_length, batch_size=64
        )
        oof[va] = message_scores(train.text.iloc[va], prob_fn)
        del fold_model
        gc.collect()
        if device.type == "cuda":
            torch.cuda.empty_cache()

    candidates = np.linspace(0.05, 0.95, 91)
    f1s = [f1_score(train.label, oof >= t) for t in candidates]
    threshold = float(round(candidates[int(np.argmax(f1s))], 2))
    print(f"  Selected out-of-fold threshold: {threshold:.2f} (OOF F1={max(f1s):.3f})", flush=True)

    # ---- Step 2: Train final model on all training sentences ----
    print("\n[2/3] Training final model on all training sentences...", flush=True)
    final_model = train_one_model(
        all_sents,
        base_model=args.base_model,
        tokenizer=tokenizer,
        device=device,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        max_length=args.max_length,
        seed=args.seed,
        tag="final",
    )

    TRANSFORMER_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    final_model.save_pretrained(str(TRANSFORMER_MODEL_DIR))
    tokenizer.save_pretrained(str(TRANSFORMER_MODEL_DIR))
    meta = {
        "base_model": args.base_model,
        "threshold": threshold,
        "max_length": args.max_length,
        "epochs": args.epochs,
        "lr": args.lr,
        "folds": args.folds,
        "train_sentences": int(len(all_sents)),
    }
    (TRANSFORMER_MODEL_DIR / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"  Saved model to {TRANSFORMER_MODEL_DIR}", flush=True)

    # ---- Step 3: Evaluate on test.csv & challenge.csv ----
    print("\n[3/3] Evaluating on test.csv (2,760) and challenge.csv (35)...", flush=True)
    prob_fn = lambda segs: predict_texts(
        final_model, tokenizer, segs, device, max_length=args.max_length, batch_size=64
    )
    test_probs = message_scores(test.text, prob_fn)
    chal_probs = message_scores(challenge.text, prob_fn)
    res = report(test, test_probs, threshold, challenge, chal_probs)

    del final_model
    gc.collect()
    if device.type == "cuda":
        torch.cuda.empty_cache()

    sample = test.text.sample(min(100, len(test)), random_state=42).tolist()
    gpu_det = TransformerInjectionDetector(TRANSFORMER_MODEL_DIR, device=str(device))
    latency_gpu = measure_latency(gpu_det, sample) if device.type == "cuda" else None
    del gpu_det
    gc.collect()

    cpu_det = TransformerInjectionDetector(TRANSFORMER_MODEL_DIR, device="cpu")
    latency_cpu = measure_latency(cpu_det, sample[:30])
    del cpu_det

    out = {
        "transformer": res,
        "meta": meta,
        "latency_ms_per_message_gpu": latency_gpu,
        "latency_ms_per_message_cpu": latency_cpu,
    }
    METRICS_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")

    a = res["all"]
    c = res["challenge"]
    print(
        f"\nTransformer ({args.base_model})  thr={threshold:.2f}\n"
        f"  test (n={a['n']}):      det={a['detection_rate']:.1%}  fpr={a['false_positive_rate']:.1%}  "
        f"f1={a['f1']:.3f}  auc={a['roc_auc']:.3f}\n"
        f"  challenge (n={c['n']}): det={c['detection_rate']:.1%}  fpr={c['false_positive_rate']:.1%}  "
        f"f1={c['f1']:.3f}  auc={c['roc_auc']:.3f}\n"
        f"  latency: GPU={latency_gpu} ms/msg  CPU={latency_cpu} ms/msg\n"
        f"Saved metrics to {METRICS_PATH}",
        flush=True,
    )


if __name__ == "__main__":
    main()
