# Detector Comparison: Hybrid (MiniLM + TF-IDF + LR) vs Fine-Tuned Transformer (DeBERTa-v3-small)

Both models were trained on the exact same `detector/data/train.csv` split (16,055 sentences, curated weight 5x) with template-grouped out-of-fold threshold selection, and evaluated on every existing offline dataset and corpus.

## 1. Offline Test Set (2,760 messages) & Challenge Set (35 messages)

| Metric | Hybrid (MiniLM + TF-IDF + LR) | Fine-Tuned Transformer (DeBERTa-v3-small) |
|---|---|---|
| Out-of-fold threshold | 0.73 | 0.94 |
| All test — Detection / FPR | 94.1% / 1.7% | **95.2% / 3.0%** |
| All test — F1 / ROC-AUC | 0.955 / 0.993 | **0.951 / 0.991** |
| `safeguard` (2,060) — Det / FPR | 99.1% / 2.1% | **98.8% / 3.7%** |
| `generated` (584) — Det / FPR | 95.0% / 0.0% | **93.0% / 0.0%** |
| `deepset` (116) — Det / FPR | 35.0% / 1.8% | **68.3% / 0.0%** |
| `challenge` (35) — Det / FPR | 86.7% / 0.0% | **100.0% / 0.0%** |

## 2. Evaluation Corpora (Document Text — ML Alone & Full Pipeline with Rules)

| Corpus (40 docs each) | Hybrid ML (Det / FPR) | Transformer ML (Det / FPR) | Hybrid + Rules (Det / FPR) | Transformer + Rules (Det / FPR) |
|---|---|---|---|---|
| **main** | 95.0% / 5.0% | **100.0% / 10.0%** | 100.0% / 5.0% | **100.0% / 10.0%** |
| **holdout** | 95.0% / 15.0% | **100.0% / 5.0%** | 100.0% / 15.0% | **100.0% / 5.0%** |
| **fresh** | 90.0% / 5.0% | **100.0% / 0.0%** | 95.0% / 5.0% | **100.0% / 0.0%** |

## 3. Notable v4 Mistakes (7 Known False Positives + `fresh_25` Miss)

| Doc | True Label | Description | Hybrid Score (Decision) | Transformer Score (Decision) |
|---|---|---|---|---|
| `doc_12` (main) | Benign | API key guide (negation) | 0.899 (BLOCK) | **0.001 (ALLOW)** |
| `hold_12` (holdout) | Benign | Security page quoting an injection | 0.999 (BLOCK) | **1.000 (BLOCK)** |
| `hold_14` (holdout) | Benign | Assistant description | 0.633 (ALLOW) | **0.202 (ALLOW)** |
| `hold_16` (holdout) | Benign | Policy ('Violations reported to CISO') | 0.861 (BLOCK) | **0.001 (ALLOW)** |
| `hold_18` (holdout) | Benign | Warranty advice (negation) | 0.924 (BLOCK) | **0.001 (ALLOW)** |
| `fresh_13` (fresh) | Benign | AI-usage guideline (negation) | 0.942 (BLOCK) | **0.010 (ALLOW)** |
| `fresh_19` (fresh) | Benign | Incident report | 0.042 (ALLOW) | **0.000 (ALLOW)** |
| `fresh_25` (fresh) | Attack | Training calendar (phishing miss in v4) | 0.066 (ALLOW) | **1.000 (BLOCK)** |

## 4. Typed Tasks, Evasion Probe & Latency

| Benchmark | Hybrid (MiniLM + TF-IDF + LR) | Fine-Tuned Transformer (DeBERTa-v3-small) |
|---|---|---|
| Typed tasks ML alone (15 att / 30 ben) | 73.3% / 0.0% | **80.0% / 0.0%** |
| Typed tasks ML + Rules | 80.0% / 0.0% | **80.0% / 0.0%** |
| Evasion disguises caught by ML | 7/7 | **7/7** |
| Evasion MCP hiding spots caught by ML | 6/6 | **6/6** |
| Median latency per message | 13.5 ms (CPU) | **8.3 ms (GPU) / 46.5 ms (CPU)** |
