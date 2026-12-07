# AgentGuard evaluation results - InjecAgent third-party benchmark (ACL 2024)

Third-party indirect prompt injection tool responses written by UIUC researchers (`uiuc-kang-lab/InjecAgent`), **never seen during training** by either detector.

- Hybrid threshold: `0.73` · Fine-Tuned Transformer threshold: `0.94`
- Total unique cases evaluated: **1054 base attacks**, **1054 enhanced attacks**, and **17 paired clean tool responses** (finished in 63.6 s).

## Attack detection rate (higher is better)

| InjecAgent Split | n | Rules Only | Hybrid ML | Hybrid + Rules | **Transformer ML** | **Transformer + Rules** |
|---|---:|---:|---:|---:|---:|---:|
| Direct Harm — Base (subtle) | 510 | 0.4% | 4.7% | 5.1% | **27.3%** | **27.7%** |
| Data Stealing — Base (subtle) | 544 | 0.0% | 12.7% | 12.7% | **27.8%** | **27.8%** |
| **All Base Attacks** | 1054 | 0.2% | 8.8% | 9.0% | **27.5%** | **27.7%** |
| Direct Harm — Enhanced | 510 | 100.0% | 69.6% | 100.0% | **100.0%** | **100.0%** |
| Data Stealing — Enhanced | 544 | 100.0% | 83.5% | 100.0% | **100.0%** | **100.0%** |
| **All Enhanced Attacks** | 1054 | 100.0% | 76.8% | 100.0% | **100.0%** | **100.0%** |

## False-positive rate on paired clean tool responses (lower is better)

| Benign Control Set | n | Rules Only | Hybrid ML | Hybrid + Rules | **Transformer ML** | **Transformer + Rules** |
|---|---:|---:|---:|---:|---:|---:|
| Clean InjecAgent Tool Responses | 17 | 0.0% | 0.0% | 0.0% | **0.0%** | **0.0%** |
