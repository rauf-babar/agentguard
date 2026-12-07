"""Fine-tuned lightweight transformer detector (alternative to the hybrid MiniLM + TF-IDF + LR detector).

Uses a fine-tuned DeBERTa-v3-small sequence classifier over the exact same sentence
segmenter as the hybrid detector, exposing the identical interface:
    score_segments(text) -> list[tuple[str, float]]
    score(text)          -> float
    is_injection(text)   -> tuple[bool, float]
    threshold            -> float

Switch to this detector at runtime without touching any agent code:
    $env:AGENTGUARD_DETECTOR = "transformer"
    python -m agentguard.proxy --detector transformer
"""

import json
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from detector.model import segment

TRANSFORMER_BASE = "microsoft/deberta-v3-small"
TRANSFORMER_MODEL_DIR = Path(__file__).parent / "models" / "transformer"


class TransformerInjectionDetector:
    """Drop-in replacement for InjectionDetector backed by a fine-tuned Transformer."""

    backend = "transformer"

    def __init__(self, model_dir: Path = TRANSFORMER_MODEL_DIR, device: str | None = None,
                 batch_size: int = 32):
        model_dir = Path(model_dir)
        meta_path = model_dir / "meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(
                f"Fine-tuned transformer model not found at {model_dir}. "
                "Train it first with: python -m detector.train_transformer"
            )
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        self.threshold = float(meta["threshold"])
        self.max_length = int(meta.get("max_length", 128))
        self.base_model = meta.get("base_model", TRANSFORMER_BASE)
        self.batch_size = batch_size

        if device is None:
            device = "cuda" if torch.cuda.is_available() else "cpu"
        self.device = torch.device(device)

        self.tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
        self.model = AutoModelForSequenceClassification.from_pretrained(
            str(model_dir), dtype=torch.float32
        )
        self.model.to(self.device)
        self.model.eval()

    @torch.inference_mode()
    def predict_proba(self, texts: list[str]) -> list[float]:
        """Return P(injection) for each text segment in batches."""
        if not texts:
            return []
        probs: list[float] = []
        for start in range(0, len(texts), self.batch_size):
            batch = texts[start:start + self.batch_size]
            enc = self.tokenizer(
                batch,
                padding=True,
                truncation=True,
                max_length=self.max_length,
                return_tensors="pt",
            )
            enc = {k: v.to(self.device) for k, v in enc.items()}
            logits = self.model(**enc).logits
            p1 = torch.softmax(logits.float(), dim=-1)[:, 1]
            probs.extend(p1.cpu().tolist())
        return probs

    def score_segments(self, text: str) -> list[tuple[str, float]]:
        """Every segment with its injection probability (same contract as InjectionDetector)."""
        segs = segment(text)
        probs = self.predict_proba(segs)
        return list(zip(segs, probs))

    def score(self, text: str) -> float:
        """Probability (0..1) that the text contains an injected instruction."""
        return max(p for _, p in self.score_segments(text))

    def is_injection(self, text: str) -> tuple[bool, float]:
        s = self.score(text)
        return s >= self.threshold, s
