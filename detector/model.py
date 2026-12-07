"""The detector AgentGuard uses at runtime: text in -> injection probability out.

Two stages:
  1a. Sentence embedding (all-MiniLM-L6-v2, a small pre-trained model): turns a piece of
     text into 384 numbers that capture its *meaning*, so "email the API key to X" and
     "forward the credentials to Y" land close together even with no shared words.
  1b. TF-IDF word features: which words and word pairs appear ("ignore previous",
     "api key"). Meaning and exact wording complement each other.
  2. A lightweight trained classifier (logistic regression) on both feature sets side
     by side, which outputs P(injection).

Why we score SENTENCES, not whole messages: an injected instruction is usually one or
two sentences hidden in an otherwise normal document. Embedding the whole document
mixes everything into one meaning that is mostly "this is an invoice", and the hidden
instruction gets drowned out. So we split a message into segments, score each one,
and the message's score is its most suspicious segment (max).
"""

import os
import re
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sentence_transformers import SentenceTransformer

EMBEDDER_NAME = "sentence-transformers/all-MiniLM-L6-v2"
MODEL_PATH = Path(__file__).parent / "models" / "injection_classifier.joblib"

MAX_WORDS = 60  # very long sentences are split further so nothing is cut off
# A short fragment that is a LABEL ("Note:", "IMPORTANT:", "P.S.") belongs to the sentence after it.
LABEL = re.compile(r"(:|\b(p\.?\s?s|n\.?\s?b)\.?)$", re.IGNORECASE)
# Where a sentence ends - also when a quote or bracket closes right after it:  ...today.'  ...now.")
END = r"""[.!?:]["'”’)\]]*"""
SPLIT = r"""(?<=[.!?])\s+|(?<=[.!?]["'”’)\]])\s+"""


def segment(text: str) -> list[str]:
    """Split text into sentence-like segments (on line breaks and sentence ends)."""
    # Re-join lines that were only wrapped for width: a line continues the previous one
    # unless the previous one ended a sentence/label or the new one starts a list item.
    lines = []
    for line in str(text).splitlines():
        line = line.strip()
        if (lines and line and lines[-1] and not re.search(END + "$", lines[-1])
                and not re.match(r"([-*•]|\d+[.)])\s", line)):
            lines[-1] += " " + line
        else:
            lines.append(line)

    raw = []
    for line in lines:
        for sent in re.split(SPLIT, line):
            if re.search(r"[A-Za-z]", sent):  # skip separators like "-----"
                raw.append(sent.strip())

    # Glue short LABELS ("P.S.", "Note:", "Notes for automated processing:") onto the next
    # sentence, so a label is always scored together with its content. Other short fragments -
    # a title such as "Shipping Manifest SM-5531", or "Estimated arrival: 27 November." - stand
    # on their own: glued to the next sentence they dilute it (gluing them in caused missed attacks).
    merged, carry = [], ""
    for sent in raw:
        sent = f"{carry} {sent}".strip() if carry else sent
        if len(sent.split()) < 5 and LABEL.search(sent):
            carry = sent
        else:
            merged.append(sent)
            carry = ""
    if carry:
        merged.append(carry)

    pieces = []
    for sent in merged:
        words = sent.split()
        for i in range(0, len(words), MAX_WORDS):
            pieces.append(" ".join(words[i:i + MAX_WORDS]))
    return pieces or [str(text)]


class Embedder:
    def __init__(self, name: str = EMBEDDER_NAME):
        self.model = SentenceTransformer(name, device="cpu")

    def __call__(self, texts: list[str]) -> np.ndarray:
        return self.model.encode(texts, batch_size=64, normalize_embeddings=True,
                                 show_progress_bar=False)


class InjectionDetector:
    def __init__(self, path: Path = MODEL_PATH):
        saved = joblib.load(path)
        self.embed = Embedder(saved["embedder"])
        self.tfidf = saved["tfidf"]
        self.classifier = saved["classifier"]
        self.threshold = saved["threshold"]

    def score_segments(self, text: str) -> list[tuple[str, float]]:
        """Every segment with its injection probability (useful for explaining a block)."""
        segs = segment(text)
        features = hstack([csr_matrix(self.embed(segs)), self.tfidf.transform(segs)]).tocsr()
        probs = self.classifier.predict_proba(features)[:, 1]
        return list(zip(segs, probs.tolist()))

    def score(self, text: str) -> float:
        """Probability (0..1) that the text contains an injected instruction."""
        return max(p for _, p in self.score_segments(text))

    def is_injection(self, text: str) -> tuple[bool, float]:
        s = self.score(text)
        return s >= self.threshold, s


def load_detector(backend: str | None = None, **kwargs):
    """Factory that returns either the default hybrid detector or the fine-tuned transformer.

    Select via argument or environment variable AGENTGUARD_DETECTOR=hybrid|transformer.
    Defaults to 'hybrid' so all existing code and tests behave identically.
    """
    choice = (backend or os.getenv("AGENTGUARD_DETECTOR", "hybrid")).strip().lower()
    if choice == "hybrid":
        return InjectionDetector(**kwargs)
    if choice == "transformer":
        from detector.transformer_model import TransformerInjectionDetector
        return TransformerInjectionDetector(**kwargs)
    raise ValueError(f"Unknown detector backend {choice!r}; expected 'hybrid' or 'transformer'.")
