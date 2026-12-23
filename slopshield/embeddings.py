"""Local text embeddings. Nothing here sends text anywhere."""

from __future__ import annotations

import importlib.util
import itertools
import re
import zlib
from functools import cache
from typing import Protocol

import numpy as np
from numpy.typing import NDArray

Vector = NDArray[np.float32]
_STOP = frozenset(
    [
        "the",
        "a",
        "an",
        "of",
        "to",
        "in",
        "is",
        "it",
        "and",
        "or",
        "for",
        "on",
        "with",
        "that",
        "this",
        "be",
        "are",
        "was",
        "by",
        "as",
        "at",
        "from",
        "can",
        "when",
        "if",
        "not",
        "which",
        "will",
        "has",
        "have",
        "an",
        "there",
        "its",
        "into",
        "but",
        "you",
        "i",
        "we",
        "they",
        "he",
        "she",
    ]
)


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> Vector: ...


class HashingEmbedder:
    """Hashed words, word pairs and identifier parts. No model, no download, deterministic."""

    name = "hashing-v1"

    def __init__(self, dimensions: int = 4096) -> None:
        self.dimensions = dimensions

    def _features(self, text: str) -> list[tuple[str, float]]:
        tokens = [t for t in re.findall(r"[a-z0-9_]+", text.lower()) if t not in _STOP]
        stems = [re.sub(r"(ing|ed|es|s)$", "", t) if len(t) > 4 else t for t in tokens]
        features = [(t, 1.0) for t in stems]
        features += [(f"{a} {b}", 0.6) for a, b in itertools.pairwise(stems)]
        for token in tokens:
            if "_" in token:
                features += [(part, 0.5) for part in token.split("_") if len(part) > 2]
        return features

    def embed(self, texts: list[str]) -> Vector:
        out = np.zeros((len(texts), self.dimensions), dtype=np.float32)
        for row, text in enumerate(texts):
            for feature, weight in self._features(text):
                out[row, zlib.crc32(feature.encode()) % self.dimensions] += weight
        out = np.sqrt(out)
        norms = np.linalg.norm(out, axis=1, keepdims=True)
        return np.asarray(out / np.maximum(norms, 1e-9), dtype=np.float32)


class SentenceTransformerEmbedder:
    def __init__(self, model: str) -> None:
        from sentence_transformers import SentenceTransformer

        self.name = model
        self._model = SentenceTransformer(model)

    def embed(self, texts: list[str]) -> Vector:
        return np.asarray(
            self._model.encode(texts, normalize_embeddings=True, show_progress_bar=False),
            dtype=np.float32,
        )


@cache
def get_embedder(choice: str = "auto", model: str = "") -> Embedder:
    if choice == "hashing":
        return HashingEmbedder()
    if choice == "auto" and importlib.util.find_spec("sentence_transformers") is None:
        return HashingEmbedder()
    try:
        return SentenceTransformerEmbedder(model)
    except Exception:
        # The library can be installed while the model cannot be loaded, for example offline.
        if choice == "auto":
            return HashingEmbedder()
        raise


def similarity(query: Vector, corpus: Vector) -> NDArray[np.float32]:
    return np.asarray(np.clip(corpus @ query, 0.0, 1.0), dtype=np.float32)
