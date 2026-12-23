"""Simple text hashing helpers."""

from __future__ import annotations

import hashlib


SUPPORTED_ALGORITHMS = ("sha256", "sha512", "sha1", "md5")


def hash_text(text: str, algorithm: str = "sha256") -> str:
    """Return the hex digest of text using the selected algorithm."""
    algorithm = algorithm.lower()
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported algorithm. Choose one of: {', '.join(SUPPORTED_ALGORITHMS)}")
    return hashlib.new(algorithm, text.encode("utf-8")).hexdigest()
