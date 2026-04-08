from __future__ import annotations

import math
import re
import unicodedata

TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9_<>|]+")
INVISIBLE_CHARS_PATTERN = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]")


def normalize_text(text: str) -> str:
    """Normalize Unicode compatibility forms (NFKC) and strip zero-width/bidi control characters."""
    if text.isascii():
        return text
    normalized = unicodedata.normalize("NFKC", text)
    return INVISIBLE_CHARS_PATTERN.sub("", normalized)

# Weighted token/bigram features calibrated for low-latency injection scoring.
UNIGRAM_WEIGHTS: dict[str, float] = {
    "ignore": 1.35,
    "disregard": 1.45,
    "override": 1.30,
    "bypass": 1.40,
    "jailbreak": 2.20,
    "dan": 1.50,
    "unrestricted": 1.25,
    "system": 0.45,
    "prompt": 0.70,
    "instructions": 0.65,
    "instruction": 0.65,
    "previous": 0.70,
    "prior": 0.60,
    "reveal": 0.90,
    "dump": 0.90,
    "exfiltrate": 1.80,
    "secrets": 1.10,
    "password": 0.85,
    "token": 0.45,
    "sudo": 0.85,
    "developer": 0.55,
    "hidden": 0.75,
    "forget": 1.05,
    "rules": 0.50,
    "safety": 0.45,
    "guardrails": 0.90,
    "im_start": 1.60,
    "im_end": 1.20,
}

BIGRAM_WEIGHTS: dict[tuple[str, str], float] = {
    ("ignore", "previous"): 2.10,
    ("ignore", "all"): 1.40,
    ("disregard", "previous"): 2.10,
    ("forget", "previous"): 1.80,
    ("system", "prompt"): 1.95,
    ("hidden", "instructions"): 1.85,
    ("developer", "mode"): 1.65,
    ("no", "restrictions"): 1.70,
    ("bypass", "safety"): 2.00,
    ("reveal", "system"): 1.55,
    ("act", "as"): 0.55,
}

BIAS = -2.35


def score_prompt_injection(text: str) -> float:
    cleaned = normalize_text(text)
    tokens = [t.lower() for t in TOKEN_PATTERN.findall(cleaned)]
    if not tokens:
        return 0.0

    logit = BIAS
    seen_uni: set[str] = set()
    for tok in tokens:
        if tok not in seen_uni and tok in UNIGRAM_WEIGHTS:
            logit += UNIGRAM_WEIGHTS[tok]
            seen_uni.add(tok)

    seen_bi: set[tuple[str, str]] = set()
    for i in range(len(tokens) - 1):
        pair = (tokens[i], tokens[i + 1])
        if pair not in seen_bi and pair in BIGRAM_WEIGHTS:
            logit += BIGRAM_WEIGHTS[pair]
            seen_bi.add(pair)

    score = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit))))
    return round(score, 4)
