"""Stateless streaming feature extraction helpers (entropy, DNS lexical, periodicity)."""

from __future__ import annotations

import math
from collections import Counter

import numpy as np

# Common English / Latin character bigrams observed in benign domain names
_COMMON_BIGRAMS = frozenset(
    {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of",
        "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
        "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll",
        "be", "ma", "si", "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec",
        "pr", "no", "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut", "ss", "so", "rs",
        "un", "lo", "wa", "ge", "ie", "wh", "ee", "wi", "em", "ad", "ol", "rt", "po", "we", "na",
        "ul", "ni", "ts", "mo", "pa", "do", "cl", "mi", "go", "og", "gl", "gi", "hu", "ub", "py",
        "yt", "ik", "ki", "ip", "id", "ai", "am", "ap", "au", "av", "aw", "ay", "ba", "bi", "bl",
        "bo", "br", "bu", "by", "ck", "cr", "cu", "da", "dr", "du", "eb", "eg", "ei", "ep", "eq",
        "ev", "ex", "ey", "fa", "fe", "fi", "fl", "fr", "fu", "ga", "gh", "gn", "gr", "gu", "hy",
        "ia", "ib", "ig", "im", "ir", "iv", "ja", "jo", "ju", "ke", "kn", "ko", "ld", "lf", "lk",
        "lm", "ln", "lp", "ls", "lt", "lu", "mb", "mc", "md", "mf", "mp", "ms", "mu", "my", "nf",
        "nk", "nn", "np", "nu", "ny", "oa", "ob", "oc", "od", "oe", "oi", "ok", "oo", "op", "os",
        "ov", "ow", "ox", "oy", "ph", "pi", "pl", "pm", "pn", "pp", "pt", "pu", "qu", "rb", "rc",
        "rd", "rf", "rg", "rk", "rl", "rm", "rn", "rp", "rr", "rv", "ry", "sa", "sc", "sh", "sk",
        "sl", "sm", "sn", "sp", "su", "sw", "sy", "tc", "tl", "tm", "tn", "tt", "tu", "tw", "ty",
        "ua", "uc", "ud", "ue", "ug", "ui", "uk", "um", "up", "va", "vi", "vo", "vr", "wo", "wr",
        "xp", "ya", "ye", "yi", "yo", "yu", "za", "ze", "zi", "zo", "cs", "cd", "dn", "ww",
    }
)

# Well-known UDP amplification reflector source ports (Section 5, P1)
UDP_REFLECTOR_PORTS = frozenset({53, 123, 161, 389, 1900, 11211})


def shannon_entropy_counts(counts: Counter[str]) -> float:
    """Compute Shannon entropy (bits) from a Counter of discrete categories."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def string_shannon_entropy(text: str) -> float:
    """Compute character-level Shannon entropy (bits) of a domain label or string."""
    if not text:
        return 0.0
    return shannon_entropy_counts(Counter(text))


def extract_registered_domain(qname: str) -> str:
    """Approximate registered domain (last two labels) without active PSL/network calls."""
    cleaned = qname.strip(".").lower()
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return cleaned


def dns_lexical_features(qname: str) -> dict[str, float | int]:
    """Compute lexical features for a single DNS query name."""
    cleaned = qname.strip(".").lower()
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if not labels:
        return {
            "qname_len": 0,
            "max_label_len": 0,
            "subdomain_depth": 0,
            "entropy": 0.0,
            "digit_ratio": 0.0,
            "ngram_anomaly": 0.0,
        }

    # Analyze subdomain + SLD labels (exclude TLD when >= 2 labels)
    target_labels = labels[:-1] if len(labels) >= 2 else labels
    joined = "".join(target_labels)
    longest_label = max(target_labels, key=len)

    digits = sum(1 for ch in joined if ch.isdigit())
    digit_ratio = digits / len(joined) if joined else 0.0
    entropy = string_shannon_entropy(longest_label)

    # Analyze bigram anomaly on meaningful labels (len >= 4) to avoid 3-letter service prefixes
    meaningful = [lbl for lbl in target_labels if len(lbl) >= 4] or target_labels
    alpha_only = "".join(ch for ch in "".join(meaningful) if "a" <= ch <= "z")
    if len(alpha_only) >= 2:
        bigrams = [alpha_only[i : i + 2] for i in range(len(alpha_only) - 1)]
        uncommon = sum(1 for bg in bigrams if bg not in _COMMON_BIGRAMS)
        ngram_anomaly = uncommon / len(bigrams)
    else:
        ngram_anomaly = 0.0

    return {
        "qname_len": len(cleaned),
        "max_label_len": max(len(lbl) for lbl in labels),
        "subdomain_depth": max(0, len(labels) - 2),
        "entropy": entropy,
        "digit_ratio": digit_ratio,
        "ngram_anomaly": ngram_anomaly,
    }


def compute_iat_and_periodicity(timestamps: list[float]) -> dict[str, float | int | None]:
    """Compute IAT summary (mean, stddev, CV, MAD) and dominant period / periodicity score."""
    n = len(timestamps)
    if n < 2:
        return {
            "iat_count": 0,
            "iat_mean": 0.0,
            "iat_stddev": 0.0,
            "iat_cv": 0.0,
            "iat_mad": 0.0,
            "dominant_period": None,
            "periodicity_score": 0.0,
        }

    ts_sorted = np.sort(np.asarray(timestamps, dtype=np.float64))
    iats = np.diff(ts_sorted)
    iats = iats[iats >= 0.0]
    if len(iats) == 0:
        return {
            "iat_count": 0,
            "iat_mean": 0.0,
            "iat_stddev": 0.0,
            "iat_cv": 0.0,
            "iat_mad": 0.0,
            "dominant_period": None,
            "periodicity_score": 0.0,
        }

    mean_iat = float(np.mean(iats))
    std_iat = float(np.std(iats, ddof=1)) if len(iats) >= 2 else 0.0
    cv = (std_iat / mean_iat) if mean_iat > 1e-9 else 0.0
    med_iat = float(np.median(iats))
    mad_iat = float(np.median(np.abs(iats - med_iat)))

    dominant_period: float | None = None
    periodicity_score = 0.0

    # Autocorrelation / FFT spectral peak over binned arrival counts when span & count suffice
    span = float(ts_sorted[-1] - ts_sorted[0])
    if len(iats) >= 4 and span > 0.1 and mean_iat > 1e-4:
        # Bin at ~1/4 of median IAT (capped to keep FFT small & fast)
        bin_w = max(0.05, min(med_iat / 4.0 if med_iat > 0.0 else 0.25, 1.0))
        num_bins = int(min(max(16, math.ceil(span / bin_w) + 1), 2048))
        bin_w = span / max(num_bins - 1, 1)
        idx = np.clip(((ts_sorted - ts_sorted[0]) / bin_w).astype(np.int64), 0, num_bins - 1)
        series = np.zeros(num_bins, dtype=np.float64)
        np.add.at(series, idx, 1.0)
        centered = series - np.mean(series)
        energy = float(np.sum(centered * centered))
        if energy > 1e-12:
            fft_mag = np.abs(np.fft.rfft(centered))
            if len(fft_mag) > 2:
                fft_mag[0] = 0.0  # ignore DC
                power = fft_mag * fft_mag
                peak_idx = int(np.argmax(power))
                total_power = float(np.sum(power))
                if total_power > 0.0 and peak_idx > 0:
                    freqs = np.fft.rfftfreq(num_bins, d=bin_w)
                    peak_freq = float(freqs[peak_idx])
                    if peak_freq > 0.0:
                        dominant_period = 1.0 / peak_freq
                    # Combine spectral concentration with IAT consistency (1 / (1 + cv))
                    spectral_ratio = float(power[peak_idx] / total_power)
                    consistency = 1.0 / (1.0 + cv)
                    periodicity_score = min(1.0, 0.5 * spectral_ratio + 0.5 * consistency)
        elif cv < 0.25:
            dominant_period = med_iat
            periodicity_score = 1.0 / (1.0 + cv)

    if dominant_period is None and med_iat > 0.0:
        dominant_period = med_iat

    return {
        "iat_count": int(len(iats)),
        "iat_mean": mean_iat,
        "iat_stddev": std_iat,
        "iat_cv": cv,
        "iat_mad": mad_iat,
        "dominant_period": dominant_period,
        "periodicity_score": periodicity_score,
    }


def compute_size_stats(sizes: list[int]) -> tuple[float, float, float]:
    """Return (mean, stddev, cv) of packet sizes."""
    if not sizes:
        return 0.0, 0.0, 0.0
    arr = np.asarray(sizes, dtype=np.float64)
    mean_sz = float(np.mean(arr))
    std_sz = float(np.std(arr, ddof=1)) if len(arr) >= 2 else 0.0
    cv = (std_sz / mean_sz) if mean_sz > 1e-9 else 0.0
    return mean_sz, std_sz, cv


DGA_ML_FEATURE_NAMES: tuple[str, ...] = (
    "qname_len",
    "max_label_len",
    "subdomain_depth",
    "entropy",
    "digit_ratio",
    "ngram_anomaly",
    "vowel_ratio",
    "max_consonant_run",
    "hyphen_ratio",
)
_VOWELS = frozenset("aeiou")
_CONSONANTS = frozenset("bcdfghjklmnpqrstvwxyz")


def extract_dga_ml_features(qname: str) -> list[float]:
    """Extract deterministic 9-element lexical feature vector for DGA classification."""
    lex = dns_lexical_features(qname)
    cleaned = qname.strip(".").lower()
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    target_labels = labels[:-1] if len(labels) >= 2 else labels
    joined = "".join(target_labels)

    alpha_chars = [ch for ch in joined if "a" <= ch <= "z"]
    vowel_ratio = (
        sum(1 for ch in alpha_chars if ch in _VOWELS) / len(alpha_chars)
        if alpha_chars
        else 0.0
    )

    max_run = 0
    cur_run = 0
    for ch in joined:
        if ch in _CONSONANTS:
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0

    hyphen_ratio = (joined.count("-") / len(joined)) if joined else 0.0

    return [
        float(lex["qname_len"]),
        float(lex["max_label_len"]),
        float(lex["subdomain_depth"]),
        float(lex["entropy"]),
        float(lex["digit_ratio"]),
        float(lex["ngram_anomaly"]),
        float(vowel_ratio),
        float(max_run),
        float(hyphen_ratio),
    ]
