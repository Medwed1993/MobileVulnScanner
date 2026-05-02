"""MSTG-CRYPTO-1..6 — Cryptography tests (MASVS L1).

Uses static analysis results from MobSF + adb-based checks.

MSTG-CRYPTO-1  Only strong, industry-standard algorithms used
MSTG-CRYPTO-2  No use of weak random number generators
MSTG-CRYPTO-3  No hardcoded keys in source code or resources
MSTG-CRYPTO-4  No use of outdated / deprecated cryptographic protocols
MSTG-CRYPTO-5  Same cryptographic key not reused for multiple purposes
MSTG-CRYPTO-6  All random values generated using sufficiently random number generator
"""

import re
from enum import Enum

WEAK_ALGOS = re.compile(
    r"\b(DES|3DES|TripleDES|RC2|RC4|Blowfish|MD5|SHA-?1|ECB|AES/ECB)\b",
    re.IGNORECASE,
)
HARDCODED_KEY = re.compile(
    r'(key|secret|password|passwd|token|api_key|private_key)\s*[=:]\s*["\'][^"\']{8,}["\']',
    re.IGNORECASE,
)
WEAK_RANDOM = re.compile(r"\bjava\.util\.Random\b|\bnew Random\(\)", re.IGNORECASE)


class TestResult(Enum):
    TRUE = "true"
    FALSE = "false"
    NOT_APPLICABLE = "n/a"


def _code_text(context: dict) -> str:
    """Flatten MobSF code_analysis findings into a single searchable string."""
    code = context.get("mobsf_report", {}).get("code_analysis", {})
    return " ".join(str(v) for v in code.values()).lower()


def _string_resources(context: dict) -> str:
    """Flatten MobSF string findings."""
    strings = context.get("mobsf_report", {}).get("strings", [])
    if isinstance(strings, list):
        return " ".join(strings)
    return str(strings)


# ── MSTG-CRYPTO-1 ─────────────────────────────────────────────────────────

def test_crypto_1(context: dict) -> TestResult:
    """Weak or deprecated crypto algorithms used."""
    text = _code_text(context)
    if WEAK_ALGOS.search(text):
        return TestResult.TRUE
    cert = context.get("mobsf_report", {}).get("certificate_analysis", {})
    cert_text = str(cert).lower()
    if "md5" in cert_text or "sha1" in cert_text:
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CRYPTO-2 ─────────────────────────────────────────────────────────

def test_crypto_2(context: dict) -> TestResult:
    """Weak/predictable random number generator (java.util.Random)."""
    text = _code_text(context)
    if WEAK_RANDOM.search(text):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CRYPTO-3 ─────────────────────────────────────────────────────────

def test_crypto_3(context: dict) -> TestResult:
    """Hardcoded cryptographic keys in source or resources."""
    text = _code_text(context) + " " + _string_resources(context)
    if HARDCODED_KEY.search(text):
        return TestResult.TRUE
    # Check for hardcoded IV / salt
    if re.search(r'\biv\s*=\s*["\']|byte\[\]\s*iv\s*=\s*\{', text, re.IGNORECASE):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CRYPTO-4 ─────────────────────────────────────────────────────────

def test_crypto_4(context: dict) -> TestResult:
    """Deprecated protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1)."""
    text = _code_text(context)
    deprecated = re.compile(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLS1_0|TLS1_1)\b", re.IGNORECASE)
    if deprecated.search(text):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CRYPTO-5 ─────────────────────────────────────────────────────────

def test_crypto_5(context: dict) -> TestResult:
    """Same key used for multiple purposes (encryption + signing)."""
    # Static heuristic: look for single key variable used in both cipher and signature contexts
    text = _code_text(context)
    has_cipher = bool(re.search(r"cipher\.init|Cipher\.getInstance", text, re.IGNORECASE))
    has_sign = bool(re.search(r"Signature\.getInstance|\.sign\(|\.verify\(", text, re.IGNORECASE))
    if has_cipher and has_sign:
        # Heuristic only — flag for manual review
        return TestResult.NOT_APPLICABLE
    return TestResult.FALSE


# ── MSTG-CRYPTO-6 ─────────────────────────────────────────────────────────

def test_crypto_6(context: dict) -> TestResult:
    """Insufficient randomness — check that SecureRandom is used everywhere."""
    text = _code_text(context)
    # java.util.Random usage when SecureRandom is needed
    has_weak_random = WEAK_RANDOM.search(text)
    has_secure_random = bool(re.search(r"SecureRandom", text, re.IGNORECASE))
    if has_weak_random and not has_secure_random:
        return TestResult.TRUE
    if has_weak_random and has_secure_random:
        # Both found — partial use of weak random
        return TestResult.TRUE
    return TestResult.FALSE
