from typing import Optional
"""MSTG-CODE-1..9 — Code Quality and Build Settings tests (MASVS L1).

MSTG-CODE-1  App signed with valid certificate
MSTG-CODE-2  App not in debug mode in production
MSTG-CODE-3  Debug symbols removed from native binaries
MSTG-CODE-4  No obvious memory management bugs
MSTG-CODE-5  App targets current Android API level
MSTG-CODE-6  No free security features disabled
MSTG-CODE-7  Third-party libraries up to date and without CVEs
MSTG-CODE-8  Byte code not easily reverse-engineered (obfuscation)
MSTG-CODE-9  Dynamic code execution and reflection not used unsafely
"""

import re
import subprocess
import os
from enum import Enum

ADB = os.getenv("ADB_PATH", "/Applications/Genymotion.app/Contents/MacOS/tools/adb")
MIN_TARGET_SDK = 31  # Android 12 as minimum acceptable


class TestResult(Enum):
    TRUE = "true"
    FALSE = "false"
    NOT_APPLICABLE = "n/a"


def _adb_shell(command: str, device: Optional[str] = None) -> str:
    cmd = [ADB]
    if device:
        cmd += ["-s", device]
    cmd += ["shell", command]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout + result.stderr


def _code_text(context: dict) -> str:
    code = context.get("mobsf_report", {}).get("code_analysis", {})
    return " ".join(str(v) for v in code.values()).lower()


# ── MSTG-CODE-1 ─────────────────────────────────────────────────────────────

def test_code_1(context: dict) -> TestResult:
    """App signed with valid, non-debug certificate."""
    cert = context.get("mobsf_report", {}).get("certificate_analysis", {})
    cert_text = str(cert).lower()
    if "debug" in cert_text or "android debug" in cert_text:
        return TestResult.TRUE
    if "self-signed" in cert_text:
        return TestResult.TRUE
    if "expired" in cert_text:
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CODE-2 ─────────────────────────────────────────────────────────────

def test_code_2(context: dict) -> TestResult:
    """debuggable=false in production build."""
    manifest = str(context.get("mobsf_report", {}).get("manifest_analysis", [])).lower()
    if "debuggable" in manifest and "true" in manifest:
        return TestResult.TRUE

    device = context.get("device")
    if device:
        package = context["package_name"]
        output = _adb_shell(
            f"run-as {package} id 2>/dev/null || echo 'not_debuggable'",
            device=device,
        )
        if "uid=" in output:  # run-as succeeded = app is debuggable
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-CODE-3 ─────────────────────────────────────────────────────────────

def test_code_3(context: dict) -> TestResult:
    """Debug symbols stripped from native libraries."""
    binary = context.get("mobsf_report", {}).get("binary_analysis", {})
    binary_text = str(binary).lower()
    if "symbols" in binary_text and "not stripped" in binary_text:
        return TestResult.TRUE
    if "debug symbols" in binary_text:
        return TestResult.TRUE
    return TestResult.NOT_APPLICABLE


# ── MSTG-CODE-4 ─────────────────────────────────────────────────────────────

def test_code_4(context: dict) -> TestResult:
    """No obvious memory management bugs (unsafe native code patterns)."""
    text = _code_text(context)
    unsafe_patterns = [
        r"System\.loadLibrary",
        r"JNIEnv",
        r"strcpy|strcat|sprintf|gets\b",  # Classic buffer overflow
        r"malloc|free\b",
    ]
    for pattern in unsafe_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.NOT_APPLICABLE  # Native code present — manual review
    return TestResult.FALSE


# ── MSTG-CODE-5 ─────────────────────────────────────────────────────────────

def test_code_5(context: dict) -> TestResult:
    """App targets current Android API level (≥31)."""
    report = context.get("mobsf_report", {})
    target_sdk = report.get("target_sdk", 0)
    try:
        target = int(target_sdk)
        if target < MIN_TARGET_SDK:
            return TestResult.TRUE
    except (ValueError, TypeError):
        return TestResult.NOT_APPLICABLE
    return TestResult.FALSE


# ── MSTG-CODE-6 ─────────────────────────────────────────────────────────────

def test_code_6(context: dict) -> TestResult:
    """Binary protections not disabled (PIE, Stack Canary, NX)."""
    binary = context.get("mobsf_report", {}).get("binary_analysis", {})
    text = str(binary).lower()
    if re.search(r"pie.*false|nx.*false|stack.canary.*false", text):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-CODE-7 ─────────────────────────────────────────────────────────────

def test_code_7(context: dict) -> TestResult:
    """Third-party libraries checked for known CVEs."""
    libs = context.get("mobsf_report", {}).get("libraries", [])
    if not libs:
        return TestResult.NOT_APPLICABLE
    # Flag for manual CVE check — no CVE DB lookup in this impl
    return TestResult.NOT_APPLICABLE


# ── MSTG-CODE-8 ─────────────────────────────────────────────────────────────

def test_code_8(context: dict) -> TestResult:
    """Code obfuscation (ProGuard/R8) applied."""
    report = context.get("mobsf_report", {})
    # Check if class/method names are obfuscated (single-char names suggest ProGuard)
    code_text = _code_text(context)
    if re.search(r"\bclass a\b|\bclass b\b|\bvoid a\(|\bvoid b\(", code_text):
        return TestResult.FALSE  # Obfuscation detected
    # Look for obvious un-obfuscated sensitive class names
    if re.search(r"LoginActivity|PasswordManager|AuthToken|CreditCard", code_text, re.IGNORECASE):
        return TestResult.TRUE  # Readable names — no obfuscation
    return TestResult.NOT_APPLICABLE


# ── MSTG-CODE-9 ─────────────────────────────────────────────────────────────

def test_code_9(context: dict) -> TestResult:
    """Dynamic code loading and unsafe reflection not used."""
    text = _code_text(context)
    risky_patterns = [
        r"DexClassLoader",
        r"PathClassLoader",
        r"loadDex",
        r"Class\.forName",
        r"Method\.invoke",
        r"dalvik\.system",
    ]
    for pattern in risky_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.TRUE
    return TestResult.FALSE
