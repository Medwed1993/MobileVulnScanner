from typing import Optional
"""MSTG-RESILIENCE-1..8 — Resiliency Against Reverse Engineering (MASVS L2+R).

MSTG-RESILIENCE-1  Root detection implemented
MSTG-RESILIENCE-2  Anti-debugging mechanisms implemented
MSTG-RESILIENCE-3  App does not expose debug interfaces
MSTG-RESILIENCE-4  Obfuscation applied to code and resources
MSTG-RESILIENCE-5  App detects and responds to emulator
MSTG-RESILIENCE-6  App detects tampering
MSTG-RESILIENCE-7  App implements anti-re defences on key algorithms
MSTG-RESILIENCE-8  All detection mechanisms work independently
"""

import re
import subprocess
import os
from enum import Enum

ADB = os.getenv("ADB_PATH", "/Applications/Genymotion.app/Contents/MacOS/tools/adb")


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


# ── MSTG-RESILIENCE-1 ───────────────────────────────────────────────────────

def test_resilience_1(context: dict) -> TestResult:
    """Root detection implemented."""
    text = _code_text(context)
    root_patterns = [
        r"isRooted|isDeviceRooted|checkRoot",
        r"su\b.*bin|which su",
        r"RootBeer|RootTools|SafetyNet",
        r"/system/app/Superuser",
        r"com\.noshufou\.android\.su",
    ]
    for pattern in root_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.FALSE  # Root detection found = no vulnerability

    # Check if app runs on rooted emulator without crashing
    device = context.get("device")
    if device:
        package = context["package_name"]
        output = _adb_shell(f"pidof {package} 2>/dev/null", device=device)
        if output.strip():
            return TestResult.TRUE  # Running on rooted device without detection

    return TestResult.TRUE  # No root detection code found


# ── MSTG-RESILIENCE-2 ───────────────────────────────────────────────────────

def test_resilience_2(context: dict) -> TestResult:
    """Anti-debugging mechanisms implemented."""
    text = _code_text(context)
    debug_patterns = [
        r"isDebuggerConnected",
        r"Debug\.isDebuggerConnected",
        r"android\.os\.Debug",
        r"ptrace.*PTRACE_TRACEME",
        r"TracerPid",
    ]
    for pattern in debug_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.FALSE  # Anti-debugging found

    # Check if app is debuggable
    manifest = str(context.get("mobsf_report", {}).get("manifest_analysis", [])).lower()
    if "debuggable" in manifest and "true" in manifest:
        return TestResult.TRUE  # Debuggable + no anti-debug = vulnerable

    return TestResult.TRUE  # No anti-debug measures found


# ── MSTG-RESILIENCE-3 ───────────────────────────────────────────────────────

def test_resilience_3(context: dict) -> TestResult:
    """App does not expose debug interfaces (ADB, logcat sinks)."""
    manifest = str(context.get("mobsf_report", {}).get("manifest_analysis", [])).lower()
    if "debuggable.*true" in manifest:
        return TestResult.TRUE

    device = context.get("device")
    if device:
        package = context["package_name"]
        # Check if app can be run-as (debuggable flag set)
        output = _adb_shell(f"run-as {package} id 2>&1", device=device)
        if "uid=" in output:
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-RESILIENCE-4 ───────────────────────────────────────────────────────

def test_resilience_4(context: dict) -> TestResult:
    """Code and resource obfuscation applied."""
    text = _code_text(context)
    # Single-char class/method names = ProGuard/R8 applied
    if re.search(r"\bclass [a-z]\b|\bvoid [a-z]\(", text):
        return TestResult.FALSE
    # Recognizable class names = no obfuscation
    if re.search(r"LoginActivity|MainActivity|NetworkManager|DatabaseHelper", text, re.IGNORECASE):
        return TestResult.TRUE
    return TestResult.NOT_APPLICABLE


# ── MSTG-RESILIENCE-5 ───────────────────────────────────────────────────────

def test_resilience_5(context: dict) -> TestResult:
    """Emulator detection implemented."""
    text = _code_text(context)
    emulator_patterns = [
        r"isEmulator|emulatorCheck",
        r"Build\.FINGERPRINT.*generic",
        r"Build\.MODEL.*sdk",
        r"goldfish|vbox86|genymotion",
    ]
    for pattern in emulator_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.FALSE  # Emulator detection found

    # We're running on Genymotion — if app is alive, no detection
    device = context.get("device")
    if device:
        package = context["package_name"]
        output = _adb_shell(f"pidof {package} 2>/dev/null", device=device)
        if output.strip():
            return TestResult.TRUE  # Running on emulator without crashing

    return TestResult.TRUE


# ── MSTG-RESILIENCE-6 ───────────────────────────────────────────────────────

def test_resilience_6(context: dict) -> TestResult:
    """Tampering/integrity detection implemented."""
    text = _code_text(context)
    integrity_patterns = [
        r"PackageManager.*getPackageInfo.*GET_SIGNATURES",
        r"SignatureVerification",
        r"SafetyNet|PlayIntegrity",
        r"checksum|integrity.*check",
    ]
    for pattern in integrity_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.FALSE  # Integrity check found
    return TestResult.TRUE  # No integrity check found


# ── MSTG-RESILIENCE-7 ───────────────────────────────────────────────────────

def test_resilience_7(context: dict) -> TestResult:
    """Key security algorithms use white-box cryptography or are obfuscated."""
    text = _code_text(context)
    if re.search(r"Cipher\.getInstance\s*\(.*\bAES\b", text, re.IGNORECASE):
        if re.search(r"class [a-z]\b", text):
            return TestResult.FALSE  # Obfuscated
        return TestResult.TRUE  # Plaintext crypto = reverse-engineerable
    return TestResult.NOT_APPLICABLE


# ── MSTG-RESILIENCE-8 ───────────────────────────────────────────────────────

def test_resilience_8(context: dict) -> TestResult:
    """All detection mechanisms operate independently (defence in depth)."""
    # Composite check — count how many resilience measures are present
    text = _code_text(context)
    measures = 0
    checks = [
        r"isRooted|checkRoot",
        r"isDebuggerConnected",
        r"isEmulator",
        r"SafetyNet|PlayIntegrity",
        r"SignatureVerification",
    ]
    for check in checks:
        if re.search(check, text, re.IGNORECASE):
            measures += 1
    if measures >= 3:
        return TestResult.FALSE  # Multiple independent measures
    if measures > 0:
        return TestResult.NOT_APPLICABLE
    return TestResult.TRUE  # No measures found
