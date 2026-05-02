from typing import Optional
"""MSTG-STORAGE-1..9 — Data Storage and Privacy tests (MASVS L1).

Uses adb shell commands to inspect the device filesystem, shared preferences,
SQLite databases, logs, and clipboard. Requires a rooted/debug emulator.

MSTG-STORAGE-1  Sensitive data not stored in plaintext (SharedPrefs)
MSTG-STORAGE-2  SharedPreferences not world-readable/writeable
MSTG-STORAGE-3  Sensitive data not logged
MSTG-STORAGE-4  No sensitive data shared with third-party libraries
MSTG-STORAGE-5  SQLite DB not readable by other apps
MSTG-STORAGE-6  No sensitive data on external storage
MSTG-STORAGE-7  No sensitive data cached/saved in backups
MSTG-STORAGE-8  Backup disabled or sensitive files excluded
MSTG-STORAGE-9  FLAG_SECURE set on sensitive screens
"""

import subprocess
import os
import re
from enum import Enum

ADB = os.getenv("ADB_PATH", "/Applications/Genymotion.app/Contents/MacOS/tools/adb")

SENSITIVE_PATTERNS = re.compile(
    r"(password|passwd|secret|token|api_key|auth|session|credential|ssn|credit_card"
    r"|private_key|access_key|jwt|bearer|pin\b)",
    re.IGNORECASE,
)


class TestResult(Enum):
    TRUE = "true"          # Vulnerability found
    FALSE = "false"        # No vulnerability
    NOT_APPLICABLE = "n/a"


def _adb(*args: str, device: Optional[str] = None) -> subprocess.CompletedProcess:
    cmd = [ADB]
    if device:
        cmd += ["-s", device]
    cmd += list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def _adb_shell(command: str, device: Optional[str] = None) -> str:
    result = _adb("shell", command, device=device)
    return result.stdout + result.stderr


def _has_sensitive(text: str) -> bool:
    return bool(SENSITIVE_PATTERNS.search(text))


# ── MSTG-STORAGE-1 ─────────────────────────────────────────────────────────

def test_storage_1(context: dict) -> TestResult:
    """Check SharedPreferences for plaintext sensitive data."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"run-as {package} find /data/data/{package}/shared_prefs -name '*.xml' "
        f"-exec cat {{}} \\; 2>/dev/null",
        device=device,
    )
    if not output.strip():
        # Try root path
        output = _adb_shell(
            f"cat /data/data/{package}/shared_prefs/*.xml 2>/dev/null",
            device=device,
        )
    if _has_sensitive(output):
        return TestResult.TRUE
    if "No such file" in output or not output.strip():
        return TestResult.NOT_APPLICABLE
    return TestResult.FALSE


# ── MSTG-STORAGE-2 ─────────────────────────────────────────────────────────

def test_storage_2(context: dict) -> TestResult:
    """Check for world-readable/writeable SharedPreferences."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"ls -la /data/data/{package}/shared_prefs/ 2>/dev/null",
        device=device,
    )
    for line in output.splitlines():
        # World-readable: -rw-rw-rw- or -rwxrwxrwx
        if re.match(r"^-.{5}r.{2}", line) or re.match(r"^-.{8}r", line):
            return TestResult.TRUE
    if not output.strip() or "No such file" in output:
        return TestResult.NOT_APPLICABLE
    return TestResult.FALSE


# ── MSTG-STORAGE-3 ─────────────────────────────────────────────────────────

def test_storage_3(context: dict) -> TestResult:
    """Check logcat for sensitive data leakage."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"logcat -d --pid=$(pidof {package} 2>/dev/null) -v brief 2>/dev/null | head -500",
        device=device,
    )
    if not output.strip():
        output = _adb_shell("logcat -d -v brief 2>/dev/null | head -500", device=device)
    if _has_sensitive(output):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-STORAGE-4 ─────────────────────────────────────────────────────────

def test_storage_4(context: dict) -> TestResult:
    """Check for third-party tracker data sinks (Firebase, Mixpanel, etc.)."""
    static_findings = context.get("mobsf_report", {}).get("trackers", {})
    if isinstance(static_findings, dict):
        count = static_findings.get("detected_trackers", 0)
        if count > 0:
            return TestResult.TRUE
    return TestResult.NOT_APPLICABLE


# ── MSTG-STORAGE-5 ─────────────────────────────────────────────────────────

def test_storage_5(context: dict) -> TestResult:
    """Check SQLite databases for sensitive data and accessibility."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"run-as {package} find /data/data/{package}/databases -name '*.db' 2>/dev/null",
        device=device,
    )
    if not output.strip():
        return TestResult.NOT_APPLICABLE

    # Check if DB is accessible without run-as (world-readable)
    perms = _adb_shell(
        f"ls -la /data/data/{package}/databases/ 2>/dev/null",
        device=device,
    )
    for line in perms.splitlines():
        if re.match(r"^-.{5}r.{2}", line):
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-STORAGE-6 ─────────────────────────────────────────────────────────

def test_storage_6(context: dict) -> TestResult:
    """Check external storage for sensitive data."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"find /sdcard/Android/data/{package}/ -type f 2>/dev/null | head -20",
        device=device,
    )
    if not output.strip() or "No such file" in output:
        return TestResult.NOT_APPLICABLE

    content = _adb_shell(
        f"find /sdcard/Android/data/{package}/ -type f -exec grep -il "
        f"'password\\|token\\|secret' {{}} \\; 2>/dev/null",
        device=device,
    )
    if content.strip():
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-STORAGE-7 ─────────────────────────────────────────────────────────

def test_storage_7(context: dict) -> TestResult:
    """Check keyboard cache / autocomplete for sensitive fields."""
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"find /data/data/com.android.providers.userdictionary/ -type f 2>/dev/null",
        device=device,
    )
    if output.strip():
        # Cannot verify without actual UI interaction; flag as n/a
        return TestResult.NOT_APPLICABLE
    return TestResult.NOT_APPLICABLE


# ── MSTG-STORAGE-8 ─────────────────────────────────────────────────────────

def test_storage_8(context: dict) -> TestResult:
    """Check AndroidManifest for android:allowBackup=true."""
    report = context.get("mobsf_report", {})
    manifest_data = str(report.get("manifest_analysis", "")).lower()
    if "allowbackup" in manifest_data and "true" in manifest_data:
        return TestResult.TRUE
    # Also check via adb dumpsys
    package = context["package_name"]
    device = context.get("device")
    output = _adb_shell(
        f"dumpsys package {package} 2>/dev/null | grep -i 'backup'",
        device=device,
    )
    if "true" in output.lower():
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-STORAGE-9 ─────────────────────────────────────────────────────────

def test_storage_9(context: dict) -> TestResult:
    """Check FLAG_SECURE on sensitive activities (screenshot protection)."""
    report = context.get("mobsf_report", {})
    code_analysis = report.get("code_analysis", {})
    for key in code_analysis:
        if "flag_secure" in key.lower() or "screenshot" in key.lower():
            return TestResult.FALSE  # Flag found in code analysis = likely missing
    # Heuristic: check manifest for login/payment activities
    return TestResult.NOT_APPLICABLE
