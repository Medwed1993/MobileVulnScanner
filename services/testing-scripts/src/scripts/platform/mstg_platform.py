from typing import Optional
"""MSTG-PLATFORM-1..9 — Platform Interaction tests (MASVS L1).

Covers IPC, WebView, URL schemes, keyboard cache, clipboard, and permissions.

MSTG-PLATFORM-1  Minimal required permissions
MSTG-PLATFORM-2  All inputs validated (injection prevention)
MSTG-PLATFORM-3  No sensitive data exported via IPC
MSTG-PLATFORM-4  Deep links / URL schemes validated
MSTG-PLATFORM-5  JavaScript disabled in WebViews handling untrusted content
MSTG-PLATFORM-6  WebView restricted to app's own protocol
MSTG-PLATFORM-7  addJavascriptInterface not exposed to untrusted content
MSTG-PLATFORM-8  Object deserialization implemented securely
MSTG-PLATFORM-9  Deprecated WebView APIs not used
"""

import re
import subprocess
import os
from enum import Enum

ADB = os.getenv("ADB_PATH", "/Applications/Genymotion.app/Contents/MacOS/tools/adb")

DANGEROUS_PERMISSIONS = {
    "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "CAMERA", "RECORD_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_SMS", "RECEIVE_SMS",
    "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE", "MANAGE_ACCOUNTS", "GET_ACCOUNTS",
    "SEND_SMS", "CALL_PHONE", "USE_BIOMETRIC", "USE_FINGERPRINT",
}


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


def _manifest_text(context: dict) -> str:
    return str(context.get("mobsf_report", {}).get("manifest_analysis", [])).lower()


# ── MSTG-PLATFORM-1 ─────────────────────────────────────────────────────────

def test_platform_1(context: dict) -> TestResult:
    """App requests only minimal necessary permissions."""
    permissions = context.get("mobsf_report", {}).get("permissions", {})
    declared_dangerous = []
    for perm_name, perm_info in permissions.items():
        short = perm_name.split(".")[-1].upper()
        status = str(perm_info.get("status", "")).lower() if isinstance(perm_info, dict) else ""
        if short in DANGEROUS_PERMISSIONS or "dangerous" in status:
            declared_dangerous.append(perm_name)

    # More than 5 dangerous permissions is suspicious
    if len(declared_dangerous) > 5:
        return TestResult.TRUE
    if declared_dangerous:
        return TestResult.NOT_APPLICABLE  # Flag for manual review
    return TestResult.FALSE


# ── MSTG-PLATFORM-2 ─────────────────────────────────────────────────────────

def test_platform_2(context: dict) -> TestResult:
    """All inputs validated; SQL/path injection checks."""
    text = _code_text(context)
    # Raw SQL query with string concatenation
    if re.search(r'rawQuery\s*\(\s*["\'].*\+|execSQL\s*\(\s*["\'].*\+', text, re.IGNORECASE):
        return TestResult.TRUE
    # Path traversal
    if re.search(r'getFile\s*\(.*\+|new File\s*\(.*input', text, re.IGNORECASE):
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-PLATFORM-3 ─────────────────────────────────────────────────────────

def test_platform_3(context: dict) -> TestResult:
    """Sensitive data not exposed via IPC (Intents, Binders, ContentProviders)."""
    manifest = _manifest_text(context)
    if "exported" in manifest:
        # Exported ContentProviders with no permissions
        if re.search(r"provider.*exported.*true.*(?!permission)", manifest, re.IGNORECASE):
            return TestResult.TRUE
        return TestResult.NOT_APPLICABLE
    return TestResult.FALSE


# ── MSTG-PLATFORM-4 ─────────────────────────────────────────────────────────

def test_platform_4(context: dict) -> TestResult:
    """Deep links and custom URL schemes validated."""
    text = _code_text(context)
    manifest = _manifest_text(context)
    if "scheme" in manifest or "intent-filter" in manifest:
        if not re.search(r"parseUri|getQueryParameter.*validate|Uri\.parse.*check", text, re.IGNORECASE):
            return TestResult.TRUE  # Deep links present but no validation found
    return TestResult.NOT_APPLICABLE


# ── MSTG-PLATFORM-5 ─────────────────────────────────────────────────────────

def test_platform_5(context: dict) -> TestResult:
    """JavaScript disabled in WebViews handling untrusted content."""
    text = _code_text(context)
    if "setjavascriptenabled" in text:
        if re.search(r"setjavascriptenabled\s*\(\s*true", text, re.IGNORECASE):
            return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-PLATFORM-6 ─────────────────────────────────────────────────────────

def test_platform_6(context: dict) -> TestResult:
    """WebView restricted to app's own origins."""
    text = _code_text(context)
    if "webview" not in text:
        return TestResult.NOT_APPLICABLE
    # Allow universal access from file URLs = vulnerability
    if re.search(r"allowuniversalaccessfromfileurls|allowfileaccessfromfileurls", text, re.IGNORECASE):
        if re.search(r"allowuniversalaccessfromfileurls\s*\(\s*true", text, re.IGNORECASE):
            return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-PLATFORM-7 ─────────────────────────────────────────────────────────

def test_platform_7(context: dict) -> TestResult:
    """addJavascriptInterface not exposed to untrusted WebView content."""
    text = _code_text(context)
    if "addjavascriptinterface" in text:
        # Check if loadUrl loads remote content
        if re.search(r"loadUrl\s*\(\s*[\"']http", text, re.IGNORECASE):
            return TestResult.TRUE
        return TestResult.NOT_APPLICABLE  # Present but unclear origin
    return TestResult.FALSE


# ── MSTG-PLATFORM-8 ─────────────────────────────────────────────────────────

def test_platform_8(context: dict) -> TestResult:
    """Insecure object deserialization."""
    text = _code_text(context)
    deserialization_patterns = [
        r"ObjectInputStream",
        r"readObject\s*\(\s*\)",
        r"Serializable",
        r"Parcel\.obtain",
        r"BundleCompat",
    ]
    for pattern in deserialization_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.NOT_APPLICABLE  # Present — manual review required
    return TestResult.FALSE


# ── MSTG-PLATFORM-9 ─────────────────────────────────────────────────────────

def test_platform_9(context: dict) -> TestResult:
    """Deprecated WebView APIs not used (shouldOverrideUrlLoading, etc.)."""
    text = _code_text(context)
    deprecated = [
        r"shouldOverrideUrlLoading",
        r"onReceivedSslError.*proceed",
        r"setPluginState",
        r"setDatabaseEnabled\s*\(\s*true",
    ]
    for pattern in deprecated:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.TRUE
    return TestResult.FALSE
