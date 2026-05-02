from typing import Optional
"""MSTG-NETWORK-1..6 — Network Communication tests (MASVS L1/L2).

Combines static MobSF analysis with live adb/mitmproxy traffic inspection.

MSTG-NETWORK-1  TLS used for all network communication
MSTG-NETWORK-2  No cleartext HTTP traffic allowed
MSTG-NETWORK-3  Certificate correctly validated
MSTG-NETWORK-4  Certificate pinning implemented (L2)
MSTG-NETWORK-5  No sensitive data in network requests (L2)
MSTG-NETWORK-6  App does not rely on insecure communication channels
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


def _network_security_config(context: dict) -> str:
    return str(context.get("mobsf_report", {}).get("network_security", {})).lower()


# ── MSTG-NETWORK-1 ─────────────────────────────────────────────────────────

def test_network_1(context: dict) -> TestResult:
    """All network connections use TLS."""
    text = _code_text(context)
    nsc = _network_security_config(context)
    # HTTP without S
    if re.search(r'http://(?!localhost|127\.)', text):
        return TestResult.TRUE
    if "cleartextpermitted" in nsc and "true" in nsc:
        return TestResult.TRUE
    return TestResult.FALSE


# ── MSTG-NETWORK-2 ─────────────────────────────────────────────────────────

def test_network_2(context: dict) -> TestResult:
    """Cleartext HTTP traffic disabled in Network Security Config."""
    nsc = _network_security_config(context)
    manifest = str(context.get("mobsf_report", {}).get("manifest_analysis", [])).lower()

    if "usescleartexttraffic" in manifest and '"true"' in manifest:
        return TestResult.TRUE
    if "cleartexttrafficpermitted" in nsc and "true" in nsc:
        return TestResult.TRUE

    # adb check via network security policy
    device = context.get("device")
    if device:
        package = context["package_name"]
        output = _adb_shell(
            f"dumpsys package {package} 2>/dev/null | grep -i cleartext",
            device=device,
        )
        if "true" in output.lower():
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-NETWORK-3 ─────────────────────────────────────────────────────────

def test_network_3(context: dict) -> TestResult:
    """TLS certificate validation — no disabled HostnameVerifier or TrustManager."""
    text = _code_text(context)
    insecure_patterns = [
        r"allhostnameverifier",
        r"hostnameVerifier.*allow",
        r"checkServerTrusted.*\{\s*\}",  # empty TrustManager
        r"X509TrustManager.*checkServerTrusted\s*\(\s*\)\s*\{\s*\}",
        r"onReceivedSslError.*proceed\(\)",
        r"setSSLSocketFactory.*null",
    ]
    for pattern in insecure_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.TRUE

    cert = context.get("mobsf_report", {}).get("certificate_analysis", {})
    cert_text = str(cert).lower()
    if "self-signed" in cert_text or "expired" in cert_text:
        return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-NETWORK-4 ─────────────────────────────────────────────────────────

def test_network_4(context: dict) -> TestResult:
    """Certificate / public key pinning implemented (MASVS L2)."""
    text = _code_text(context)
    pinning_indicators = [
        r"certificatepinner",
        r"certificatepinning",
        r"pinset",
        r"sha256/",
        r"trustkit",
        r"okhttp.*CertificatePinner",
    ]
    for pattern in pinning_indicators:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.FALSE  # Pinning found = no vulnerability

    nsc = _network_security_config(context)
    if "pinset" in nsc:
        return TestResult.FALSE

    # No pinning found — vulnerability for L2
    return TestResult.TRUE


# ── MSTG-NETWORK-5 ─────────────────────────────────────────────────────────

def test_network_5(context: dict) -> TestResult:
    """Sensitive data not sent in plaintext network requests (L2 — requires traffic capture)."""
    # This requires live traffic capture via mitmproxy/Burp
    # Without proxy setup, flag for manual review
    captured_traffic = context.get("captured_traffic", [])
    if not captured_traffic:
        return TestResult.NOT_APPLICABLE

    sensitive = re.compile(
        r"(password|passwd|token|api_key|credit_card|ssn|dob|auth)",
        re.IGNORECASE,
    )
    for request in captured_traffic:
        body = str(request.get("body", "")) + str(request.get("url", ""))
        scheme = request.get("scheme", "https")
        if scheme == "http" and sensitive.search(body):
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-NETWORK-6 ─────────────────────────────────────────────────────────

def test_network_6(context: dict) -> TestResult:
    """No insecure channels — no FTP, SMTP, unencrypted WebSocket."""
    text = _code_text(context)
    if re.search(r"\bftp://|\bsmtp://|ws://(?!localhost)", text, re.IGNORECASE):
        return TestResult.TRUE
    return TestResult.FALSE
