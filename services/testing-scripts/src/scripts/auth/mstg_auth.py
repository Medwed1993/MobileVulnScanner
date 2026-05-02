from typing import Optional
"""MSTG-AUTH-1..12 — Authentication and Session Management tests (MASVS L1/L2).

Combines static analysis + grey-box tests using provided credentials.

Context keys expected:
  package_name   — Android package name
  device         — adb device serial
  mobsf_report   — MobSF JSON report
  credentials    — {"email": "...", "password": "..."}
  session_token  — JWT or session token obtained after login
  api_base_url   — Base URL of the app's backend API
"""

import re
import os
import subprocess
import base64
import json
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


def _decode_jwt(token: str) -> dict:
    """Decode JWT payload without verification."""
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        padding = 4 - len(parts[1]) % 4
        payload = base64.urlsafe_b64decode(parts[1] + "=" * padding)
        return json.loads(payload)
    except Exception:
        return {}


# ── MSTG-AUTH-1 ─────────────────────────────────────────────────────────────

def test_auth_1(context: dict) -> TestResult:
    """Remote endpoint authentication required for all sensitive actions."""
    text = _code_text(context)
    # Heuristic: look for authentication bypass patterns
    bypass_patterns = [
        r"skipAuth|bypassAuth|noAuth",
        r"isAuthenticated\s*=\s*true",
        r"authCheck\s*=\s*false",
    ]
    for pattern in bypass_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return TestResult.TRUE
    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-2 ─────────────────────────────────────────────────────────────

def test_auth_2(context: dict) -> TestResult:
    """Session tokens not stored in insecure locations."""
    package = context["package_name"]
    device = context.get("device")
    if not device:
        return TestResult.NOT_APPLICABLE

    # Check SharedPreferences for tokens
    output = _adb_shell(
        f"run-as {package} find /data/data/{package}/shared_prefs -name '*.xml' "
        f"-exec grep -il 'token\\|session\\|auth\\|jwt' {{}} \\; 2>/dev/null",
        device=device,
    )
    if output.strip():
        return TestResult.TRUE

    # Check for tokens in plain files
    output2 = _adb_shell(
        f"run-as {package} find /data/data/{package}/files/ -type f "
        f"-exec grep -il 'token\\|session\\|bearer' {{}} \\; 2>/dev/null",
        device=device,
    )
    if output2.strip():
        return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-AUTH-3 ─────────────────────────────────────────────────────────────

def test_auth_3(context: dict) -> TestResult:
    """Remote endpoint terminates session on logout."""
    # Requires live API testing — flag for manual review if no captured traffic
    captured = context.get("captured_traffic", [])
    if not captured:
        return TestResult.NOT_APPLICABLE

    logout_request = next(
        (r for r in captured if "logout" in r.get("url", "").lower()), None
    )
    if not logout_request:
        return TestResult.NOT_APPLICABLE

    # After logout, check if old token still works
    old_token = context.get("pre_logout_token")
    if not old_token:
        return TestResult.NOT_APPLICABLE

    return TestResult.NOT_APPLICABLE  # Requires interactive session replay


# ── MSTG-AUTH-4 ─────────────────────────────────────────────────────────────

def test_auth_4(context: dict) -> TestResult:
    """Password policy enforced (minimum length, complexity)."""
    credentials = context.get("credentials", {})
    password = credentials.get("password", "")

    # Test password: 11111111 — trivially weak
    if len(password) < 8:
        return TestResult.TRUE
    if password == len(password) * password[0]:  # All same characters
        return TestResult.TRUE
    if re.match(r"^[0-9]+$", password):
        return TestResult.TRUE  # Digits only

    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-5 ─────────────────────────────────────────────────────────────

def test_auth_5(context: dict) -> TestResult:
    """Biometric or PIN authentication correctly implemented (L2)."""
    text = _code_text(context)
    biometric_keywords = ["fingerprintmanager", "biometricprompt", "keyguardmanager", "biometric"]
    if any(kw in text for kw in biometric_keywords):
        # Check for insecure implementation (cryptoObject not used)
        if "cryptoobject" not in text:
            return TestResult.TRUE  # Biometric without CryptoObject = vulnerable
        return TestResult.FALSE
    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-6 ─────────────────────────────────────────────────────────────

def test_auth_6(context: dict) -> TestResult:
    """Account lockout or rate limiting after failed login attempts."""
    # Requires live testing — check captured responses
    captured = context.get("captured_traffic", [])
    login_failures = [
        r for r in captured
        if "login" in r.get("url", "").lower() and r.get("status_code", 200) in (401, 403)
    ]
    if len(login_failures) >= 5:
        # Check if subsequent attempts were blocked (429 or 403)
        blocked = any(r.get("status_code") == 429 for r in login_failures)
        return TestResult.FALSE if blocked else TestResult.TRUE
    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-7 ─────────────────────────────────────────────────────────────

def test_auth_7(context: dict) -> TestResult:
    """Session token has proper expiration."""
    token = context.get("session_token", "")
    if not token or not token.startswith("eyJ"):
        return TestResult.NOT_APPLICABLE

    payload = _decode_jwt(token)
    if not payload:
        return TestResult.NOT_APPLICABLE

    exp = payload.get("exp")
    iat = payload.get("iat")
    if not exp:
        return TestResult.TRUE  # No expiration = vulnerability

    if iat and exp:
        lifetime_seconds = exp - iat
        # More than 30 days is suspicious
        if lifetime_seconds > 30 * 24 * 3600:
            return TestResult.TRUE

    return TestResult.FALSE


# ── MSTG-AUTH-8 ─────────────────────────────────────────────────────────────

def test_auth_8(context: dict) -> TestResult:
    """Step-up authentication for sensitive actions (L2)."""
    text = _code_text(context)
    if "stepup" in text or "step_up" in text or "reauth" in text:
        return TestResult.FALSE
    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-9 ─────────────────────────────────────────────────────────────

def test_auth_9(context: dict) -> TestResult:
    """MFA implemented for high-risk operations (L2)."""
    text = _code_text(context)
    mfa_keywords = ["mfa", "2fa", "twofactor", "totp", "otp", "sms_code", "authenticator"]
    if any(kw in text for kw in mfa_keywords):
        return TestResult.FALSE
    return TestResult.NOT_APPLICABLE


# ── MSTG-AUTH-10 ────────────────────────────────────────────────────────────

def test_auth_10(context: dict) -> TestResult:
    """Sensitive transactions require re-authentication (L2)."""
    return TestResult.NOT_APPLICABLE  # Requires UI-level testing


# ── MSTG-AUTH-11 ────────────────────────────────────────────────────────────

def test_auth_11(context: dict) -> TestResult:
    """Active sessions list available; remote session termination supported (L2)."""
    return TestResult.NOT_APPLICABLE  # Requires backend API testing


# ── MSTG-AUTH-12 ────────────────────────────────────────────────────────────

def test_auth_12(context: dict) -> TestResult:
    """Biometric authentication cannot be bypassed via device-level attack (L2)."""
    text = _code_text(context)
    if "biometricprompt" in text and "cryptoobject" not in text:
        return TestResult.TRUE
    return TestResult.NOT_APPLICABLE
