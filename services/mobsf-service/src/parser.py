"""Parse MobSF JSON report → Criteria K for DynamicGraph initialization.

Maps MobSF findings to OWASP MSTG test IDs covering MASVS L1 and L2.
Reference: OWASP MASVS v2.0, NIST SP 800-163 Rev.1

MobSF v4.x report structure:
  manifest_analysis  → {manifest_findings: [{rule, title, severity, description}], manifest_summary}
  code_analysis      → {findings: {category: {files, metadata, ...}}, summary}
  certificate_analysis → {certificate_info, certificate_findings: [[sev, desc, title]], certificate_summary}
  network_security   → {network_findings: [...], network_summary}
  permissions        → {perm_name: {status, info, description}}
  trackers           → {detected_trackers, total_trackers, trackers: [...]}
"""

from typing import Any, Dict, List, Set


_HIGH_SEVERITIES = {"high", "warning", "error", "critical"}


def _sev(value: Any) -> str:
    return str(value).lower()


def _is_high(value: Any) -> bool:
    return _sev(value) in _HIGH_SEVERITIES


# ── Section parsers ───────────────────────────────────────────────────────────

def _parse_manifest(manifest: Any, criteria: Set[str]) -> None:
    if not isinstance(manifest, dict):
        return
    findings = manifest.get("manifest_findings", [])
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = _sev(finding.get("severity", ""))
        title = str(finding.get("title", "")).lower()
        description = str(finding.get("description", "")).lower()
        rule = title + " " + description

        if "exported" in rule or "intent" in rule:
            criteria.update({"MSTG-PLATFORM-1", "MSTG-PLATFORM-2"})
        if "backup" in rule:
            criteria.add("MSTG-STORAGE-8")
        if "debuggable" in rule:
            criteria.add("MSTG-CODE-2")
        if "cleartext" in rule or "usescleartexttraffic" in rule:
            criteria.add("MSTG-NETWORK-2")
        if "permission" in rule and severity in _HIGH_SEVERITIES:
            criteria.add("MSTG-PLATFORM-1")
        if "taskaffinity" in rule or "task hijack" in rule:
            criteria.add("MSTG-PLATFORM-2")
        if "screenshot" in rule or "flag_secure" in rule:
            criteria.add("MSTG-STORAGE-9")
        if "minsdk" in rule or "minimum sdk" in rule:
            criteria.add("MSTG-CODE-5")
        if "network_security" in rule or "network security" in rule:
            criteria.add("MSTG-NETWORK-2")


def _parse_certificate(cert: Any, criteria: Set[str]) -> None:
    if not isinstance(cert, dict):
        return
    for finding in cert.get("certificate_findings", []):
        if not finding:
            continue
        if isinstance(finding, (list, tuple)):
            sev = _sev(finding[0]) if finding else ""
            text = " ".join(str(f) for f in finding).lower()
        else:
            sev = ""
            text = str(finding).lower()
        if "md5" in text or "sha1" in text or "weak" in text:
            criteria.update({"MSTG-CRYPTO-1", "MSTG-CRYPTO-2"})
        if "self-signed" in text or "expired" in text:
            criteria.add("MSTG-NETWORK-3")
        if sev in _HIGH_SEVERITIES:
            criteria.add("MSTG-CRYPTO-1")


def _parse_code_analysis(code: Any, criteria: Set[str]) -> None:
    if not isinstance(code, dict):
        return
    findings = code.get("findings", {})
    if not isinstance(findings, dict):
        return
    for category, details in findings.items():
        key_lower = category.lower()
        metadata = ""
        if isinstance(details, dict):
            metadata = " ".join(str(v) for v in details.values()).lower()
        text = key_lower + " " + metadata

        # Crypto
        if any(k in text for k in ("ecb", "des", "rc4", "md5", "sha1", "weak cipher")):
            criteria.update({"MSTG-CRYPTO-1", "MSTG-CRYPTO-2"})
        if "random" in text and "securerandom" not in text:
            criteria.add("MSTG-CRYPTO-6")
        if "hardcoded" in text and any(k in text for k in ("key", "secret", "password", "token")):
            criteria.update({"MSTG-CRYPTO-1", "MSTG-STORAGE-14"})

        # Logging / Storage
        if "logging" in key_lower or "android_logging" in key_lower:
            criteria.add("MSTG-STORAGE-3")
        if any(k in text for k in ("sharedpreferences", "world_readable", "world_writeable")):
            criteria.update({"MSTG-STORAGE-2", "MSTG-STORAGE-3"})
        if "sqlitedatabase" in text or "rawquery" in text:
            criteria.update({"MSTG-STORAGE-5", "MSTG-CODE-4"})
        if "externalstorageDirectory" in text or "getexternalstorage" in text:
            criteria.add("MSTG-STORAGE-6")

        # Network
        if any(k in text for k in ("ssl", "tls", "hostnameVerifier", "trustmanager",
                                   "x509", "allhostnameverifier", "acceptall")):
            criteria.update({"MSTG-NETWORK-3", "MSTG-NETWORK-4"})
        if "http://" in text:
            criteria.add("MSTG-NETWORK-2")

        # WebView
        if "webview" in text:
            criteria.update({"MSTG-PLATFORM-5", "MSTG-PLATFORM-6"})
        if "addjavascriptinterface" in text:
            criteria.add("MSTG-PLATFORM-7")

        # Code quality
        if "reflection" in text or "dynamic" in text:
            criteria.add("MSTG-CODE-8")
        if "dexclassloader" in text:
            criteria.add("MSTG-CODE-9")


def _parse_permissions(permissions: Any, criteria: Set[str]) -> None:
    if not isinstance(permissions, dict):
        return
    dangerous = {
        "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG", "WRITE_CALL_LOG",
        "CAMERA", "RECORD_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_SMS", "RECEIVE_SMS",
        "PROCESS_OUTGOING_CALLS", "GET_ACCOUNTS", "MANAGE_ACCOUNTS",
        "READ_PHONE_STATE", "SEND_SMS", "CALL_PHONE",
    }
    for perm_name, perm_info in permissions.items():
        short = perm_name.split(".")[-1].upper()
        status = str(perm_info.get("status", "")).lower() if isinstance(perm_info, dict) else ""
        if short in dangerous or "dangerous" in status:
            criteria.add("MSTG-PLATFORM-1")
        if short in {"READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"}:
            criteria.add("MSTG-STORAGE-6")


def _parse_network_security(network: Any, criteria: Set[str]) -> None:
    if not isinstance(network, dict):
        return
    findings = network.get("network_findings", [])
    for finding in findings:
        text = str(finding).lower()
        if "cleartext" in text:
            criteria.add("MSTG-NETWORK-2")
        if "user" in text and "trust" in text:
            criteria.add("MSTG-NETWORK-3")


def _parse_secrets(secrets: Any, criteria: Set[str]) -> None:
    if not secrets:
        return
    text = str(secrets).lower()
    if any(k in text for k in ("api_key", "secret", "password", "token", "key")):
        criteria.update({"MSTG-CRYPTO-3", "MSTG-STORAGE-14"})


# ── Public API ────────────────────────────────────────────────────────────────

def extract_criteria(report: dict) -> Set[str]:
    """Return set of MSTG test IDs triggered by MobSF findings (MASVS L1 + L2)."""
    criteria: Set[str] = set()

    _parse_manifest(report.get("manifest_analysis", {}), criteria)
    _parse_certificate(report.get("certificate_analysis", {}), criteria)
    _parse_code_analysis(report.get("code_analysis", {}), criteria)
    _parse_permissions(report.get("permissions", {}), criteria)
    _parse_network_security(report.get("network_security", {}), criteria)
    _parse_secrets(report.get("secrets", []), criteria)

    # Baseline MASVS-L1 always included
    criteria.update({
        "MSTG-STORAGE-1", "MSTG-STORAGE-2", "MSTG-STORAGE-3",
        "MSTG-STORAGE-8",
        "MSTG-CRYPTO-1", "MSTG-CRYPTO-3",
        "MSTG-NETWORK-1", "MSTG-NETWORK-2", "MSTG-NETWORK-3", "MSTG-NETWORK-4",
        "MSTG-AUTH-1", "MSTG-AUTH-2", "MSTG-AUTH-4", "MSTG-AUTH-7",
        "MSTG-PLATFORM-1",
        "MSTG-CODE-1", "MSTG-CODE-2", "MSTG-CODE-5", "MSTG-CODE-8",
        "MSTG-RESILIENCE-1", "MSTG-RESILIENCE-2", "MSTG-RESILIENCE-5", "MSTG-RESILIENCE-6",
    })

    return criteria


def get_findings_summary(report: dict) -> Dict[str, Any]:
    """Extract human-readable summary of key MobSF findings."""
    summary: Dict[str, Any] = {
        "app_name":       report.get("app_name", "Unknown"),
        "package_name":   report.get("package_name", "Unknown"),
        "version_name":   report.get("version_name", report.get("version", "Unknown")),
        "min_sdk":        report.get("min_sdk", "Unknown"),
        "target_sdk":     report.get("target_sdk", "Unknown"),
        "security_score": report.get("security_score") or report.get("appsec", {}).get("security_score", "N/A"),
        "trackers":       _count_trackers(report),
        "high_findings":  [],
        "medium_findings": [],
    }

    manifest = report.get("manifest_analysis", {})
    findings = manifest.get("manifest_findings", []) if isinstance(manifest, dict) else []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        sev = _sev(finding.get("severity", ""))
        entry = {
            "title": finding.get("title", ""),
            "description": finding.get("description", ""),
        }
        if sev in {"high", "warning", "error", "critical"}:
            summary["high_findings"].append(entry)
        elif sev in {"medium", "info"}:
            summary["medium_findings"].append(entry)

    # Add code analysis high findings
    code = report.get("code_analysis", {})
    if isinstance(code, dict):
        code_summary = code.get("summary", {})
        summary["code_high"] = code_summary.get("high", 0)
        summary["code_warning"] = code_summary.get("warning", 0)

    # Secrets found
    secrets = report.get("secrets", [])
    summary["secrets_count"] = len(secrets) if isinstance(secrets, list) else 0

    return summary


def _count_trackers(report: dict) -> int:
    trackers = report.get("trackers", {})
    if isinstance(trackers, dict):
        return trackers.get("detected_trackers", 0)
    return 0
