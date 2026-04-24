"""Parse MobSF results → Criteria K for DynamicGraph initialization."""
from typing import Set


def extract_criteria(report: dict) -> Set[str]:
    """Return set of MSTG test IDs triggered by MobSF findings."""
    criteria: Set[str] = set()

    manifest = report.get("manifest_analysis", [])
    for finding in manifest:
        severity = finding.get("severity", "").upper()
        if severity in ("HIGH", "WARNING"):
            criteria.add("MSTG-PLATFORM-1")

    cert = report.get("certificate_analysis", {})
    for finding in cert.get("certificate_findings", []):
        severity = finding[0].upper() if finding else ""
        if severity in ("HIGH", "WARNING"):
            criteria.add("MSTG-CRYPTO-1")

    code = report.get("code_analysis", {})
    for key in code:
        if "ssl" in key.lower() or "tls" in key.lower():
            criteria.add("MSTG-NETWORK-3")

    return criteria
