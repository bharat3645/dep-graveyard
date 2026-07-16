"""Vulnerability lookup layer backed by OSV.dev.

Same pattern as the registry layer: a small interface plus a real
HTTP-backed implementation, so tests can inject fixture data instead
of hitting the network.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional

import requests

_OSV_URL = "https://api.osv.dev/v1/query"
_DEFAULT_TIMEOUT = 10

# OSV doesn't return a single normalized severity field consistently,
# so we bucket into these tiers using CVSS score (when present) or a
# database_specific severity string as a fallback.
SEVERITY_ORDER = ["NONE", "LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass
class Vulnerability:
    """A single vulnerability record for a package version."""

    id: str
    summary: str = ""
    severity: str = "UNKNOWN"  # one of SEVERITY_ORDER or "UNKNOWN"
    cvss_score: Optional[float] = None
    fixed_versions: List[str] = field(default_factory=list)


class VulnerabilityClient(ABC):
    """Interface for looking up known vulnerabilities for a package."""

    @abstractmethod
    def query(self, name: str, version: Optional[str], ecosystem: str) -> List[Vulnerability]:
        raise NotImplementedError


_ECOSYSTEM_NAMES = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
}


class OSVClient(VulnerabilityClient):
    """Real HTTP-backed client for the OSV.dev vulnerability database."""

    def __init__(self, session: Optional[requests.Session] = None, timeout: int = _DEFAULT_TIMEOUT):
        self._session = session or requests.Session()
        self._timeout = timeout

    def query(self, name: str, version: Optional[str], ecosystem: str) -> List[Vulnerability]:
        osv_ecosystem = _ECOSYSTEM_NAMES.get(ecosystem)
        if not osv_ecosystem:
            return []

        payload = {"package": {"name": name, "ecosystem": osv_ecosystem}}
        if version:
            payload["version"] = version

        try:
            resp = self._session.post(_OSV_URL, json=payload, timeout=self._timeout)
            if resp.status_code != 200:
                return []
            data = resp.json()
        except (requests.RequestException, ValueError):
            return []

        return [_parse_vuln(v) for v in data.get("vulns", []) or []]


def _parse_vuln(raw: dict) -> Vulnerability:
    vuln_id = raw.get("id", "UNKNOWN")
    summary = raw.get("summary") or raw.get("details", "")[:200]

    cvss_score = None
    for severity_entry in raw.get("severity", []) or []:
        if severity_entry.get("type", "").startswith("CVSS"):
            try:
                cvss_score = _cvss_vector_to_rough_score(severity_entry.get("score", ""))
            except Exception:
                cvss_score = None

    db_specific = raw.get("database_specific", {}) or {}
    severity_str = (db_specific.get("severity") or "").upper()

    if not severity_str and cvss_score is not None:
        severity_str = _score_to_bucket(cvss_score)
    if not severity_str:
        severity_str = "UNKNOWN"

    fixed_versions = []
    for affected in raw.get("affected", []) or []:
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if "fixed" in event:
                    fixed_versions.append(event["fixed"])

    return Vulnerability(
        id=vuln_id,
        summary=summary or "",
        severity=severity_str,
        cvss_score=cvss_score,
        fixed_versions=fixed_versions,
    )


def _cvss_vector_to_rough_score(vector: str) -> Optional[float]:
    """OSV sometimes gives a CVSS vector string instead of a numeric
    score. We don't implement a full CVSS calculator here; if a bare
    numeric score is present we use it, otherwise we return None and
    fall back to the database_specific severity label."""
    try:
        return float(vector)
    except (TypeError, ValueError):
        return None


def _score_to_bucket(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"
