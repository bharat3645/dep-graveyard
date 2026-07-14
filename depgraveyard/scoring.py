"""Composite risk scoring.

Every function in this module is pure and deterministic: given the
same inputs they always produce the same outputs, with no I/O. This
is what lets us unit test the scoring logic with hand-computed
expected values instead of mocking anything.

Score breakdown (0-100 total, higher = riskier):
    - CVE severity      : 0-40 points
    - Release staleness : 0-30 points
    - License risk      : 0-30 points

Grade bands (A = safest, F = most at-risk):
    0-20   -> A
    21-40  -> B
    41-60  -> C
    61-80  -> D
    81-100 -> F
"""

from dataclasses import dataclass, field
from typing import List, Optional

from .vulnerabilities import Vulnerability

MAX_SEVERITY_POINTS = 40
MAX_STALENESS_POINTS = 30
MAX_LICENSE_POINTS = 30

_SEVERITY_POINTS = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 20,
    "MODERATE": 20,
    "LOW": 10,
    "NONE": 0,
    "UNKNOWN": 15,  # OSV reported a vuln but we couldn't classify severity
}

# (max_days_inclusive, points) - first matching (ascending) tier wins.
_STALENESS_TIERS = [
    (90, 0),
    (180, 5),
    (365, 10),
    (730, 20),
    (1095, 25),
    (float("inf"), 30),
]
_UNKNOWN_STALENESS_POINTS = 15  # can't determine last release date

_PERMISSIVE_LICENSES = {
    "MIT",
    "APACHE-2.0",
    "APACHE 2.0",
    "APACHE",
    "BSD",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "ISC",
    "PYTHON-2.0",
    "PSF",
    "0BSD",
}
_REVIEW_LICENSES_SUBSTRINGS = ("GPL", "AGPL", "LGPL", "MPL", "EPL", "CDDL")
_DENY_LICENSES_SUBSTRINGS = ("PROPRIETARY", "UNLICENSED", "COMMERCIAL", "NONE")

_PERMISSIVE_POINTS = 0
_UNKNOWN_LICENSE_POINTS = 10
_REVIEW_LICENSE_POINTS = 20
_DENY_LICENSE_POINTS = 30
_OTHER_LICENSE_POINTS = 15


@dataclass
class RiskAssessment:
    """Full risk breakdown for a single dependency."""

    severity_points: int
    staleness_points: int
    license_points: int
    total_score: int
    grade: str
    top_reason: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    days_since_release: Optional[int] = None
    license: Optional[str] = None


def severity_score(vulnerabilities: List[Vulnerability]) -> int:
    """0-40 points from the worst known CVE plus a small multi-CVE bump."""
    if not vulnerabilities:
        return 0
    base = max(_SEVERITY_POINTS.get((v.severity or "UNKNOWN").upper(), 15) for v in vulnerabilities)
    extra = min(10, (len(vulnerabilities) - 1) * 3)
    return min(MAX_SEVERITY_POINTS, base + extra)


def staleness_score(days_since_release: Optional[int]) -> int:
    """0-30 points from how long ago the latest release shipped."""
    if days_since_release is None:
        return _UNKNOWN_STALENESS_POINTS
    if days_since_release < 0:
        days_since_release = 0
    for max_days, points in _STALENESS_TIERS:
        if days_since_release <= max_days:
            return points
    return MAX_STALENESS_POINTS  # unreachable, last tier is inf


def license_score(license_str: Optional[str]) -> int:
    """0-30 points from license compatibility risk."""
    if not license_str or not license_str.strip():
        return _UNKNOWN_LICENSE_POINTS

    normalized = license_str.strip().upper()

    if normalized in _PERMISSIVE_LICENSES:
        return _PERMISSIVE_POINTS
    if any(tag in normalized for tag in _DENY_LICENSES_SUBSTRINGS):
        return _DENY_LICENSE_POINTS
    if any(tag in normalized for tag in _REVIEW_LICENSES_SUBSTRINGS):
        return _REVIEW_LICENSE_POINTS
    # Permissive licenses sometimes come back with extra text, e.g.
    # "MIT License" or "BSD License" - catch those via substring too.
    if any(tag in normalized for tag in _PERMISSIVE_LICENSES):
        return _PERMISSIVE_POINTS
    return _OTHER_LICENSE_POINTS


def grade_for_score(total_score: int) -> str:
    if total_score <= 20:
        return "A"
    if total_score <= 40:
        return "B"
    if total_score <= 60:
        return "C"
    if total_score <= 80:
        return "D"
    return "F"


def _top_reason(
    severity_pts: int,
    staleness_pts: int,
    license_pts: int,
    vulnerabilities: List[Vulnerability],
    days_since_release: Optional[int],
    license_str: Optional[str],
) -> str:
    contributions = [
        (severity_pts, "vulnerability"),
        (staleness_pts, "staleness"),
        (license_pts, "license"),
    ]
    contributions.sort(key=lambda c: c[0], reverse=True)
    top_points, top_kind = contributions[0]

    if top_points == 0:
        return "No significant risk signals found."

    if top_kind == "vulnerability":
        worst = max(vulnerabilities, key=lambda v: _SEVERITY_POINTS.get((v.severity or "UNKNOWN").upper(), 15))
        count_note = f" ({len(vulnerabilities)} known advisories)" if len(vulnerabilities) > 1 else ""
        return f"{worst.severity.title()} severity vulnerability {worst.id}{count_note}."
    if top_kind == "staleness":
        if days_since_release is None:
            return "Release date could not be determined (unknown maintenance status)."
        return f"No new release in {days_since_release} days (maintenance risk)."
    return f"License risk: {license_str or 'unknown'}."


def score_dependency(
    vulnerabilities: List[Vulnerability],
    days_since_release: Optional[int],
    license_str: Optional[str],
) -> RiskAssessment:
    """Combine the three signals into a single RiskAssessment.

    This is the single entry point the rest of the pipeline should
    call; it is pure and deterministic given its three inputs.
    """
    sev_pts = severity_score(vulnerabilities)
    stale_pts = staleness_score(days_since_release)
    lic_pts = license_score(license_str)
    total = min(100, sev_pts + stale_pts + lic_pts)

    return RiskAssessment(
        severity_points=sev_pts,
        staleness_points=stale_pts,
        license_points=lic_pts,
        total_score=total,
        grade=grade_for_score(total),
        top_reason=_top_reason(sev_pts, stale_pts, lic_pts, vulnerabilities, days_since_release, license_str),
        vulnerabilities=vulnerabilities,
        days_since_release=days_since_release,
        license=license_str,
    )
