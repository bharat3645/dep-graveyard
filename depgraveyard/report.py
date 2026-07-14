"""Report generation: turns scored dependencies into Markdown/JSON output
plus a per-package remediation suggestion.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional

from .ecosystems.base import Dependency
from .scoring import RiskAssessment

UNMAINTAINED_REMOVAL_THRESHOLD_DAYS = 900


@dataclass
class ReportEntry:
    """One row of the final report: a dependency plus its assessment
    and a remediation suggestion."""

    dependency: Dependency
    assessment: RiskAssessment
    latest_version: Optional[str] = None
    remediation: str = ""


def build_remediation(
    dependency: Dependency,
    assessment: RiskAssessment,
    latest_version: Optional[str],
) -> str:
    """Draft a plain-English remediation suggestion for one dependency."""
    suggestions = []

    fixed_versions = [v for vuln in assessment.vulnerabilities for v in vuln.fixed_versions]
    has_vulns = len(assessment.vulnerabilities) > 0

    if has_vulns:
        if fixed_versions:
            target = _best_fixed_version(fixed_versions, latest_version)
            suggestions.append(f"Bump to {target} or later to resolve known vulnerabilities.")
        else:
            suggestions.append(
                "No fix available upstream for the known vulnerabilities — consider replacing "
                "this dependency or vendoring a patch."
            )
    elif latest_version and dependency.pinned_version and latest_version != dependency.pinned_version:
        suggestions.append(f"Consider bumping to {latest_version} to stay current.")

    if assessment.days_since_release is not None and assessment.days_since_release >= UNMAINTAINED_REMOVAL_THRESHOLD_DAYS:
        suggestions.append(
            f"Unmaintained for {assessment.days_since_release}+ days — flag for removal or find "
            "an actively maintained alternative."
        )
    elif assessment.days_since_release is None:
        suggestions.append("Release history unavailable — verify this package is still maintained.")

    if assessment.license_points >= 20 and assessment.license:
        suggestions.append(f"Review license terms ({assessment.license}) with legal/compliance before shipping.")
    elif assessment.license_points >= 10 and not assessment.license:
        suggestions.append("License could not be determined — confirm compatibility before shipping.")

    if not suggestions:
        suggestions.append("No action needed — risk signals are low.")

    return " ".join(suggestions)


def _best_fixed_version(fixed_versions: List[str], latest_version: Optional[str]) -> str:
    if latest_version and latest_version in fixed_versions:
        return latest_version
    # Fall back to the lexicographically-last fixed version reported by
    # OSV; good enough as a suggestion (not a resolver).
    return sorted(set(fixed_versions))[-1]


def build_report_entries(
    scored: List[tuple],
) -> List[ReportEntry]:
    """Build ReportEntry objects, sorted highest risk first.

    `scored` is a list of (Dependency, RiskAssessment, latest_version)
    tuples.
    """
    entries = []
    for dependency, assessment, latest_version in scored:
        remediation = build_remediation(dependency, assessment, latest_version)
        entries.append(
            ReportEntry(
                dependency=dependency,
                assessment=assessment,
                latest_version=latest_version,
                remediation=remediation,
            )
        )
    entries.sort(key=lambda e: e.assessment.total_score, reverse=True)
    return entries


def to_markdown(entries: List[ReportEntry], title: str = "dep-graveyard risk report") -> str:
    lines = [f"# {title}", ""]
    lines.append(f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    lines.append("")
    lines.append(f"Scanned {len(entries)} dependencies.")
    lines.append("")
    lines.append("| Package | Version | Risk Score | Grade | Top Reason |")
    lines.append("|---|---|---|---|---|")
    for entry in entries:
        dep = entry.dependency
        version = dep.pinned_version or dep.version_constraint
        lines.append(
            f"| {dep.name} | {version} | {entry.assessment.total_score}/100 | "
            f"{entry.assessment.grade} | {entry.assessment.top_reason} |"
        )

    lines.append("")
    lines.append("## Remediation Plan")
    lines.append("")
    for entry in entries:
        dep = entry.dependency
        lines.append(f"### {dep.name} ({dep.version_constraint}) — Grade {entry.assessment.grade}, "
                      f"{entry.assessment.total_score}/100")
        lines.append("")
        lines.append(f"- **Severity points:** {entry.assessment.severity_points}/40")
        lines.append(f"- **Staleness points:** {entry.assessment.staleness_points}/30")
        lines.append(f"- **License points:** {entry.assessment.license_points}/30")
        if entry.assessment.vulnerabilities:
            vuln_ids = ", ".join(v.id for v in entry.assessment.vulnerabilities)
            lines.append(f"- **Known advisories:** {vuln_ids}")
        lines.append(f"- **Remediation:** {entry.remediation}")
        lines.append("")

    return "\n".join(lines)


def to_json(entries: List[ReportEntry]) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dependency_count": len(entries),
        "dependencies": [
            {
                "name": entry.dependency.name,
                "ecosystem": entry.dependency.ecosystem,
                "version_constraint": entry.dependency.version_constraint,
                "pinned_version": entry.dependency.pinned_version,
                "latest_version": entry.latest_version,
                "risk_score": entry.assessment.total_score,
                "grade": entry.assessment.grade,
                "breakdown": {
                    "severity_points": entry.assessment.severity_points,
                    "staleness_points": entry.assessment.staleness_points,
                    "license_points": entry.assessment.license_points,
                },
                "days_since_release": entry.assessment.days_since_release,
                "license": entry.assessment.license,
                "vulnerabilities": [v.id for v in entry.assessment.vulnerabilities],
                "top_reason": entry.assessment.top_reason,
                "remediation": entry.remediation,
            }
            for entry in entries
        ],
    }
    return json.dumps(payload, indent=2)
