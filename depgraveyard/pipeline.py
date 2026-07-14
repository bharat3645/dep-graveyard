"""Orchestration: wires manifest parsing -> registry lookups -> OSV
lookups -> scoring -> report entries.

Kept separate from the CLI so it can also be used as a library, and
so tests can drive it directly with injected fake clients instead of
going through argparse.
"""

from datetime import datetime, timezone
from typing import List, Optional

from .ecosystems import Ecosystem, detect_ecosystem
from .ecosystems.base import Dependency
from .registry import RegistryClient
from .report import ReportEntry, build_report_entries
from .scoring import score_dependency
from .vulnerabilities import VulnerabilityClient


def scan_manifest(
    manifest_path: str,
    registry_client: RegistryClient,
    vuln_client: VulnerabilityClient,
    ecosystem: Optional[Ecosystem] = None,
    now: Optional[datetime] = None,
) -> List[ReportEntry]:
    """Run the full scan pipeline for a single manifest file."""
    ecosystem = ecosystem or detect_ecosystem(manifest_path)
    dependencies = ecosystem.parse_file(manifest_path)
    return scan_dependencies(dependencies, registry_client, vuln_client, now=now)


def scan_dependencies(
    dependencies: List[Dependency],
    registry_client: RegistryClient,
    vuln_client: VulnerabilityClient,
    now: Optional[datetime] = None,
) -> List[ReportEntry]:
    """Score an already-parsed list of dependencies."""
    now = now or datetime.now(timezone.utc)
    scored = []

    for dep in dependencies:
        registry_info = registry_client.get_registry_info(dep.name, dep.ecosystem)

        query_version = dep.pinned_version
        vulns = vuln_client.query(dep.name, query_version, dep.ecosystem)

        days_since_release = None
        if registry_info.latest_release_date is not None:
            release_date = registry_info.latest_release_date
            if release_date.tzinfo is None:
                release_date = release_date.replace(tzinfo=timezone.utc)
            days_since_release = (now - release_date).days

        assessment = score_dependency(
            vulnerabilities=vulns,
            days_since_release=days_since_release,
            license_str=registry_info.license,
        )
        scored.append((dep, assessment, registry_info.latest_version))

    return build_report_entries(scored)
