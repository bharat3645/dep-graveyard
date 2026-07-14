from datetime import datetime, timezone

from depgraveyard.ecosystems.python_requirements import PythonRequirementsEcosystem
from depgraveyard.pipeline import scan_dependencies
from depgraveyard.registry import RegistryInfo
from depgraveyard.vulnerabilities import Vulnerability
from tests.fakes import FakeRegistryClient, FakeVulnerabilityClient, days_ago


def test_scan_dependencies_end_to_end_with_fakes():
    eco = PythonRequirementsEcosystem()
    deps = eco.parse("requests==2.31.0\nold-pkg==0.1.0\n")

    registry = FakeRegistryClient()
    registry.set("pypi", "requests", RegistryInfo(
        latest_version="2.31.0",
        latest_release_date=days_ago(10),
        license="Apache-2.0",
    ))
    registry.set("pypi", "old-pkg", RegistryInfo(
        latest_version="0.1.0",
        latest_release_date=days_ago(2000),
        license="GPL-3.0",
    ))

    vulns = FakeVulnerabilityClient()
    vulns.set("pypi", "old-pkg", [Vulnerability(id="CVE-2020-0001", severity="CRITICAL")])

    entries = scan_dependencies(deps, registry, vulns, now=datetime.now(timezone.utc))

    assert [e.dependency.name for e in entries] == ["old-pkg", "requests"]
    assert entries[0].assessment.grade == "F"
    assert entries[1].assessment.grade == "A"
    assert entries[0].assessment.days_since_release == 2000
    vuln_ids = [v.id for v in entries[0].assessment.vulnerabilities]
    assert "CVE-2020-0001" in vuln_ids


def test_scan_dependencies_handles_missing_registry_data_gracefully():
    eco = PythonRequirementsEcosystem()
    deps = eco.parse("mystery-pkg==1.0.0\n")

    registry = FakeRegistryClient()  # no data configured -> RegistryInfo()
    vulns = FakeVulnerabilityClient()  # no vulns configured

    entries = scan_dependencies(deps, registry, vulns)

    assert len(entries) == 1
    entry = entries[0]
    assert entry.assessment.days_since_release is None
    assert entry.assessment.license is None
    # unknown staleness (15) + unknown license (10) = 25 -> grade B
    assert entry.assessment.total_score == 25
    assert entry.assessment.grade == "B"
