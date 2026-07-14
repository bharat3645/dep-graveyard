import json

from depgraveyard.ecosystems.base import Dependency
from depgraveyard.report import build_remediation, build_report_entries, to_json, to_markdown
from depgraveyard.scoring import score_dependency
from depgraveyard.vulnerabilities import Vulnerability


def _dep(name="pkg", constraint="==1.0.0", pinned="1.0.0", ecosystem="pypi"):
    return Dependency(name=name, version_constraint=constraint, pinned_version=pinned, ecosystem=ecosystem)


def test_build_remediation_bumps_when_fix_available():
    dep = _dep()
    vulns = [Vulnerability(id="CVE-1", severity="HIGH", fixed_versions=["1.2.0"])]
    assessment = score_dependency(vulnerabilities=vulns, days_since_release=10, license_str="MIT")
    text = build_remediation(dep, assessment, latest_version="1.2.0")
    assert "Bump to 1.2.0" in text


def test_build_remediation_flags_no_fix_available():
    dep = _dep()
    vulns = [Vulnerability(id="CVE-1", severity="HIGH", fixed_versions=[])]
    assessment = score_dependency(vulnerabilities=vulns, days_since_release=10, license_str="MIT")
    text = build_remediation(dep, assessment, latest_version=None)
    assert "consider replacing" in text.lower()


def test_build_remediation_flags_removal_when_very_stale():
    dep = _dep()
    assessment = score_dependency(vulnerabilities=[], days_since_release=950, license_str="MIT")
    text = build_remediation(dep, assessment, latest_version="1.0.0")
    assert "flag for removal" in text.lower()
    assert "950" in text


def test_build_remediation_no_action_needed_for_healthy_package():
    dep = _dep()
    assessment = score_dependency(vulnerabilities=[], days_since_release=5, license_str="MIT")
    text = build_remediation(dep, assessment, latest_version="1.0.0")
    assert "no action needed" in text.lower()


def test_build_report_entries_sorts_highest_risk_first():
    low_dep = _dep(name="safe-pkg")
    high_dep = _dep(name="risky-pkg")

    low_assessment = score_dependency(vulnerabilities=[], days_since_release=5, license_str="MIT")
    high_assessment = score_dependency(
        vulnerabilities=[Vulnerability(id="CVE-9", severity="CRITICAL")],
        days_since_release=2000,
        license_str="Proprietary",
    )

    scored = [
        (low_dep, low_assessment, "1.0.0"),
        (high_dep, high_assessment, None),
    ]
    entries = build_report_entries(scored)
    assert [e.dependency.name for e in entries] == ["risky-pkg", "safe-pkg"]


def test_to_markdown_contains_table_and_remediation_section():
    dep = _dep(name="risky-pkg")
    assessment = score_dependency(
        vulnerabilities=[Vulnerability(id="CVE-9", severity="CRITICAL")],
        days_since_release=2000,
        license_str="Proprietary",
    )
    entries = build_report_entries([(dep, assessment, None)])
    md = to_markdown(entries, title="Test Report")

    assert "# Test Report" in md
    assert "| Package | Version | Risk Score | Grade | Top Reason |" in md
    assert "risky-pkg" in md
    assert "## Remediation Plan" in md
    assert "CVE-9" in md


def test_to_json_round_trips_expected_fields():
    dep = _dep(name="safe-pkg")
    assessment = score_dependency(vulnerabilities=[], days_since_release=5, license_str="MIT")
    entries = build_report_entries([(dep, assessment, "1.0.0")])
    payload = json.loads(to_json(entries))

    assert payload["dependency_count"] == 1
    row = payload["dependencies"][0]
    assert row["name"] == "safe-pkg"
    assert row["risk_score"] == 0
    assert row["grade"] == "A"
    assert row["breakdown"]["severity_points"] == 0
