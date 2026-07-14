from depgraveyard.scoring import (
    grade_for_score,
    license_score,
    score_dependency,
    severity_score,
    staleness_score,
)
from depgraveyard.vulnerabilities import Vulnerability


# --- severity_score --------------------------------------------------

def test_severity_score_no_vulns_is_zero():
    assert severity_score([]) == 0


def test_severity_score_single_low():
    assert severity_score([Vulnerability(id="A", severity="LOW")]) == 10


def test_severity_score_single_high():
    assert severity_score([Vulnerability(id="A", severity="HIGH")]) == 30


def test_severity_score_single_critical_caps_at_max():
    assert severity_score([Vulnerability(id="A", severity="CRITICAL")]) == 40


def test_severity_score_unknown_severity_defaults_to_15():
    assert severity_score([Vulnerability(id="A", severity="UNKNOWN")]) == 15


def test_severity_score_multiple_vulns_adds_small_bump():
    # base = MEDIUM (20), extra = min(10, (2-1)*3) = 3 -> 23
    vulns = [Vulnerability(id="A", severity="MEDIUM"), Vulnerability(id="B", severity="LOW")]
    assert severity_score(vulns) == 23


def test_severity_score_many_vulns_caps_at_40():
    vulns = [
        Vulnerability(id="A", severity="CRITICAL"),
        Vulnerability(id="B", severity="HIGH"),
        Vulnerability(id="C", severity="HIGH"),
    ]
    # base = 40, extra = min(10, 2*3=6) = 6 -> min(40, 46) = 40
    assert severity_score(vulns) == 40


# --- staleness_score ---------------------------------------------------

def test_staleness_score_unknown_release_date():
    assert staleness_score(None) == 15


def test_staleness_score_fresh_release():
    assert staleness_score(0) == 0
    assert staleness_score(90) == 0


def test_staleness_score_tier_boundaries():
    assert staleness_score(91) == 5
    assert staleness_score(180) == 5
    assert staleness_score(181) == 10
    assert staleness_score(365) == 10
    assert staleness_score(366) == 20
    assert staleness_score(730) == 20
    assert staleness_score(731) == 25
    assert staleness_score(1095) == 25
    assert staleness_score(1096) == 30


def test_staleness_score_very_stale_caps_at_30():
    assert staleness_score(5000) == 30


def test_staleness_score_negative_days_treated_as_zero():
    assert staleness_score(-10) == 0


# --- license_score -------------------------------------------------------

def test_license_score_unknown_license():
    assert license_score(None) == 10
    assert license_score("") == 10
    assert license_score("   ") == 10


def test_license_score_permissive_licenses_are_low_risk():
    assert license_score("MIT") == 0
    assert license_score("Apache-2.0") == 0
    assert license_score("BSD-3-Clause") == 0
    assert license_score("mit") == 0


def test_license_score_copyleft_needs_review():
    assert license_score("GPL-3.0") == 20
    assert license_score("AGPL-3.0") == 20
    assert license_score("LGPL-2.1") == 20


def test_license_score_deny_listed():
    assert license_score("Proprietary") == 30
    assert license_score("UNLICENSED") == 30


def test_license_score_unrecognized_license_is_moderate():
    assert license_score("Some Random License XYZ") == 15


def test_license_score_permissive_substring_match():
    # Registries sometimes report "MIT License" instead of bare "MIT".
    assert license_score("MIT License") == 0


# --- grade_for_score -------------------------------------------------------

def test_grade_bands():
    assert grade_for_score(0) == "A"
    assert grade_for_score(20) == "A"
    assert grade_for_score(21) == "B"
    assert grade_for_score(40) == "B"
    assert grade_for_score(41) == "C"
    assert grade_for_score(60) == "C"
    assert grade_for_score(61) == "D"
    assert grade_for_score(80) == "D"
    assert grade_for_score(81) == "F"
    assert grade_for_score(100) == "F"


def test_score_dependency_low_risk_case():
    # No vulns, fresh release, permissive license -> should be grade A
    assessment = score_dependency(vulnerabilities=[], days_since_release=10, license_str="MIT")
    assert assessment.severity_points == 0
    assert assessment.staleness_points == 0
    assert assessment.license_points == 0
    assert assessment.total_score == 0
    assert assessment.grade == "A"


def test_score_dependency_high_risk_case():
    # Critical vuln + very stale + deny-listed license -> should be grade F
    vulns = [Vulnerability(id="CVE-2024-0001", severity="CRITICAL")]
    assessment = score_dependency(vulnerabilities=vulns, days_since_release=2000, license_str="Proprietary")
    assert assessment.severity_points == 40
    assert assessment.staleness_points == 30
    assert assessment.license_points == 30
    assert assessment.total_score == 100
    assert assessment.grade == "F"
    assert "CVE-2024-0001" in assessment.top_reason


def test_score_dependency_missing_data_edge_case():
    # No vulns known, but we also know nothing about staleness or license.
    assessment = score_dependency(vulnerabilities=[], days_since_release=None, license_str=None)
    assert assessment.severity_points == 0
    assert assessment.staleness_points == 15
    assert assessment.license_points == 10
    assert assessment.total_score == 25
    assert assessment.grade == "B"


def test_score_dependency_moderate_case_top_reason_picks_dominant_factor():
    vulns = [Vulnerability(id="CVE-2023-9999", severity="LOW")]
    assessment = score_dependency(vulnerabilities=vulns, days_since_release=1200, license_str="MIT")
    # severity=10, staleness=30, license=0 -> staleness dominates
    assert assessment.severity_points == 10
    assert assessment.staleness_points == 30
    assert assessment.license_points == 0
    assert assessment.total_score == 40
    assert assessment.grade == "B"
    assert "days" in assessment.top_reason
