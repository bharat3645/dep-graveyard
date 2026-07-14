import os

import pytest

from depgraveyard.ecosystems.base import Dependency
from depgraveyard.llm import summarize_report
from depgraveyard.report import build_report_entries
from depgraveyard.scoring import score_dependency
from depgraveyard.vulnerabilities import Vulnerability


def _entries():
    dep_a = Dependency(name="risky-pkg", version_constraint="==1.0.0", pinned_version="1.0.0", ecosystem="pypi")
    dep_b = Dependency(name="safe-pkg", version_constraint="==2.0.0", pinned_version="2.0.0", ecosystem="pypi")

    risky_assessment = score_dependency(
        vulnerabilities=[Vulnerability(id="CVE-1", severity="CRITICAL")],
        days_since_release=2000,
        license_str="Proprietary",
    )
    safe_assessment = score_dependency(vulnerabilities=[], days_since_release=5, license_str="MIT")

    return build_report_entries([
        (dep_a, risky_assessment, None),
        (dep_b, safe_assessment, "2.0.0"),
    ])


def test_summarize_report_falls_back_to_template_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    entries = _entries()

    summary = summarize_report(entries, llm_client=None)

    assert "risky-pkg" in summary
    assert "2 dependencies" in summary
    assert "ANTHROPIC_API_KEY" in summary


def test_summarize_report_empty_entries():
    summary = summarize_report([], llm_client=None)
    assert "nothing to summarize" in summary


def test_summarize_report_uses_injected_client_when_given():
    entries = _entries()

    class FakeMessages:
        def create(self, **kwargs):
            class Resp:
                content = [type("Block", (), {"text": "Fake narrative from injected client."})()]
            return Resp()

    class FakeClient:
        messages = FakeMessages()

    summary = summarize_report(entries, llm_client=FakeClient())
    assert summary == "Fake narrative from injected client."


def test_summarize_report_degrades_gracefully_if_injected_client_raises():
    entries = _entries()

    class BrokenMessages:
        def create(self, **kwargs):
            raise RuntimeError("network down")

    class BrokenClient:
        messages = BrokenMessages()

    summary = summarize_report(entries, llm_client=BrokenClient())
    # Should fall back to the deterministic template instead of raising.
    assert "risky-pkg" in summary
