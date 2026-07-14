"""CLI integration tests. LiveRegistryClient/OSVClient are monkeypatched
out so this test suite never touches the network."""

import json

import depgraveyard.cli as cli_module
from depgraveyard.registry import RegistryInfo
from depgraveyard.vulnerabilities import Vulnerability
from tests.fakes import FakeRegistryClient, FakeVulnerabilityClient, days_ago


def _patch_clients(monkeypatch):
    registry = FakeRegistryClient()
    registry.set("pypi", "requests", RegistryInfo(
        latest_version="2.31.0", latest_release_date=days_ago(5), license="Apache-2.0",
    ))
    registry.set("pypi", "stale-pkg", RegistryInfo(
        latest_version="0.0.1", latest_release_date=days_ago(3000), license="Proprietary",
    ))

    vulns = FakeVulnerabilityClient()
    vulns.set("pypi", "stale-pkg", [Vulnerability(id="CVE-2019-0001", severity="HIGH")])

    monkeypatch.setattr(cli_module, "LiveRegistryClient", lambda: registry)
    monkeypatch.setattr(cli_module, "OSVClient", lambda: vulns)


def test_cli_scan_markdown_to_stdout(tmp_path, monkeypatch, capsys):
    _patch_clients(monkeypatch)
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.31.0\nstale-pkg==0.0.1\n")

    exit_code = cli_module.main(["scan", str(manifest)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "stale-pkg" in captured.out
    assert "requests" in captured.out
    assert "| Package | Version | Risk Score | Grade | Top Reason |" in captured.out


def test_cli_scan_json_to_file(tmp_path, monkeypatch, capsys):
    _patch_clients(monkeypatch)
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.31.0\nstale-pkg==0.0.1\n")
    output_path = tmp_path / "report.json"

    exit_code = cli_module.main(["scan", str(manifest), "--format", "json", "--output", str(output_path)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Report written to" in captured.out
    assert output_path.exists()

    payload = json.loads(output_path.read_text())
    assert payload["dependency_count"] == 2
    names = {d["name"] for d in payload["dependencies"]}
    assert names == {"requests", "stale-pkg"}


def test_cli_scan_missing_manifest_returns_error(monkeypatch):
    _patch_clients(monkeypatch)
    exit_code = cli_module.main(["scan", "/nonexistent/requirements.txt"])
    assert exit_code == 2


def test_cli_scan_unknown_ecosystem_returns_error(tmp_path, monkeypatch):
    _patch_clients(monkeypatch)
    manifest = tmp_path / "Gemfile"
    manifest.write_text("gem 'rails'")
    exit_code = cli_module.main(["scan", str(manifest)])
    assert exit_code == 2


def test_cli_scan_with_summary_flag(tmp_path, monkeypatch, capsys):
    _patch_clients(monkeypatch)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.31.0\n")

    exit_code = cli_module.main(["scan", str(manifest), "--summary"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Narrative Summary" in captured.out
