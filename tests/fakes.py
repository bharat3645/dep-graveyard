"""Fake registry/vulnerability clients used across the test suite so
no test ever makes a real network call.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional

from depgraveyard.registry import RegistryClient, RegistryInfo
from depgraveyard.vulnerabilities import Vulnerability, VulnerabilityClient


class FakeRegistryClient(RegistryClient):
    """In-memory RegistryClient keyed by (ecosystem, name)."""

    def __init__(self, data: Optional[Dict[tuple, RegistryInfo]] = None):
        self._data = data or {}

    def set(self, ecosystem: str, name: str, info: RegistryInfo) -> None:
        self._data[(ecosystem, name)] = info

    def get_registry_info(self, name: str, ecosystem: str) -> RegistryInfo:
        return self._data.get((ecosystem, name), RegistryInfo())


class FakeVulnerabilityClient(VulnerabilityClient):
    """In-memory VulnerabilityClient keyed by (ecosystem, name)."""

    def __init__(self, data: Optional[Dict[tuple, List[Vulnerability]]] = None):
        self._data = data or {}

    def set(self, ecosystem: str, name: str, vulns: List[Vulnerability]) -> None:
        self._data[(ecosystem, name)] = vulns

    def query(self, name: str, version: Optional[str], ecosystem: str) -> List[Vulnerability]:
        return self._data.get((ecosystem, name), [])


def days_ago(days: int) -> datetime:
    from datetime import timedelta

    return datetime.now(timezone.utc) - timedelta(days=days)
