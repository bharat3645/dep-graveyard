"""Registry client layer: talks to package registries for metadata.

Provides a small interface (`RegistryClient`) so the rest of the
pipeline never needs to know whether it's talking to PyPI or npm (or,
later, crates.io / Go proxy / etc). `LiveRegistryClient` does real
HTTP calls; tests inject a fake implementation instead so the test
suite never touches the network.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import requests

_DEFAULT_TIMEOUT = 10


@dataclass
class RegistryInfo:
    """Metadata about a package as reported by its registry."""

    latest_version: Optional[str] = None
    latest_release_date: Optional[datetime] = None
    license: Optional[str] = None


class RegistryClient(ABC):
    """Interface for fetching package registry metadata."""

    @abstractmethod
    def get_registry_info(self, name: str, ecosystem: str) -> RegistryInfo:
        """Return whatever registry metadata could be found for a package.

        Implementations should return a RegistryInfo with `None` fields
        rather than raising when data can't be found, so scoring can
        treat "unknown" as its own risk signal.
        """
        raise NotImplementedError

    def get_latest_release_date(self, name: str, ecosystem: str) -> Optional[datetime]:
        return self.get_registry_info(name, ecosystem).latest_release_date

    def get_license(self, name: str, ecosystem: str) -> Optional[str]:
        return self.get_registry_info(name, ecosystem).license


class LiveRegistryClient(RegistryClient):
    """Real HTTP-backed registry client (PyPI JSON API + npm registry)."""

    def __init__(self, session: Optional[requests.Session] = None, timeout: int = _DEFAULT_TIMEOUT):
        self._session = session or requests.Session()
        self._timeout = timeout

    def get_registry_info(self, name: str, ecosystem: str) -> RegistryInfo:
        if ecosystem == "pypi":
            return self._pypi_info(name)
        if ecosystem == "npm":
            return self._npm_info(name)
        return RegistryInfo()

    def _pypi_info(self, name: str) -> RegistryInfo:
        url = f"https://pypi.org/pypi/{name}/json"
        try:
            resp = self._session.get(url, timeout=self._timeout)
            if resp.status_code != 200:
                return RegistryInfo()
            data = resp.json()
        except (requests.RequestException, ValueError):
            return RegistryInfo()

        info = data.get("info", {}) or {}
        latest_version = info.get("version")
        license_str = info.get("license") or None

        release_date = None
        releases = data.get("releases", {}) or {}
        entries = releases.get(latest_version) or []
        upload_times = [e.get("upload_time_iso_8601") for e in entries if e.get("upload_time_iso_8601")]
        if upload_times:
            try:
                release_date = _parse_iso(max(upload_times))
            except ValueError:
                release_date = None

        return RegistryInfo(
            latest_version=latest_version,
            latest_release_date=release_date,
            license=license_str,
        )

    def _npm_info(self, name: str) -> RegistryInfo:
        url = f"https://registry.npmjs.org/{name}"
        try:
            resp = self._session.get(url, timeout=self._timeout)
            if resp.status_code != 200:
                return RegistryInfo()
            data = resp.json()
        except (requests.RequestException, ValueError):
            return RegistryInfo()

        dist_tags = data.get("dist-tags", {}) or {}
        latest_version = dist_tags.get("latest")

        release_date = None
        time_map = data.get("time", {}) or {}
        if latest_version and latest_version in time_map:
            try:
                release_date = _parse_iso(time_map[latest_version])
            except ValueError:
                release_date = None

        license_str = None
        versions = data.get("versions", {}) or {}
        version_data = versions.get(latest_version, {}) if latest_version else {}
        license_field = version_data.get("license") or data.get("license")
        if isinstance(license_field, dict):
            license_str = license_field.get("type")
        elif isinstance(license_field, str):
            license_str = license_field

        return RegistryInfo(
            latest_version=latest_version,
            latest_release_date=release_date,
            license=license_str,
        )


def _parse_iso(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt
