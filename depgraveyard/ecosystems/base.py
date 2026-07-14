"""Core abstractions for manifest parsing.

Every package ecosystem (PyPI/pip, npm, go modules, ...) implements the
small ``Ecosystem`` interface below. This keeps the rest of the
pipeline (registry lookups, vulnerability lookups, scoring, reporting)
completely ecosystem-agnostic: it only ever deals in ``Dependency``
objects and a ``key`` string used to talk to registries/OSV.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional


@dataclass(frozen=True)
class Dependency:
    """A single parsed dependency from a manifest file.

    Attributes:
        name: The package name as declared in the manifest.
        version_constraint: The raw version constraint/spec string as
            written in the manifest (e.g. "==2.31.0", "^4.17.21", "*").
        pinned_version: Best-effort concrete version extracted from the
            constraint, if one could be determined (None if the
            constraint is a range or unpinned).
        ecosystem: Short identifier of the ecosystem this dependency
            belongs to (e.g. "pypi", "npm").
    """

    name: str
    version_constraint: str
    pinned_version: Optional[str]
    ecosystem: str


class Ecosystem(ABC):
    """Interface every manifest parser must implement."""

    #: Short machine identifier, e.g. "pypi" or "npm". Used as the
    #: `Dependency.ecosystem` value and for registry/OSV routing.
    key: str = "unknown"

    #: Human readable name for reports, e.g. "Python (PyPI)".
    display_name: str = "Unknown"

    @abstractmethod
    def parse(self, manifest_text: str) -> List[Dependency]:
        """Parse raw manifest file contents into a list of Dependency."""
        raise NotImplementedError

    def parse_file(self, path: str) -> List[Dependency]:
        """Convenience: read a file from disk and parse it."""
        with open(path, "r", encoding="utf-8") as fh:
            return self.parse(fh.read())
