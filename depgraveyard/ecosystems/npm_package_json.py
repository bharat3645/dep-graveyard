"""Parser for npm `package.json` manifests."""

import json
import re
from typing import List

from .base import Dependency, Ecosystem

# Only an exact semver with no range operator counts as "pinned".
_PIN_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")

_SECTIONS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
)


class NpmPackageJsonEcosystem(Ecosystem):
    key = "npm"
    display_name = "Node.js (npm / package.json)"

    def parse(self, manifest_text: str) -> List[Dependency]:
        try:
            data = json.loads(manifest_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid package.json: {exc}") from exc

        deps: List[Dependency] = []
        seen = set()
        for section in _SECTIONS:
            section_deps = data.get(section) or {}
            if not isinstance(section_deps, dict):
                continue
            for name, constraint in section_deps.items():
                if name in seen:
                    continue
                seen.add(name)
                constraint = str(constraint)

                # Skip non-registry sources we can't sensibly resolve.
                if any(
                    constraint.startswith(prefix)
                    for prefix in ("git", "http", "file:", "link:", "workspace:")
                ):
                    pinned_version = None
                else:
                    # Only a bare exact version (no ^, ~, >=, ||, etc.)
                    # counts as pinned; ranges are left unresolved.
                    pinned_version = constraint if _PIN_RE.match(constraint.strip()) else None

                deps.append(
                    Dependency(
                        name=name,
                        version_constraint=constraint or "*",
                        pinned_version=pinned_version,
                        ecosystem=self.key,
                    )
                )
        return deps
