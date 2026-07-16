"""Parser for Go `go.mod` manifests.

Only `require` directives are treated as dependencies (direct or
indirect). `replace`, `exclude`, and `retract` directives are
intentionally ignored: they modify resolution rather than declare a
dependency the way `require` does, and folding them in would need a
different risk model (e.g. a `replace` pointing at a local filesystem
path or a fork isn't a registry dependency at all).
"""

import re
from typing import List

from .base import Dependency, Ecosystem

# A require line looks like:
#   github.com/pkg/errors v0.9.1
#   golang.org/x/sync v0.5.0 // indirect
# Module paths never contain whitespace; versions always start with 'v'.
_REQUIRE_LINE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?P<version>v\S+?)(?:\s*//.*)?$"
)


class GoModEcosystem(Ecosystem):
    key = "go"
    display_name = "Go (go.mod)"

    def parse(self, manifest_text: str) -> List[Dependency]:
        deps: List[Dependency] = []
        in_require_block = False

        for raw_line in manifest_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue

            if in_require_block:
                if line == ")":
                    in_require_block = False
                    continue
                dep = self._parse_require_line(line)
                if dep:
                    deps.append(dep)
                continue

            if line == "require (":
                in_require_block = True
                continue

            if line.startswith("require "):
                dep = self._parse_require_line(line[len("require "):].strip())
                if dep:
                    deps.append(dep)

        return deps

    def _parse_require_line(self, line: str) -> "Dependency | None":
        match = _REQUIRE_LINE_RE.match(line)
        if not match:
            return None
        path = match.group("path")
        version = match.group("version")
        return Dependency(
            name=path,
            version_constraint=version,
            # go.mod always records a concrete resolved version (a real
            # release tag or a pseudo-version), never a floating range,
            # so the constraint itself is the pinned version.
            pinned_version=version,
            ecosystem=self.key,
        )
