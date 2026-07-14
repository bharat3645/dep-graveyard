"""Parser for Python `requirements.txt` files."""

import re
from typing import List

from .base import Dependency, Ecosystem

# Matches: name [extras] (op version)(,op version)*
# e.g. "requests==2.31.0", "flask>=2.0,<3.0", "click", "pkg[extra]~=1.2"
_REQ_RE = re.compile(
    r"^\s*"
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?P<extras>\[[^\]]*\])?"
    r"\s*"
    r"(?P<spec>(==|>=|<=|~=|!=|>|<)\s*[^,;\s#]+(\s*,\s*(==|>=|<=|~=|!=|>|<)\s*[^,;\s#]+)*)?"
)

_PIN_RE = re.compile(r"^==\s*([^,;\s#]+)$")


class PythonRequirementsEcosystem(Ecosystem):
    key = "pypi"
    display_name = "Python (PyPI / requirements.txt)"

    def parse(self, manifest_text: str) -> List[Dependency]:
        deps: List[Dependency] = []
        for raw_line in manifest_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Skip options like -r other.txt, --index-url, editable installs, VCS urls
            if line.startswith("-") or "://" in line:
                continue
            # Drop inline comments
            line = line.split(" #", 1)[0].strip()
            if not line:
                continue
            # Drop environment markers (after ';')
            line = line.split(";", 1)[0].strip()
            if not line:
                continue

            match = _REQ_RE.match(line)
            if not match or not match.group("name"):
                continue

            name = match.group("name")
            spec = (match.group("spec") or "").strip()
            constraint = spec if spec else "*"

            pinned_version = None
            pin_match = _PIN_RE.match(spec.replace(" ", ""))
            if pin_match:
                pinned_version = pin_match.group(1)

            deps.append(
                Dependency(
                    name=name,
                    version_constraint=constraint,
                    pinned_version=pinned_version,
                    ecosystem=self.key,
                )
            )
        return deps
