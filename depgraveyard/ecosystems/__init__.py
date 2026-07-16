from .base import Dependency, Ecosystem
from .python_requirements import PythonRequirementsEcosystem
from .npm_package_json import NpmPackageJsonEcosystem
from .go_mod import GoModEcosystem

#: Registry of built-in ecosystems keyed by a short identifier.
#: Adding a new ecosystem later just means writing a new Ecosystem
#: subclass and registering it here.
ECOSYSTEMS = {
    "pypi": PythonRequirementsEcosystem(),
    "npm": NpmPackageJsonEcosystem(),
    "go": GoModEcosystem(),
}


def detect_ecosystem(manifest_path: str) -> Ecosystem:
    """Guess the right Ecosystem implementation from a filename."""
    name = manifest_path.lower()
    if name.endswith("go.mod"):
        return ECOSYSTEMS["go"]
    if name.endswith("package.json"):
        return ECOSYSTEMS["npm"]
    if name.endswith("requirements.txt") or name.endswith(".txt"):
        return ECOSYSTEMS["pypi"]
    raise ValueError(
        f"Could not detect ecosystem for manifest '{manifest_path}'. "
        "Supported manifests: requirements.txt, package.json, go.mod"
    )


__all__ = [
    "Dependency",
    "Ecosystem",
    "PythonRequirementsEcosystem",
    "NpmPackageJsonEcosystem",
    "GoModEcosystem",
    "ECOSYSTEMS",
    "detect_ecosystem",
]
