from depgraveyard.ecosystems import detect_ecosystem
from depgraveyard.ecosystems.npm_package_json import NpmPackageJsonEcosystem
from depgraveyard.ecosystems.python_requirements import PythonRequirementsEcosystem


REQUIREMENTS_TXT = """
# a comment line
requests==2.31.0
flask>=2.0,<3.0
click
-r other.txt
git+https://github.com/foo/bar.git
numpy~=1.26  # inline comment
django==4.2.0; python_version >= "3.8"

"""

PACKAGE_JSON = """
{
  "name": "demo",
  "dependencies": {
    "lodash": "^4.17.21",
    "left-pad": "1.3.0"
  },
  "devDependencies": {
    "jest": "~29.0.0"
  },
  "peerDependencies": {
    "react": "workspace:*"
  }
}
"""


def test_parse_requirements_txt_extracts_name_and_constraint():
    eco = PythonRequirementsEcosystem()
    deps = eco.parse(REQUIREMENTS_TXT)
    by_name = {d.name: d for d in deps}

    assert set(by_name.keys()) == {"requests", "flask", "click", "numpy", "django"}
    assert by_name["requests"].pinned_version == "2.31.0"
    assert by_name["requests"].version_constraint == "==2.31.0"
    assert by_name["flask"].version_constraint == ">=2.0,<3.0"
    assert by_name["flask"].pinned_version is None
    assert by_name["click"].version_constraint == "*"
    assert by_name["click"].pinned_version is None
    assert by_name["numpy"].version_constraint == "~=1.26"
    assert by_name["django"].pinned_version == "4.2.0"
    for dep in deps:
        assert dep.ecosystem == "pypi"


def test_parse_requirements_txt_skips_vcs_and_option_lines():
    eco = PythonRequirementsEcosystem()
    deps = eco.parse(REQUIREMENTS_TXT)
    names = {d.name for d in deps}
    assert "other.txt" not in names
    assert not any("git" in d.name for d in deps)


def test_parse_package_json_reads_all_dependency_sections():
    eco = NpmPackageJsonEcosystem()
    deps = eco.parse(PACKAGE_JSON)
    by_name = {d.name: d for d in deps}

    assert set(by_name.keys()) == {"lodash", "left-pad", "jest", "react"}
    for dep in deps:
        assert dep.ecosystem == "npm"


def test_parse_package_json_pinned_version_only_for_exact_versions():
    eco = NpmPackageJsonEcosystem()
    deps = eco.parse(PACKAGE_JSON)
    by_name = {d.name: d for d in deps}

    # exact version -> pinned
    assert by_name["left-pad"].pinned_version == "1.3.0"
    # caret/tilde ranges -> not pinned (we can't know the resolved version)
    assert by_name["lodash"].pinned_version is None
    assert by_name["jest"].pinned_version is None
    # workspace: protocol -> not pinned, not resolvable via registry
    assert by_name["react"].pinned_version is None


def test_detect_ecosystem_by_filename():
    assert isinstance(detect_ecosystem("app/requirements.txt"), PythonRequirementsEcosystem)
    assert isinstance(detect_ecosystem("frontend/package.json"), NpmPackageJsonEcosystem)


def test_detect_ecosystem_unknown_raises():
    import pytest

    with pytest.raises(ValueError):
        detect_ecosystem("Gemfile")
