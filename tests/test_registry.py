"""Tests for the registry client layer that don't need network access:
the Go module proxy path-escaping helper, and RegistryInfo defaults.

The LiveRegistryClient HTTP paths themselves (_pypi_info, _npm_info,
_go_info) are only exercised when you actually run a scan -- see the
project README's "Testing" section for why that split exists.
"""

from depgraveyard.registry import RegistryInfo, escape_go_module_path


def test_escape_go_module_path_lowercases_and_prefixes_uppercase():
    # Real example from the Go module proxy docs (go.dev/ref/mod#module-proxy).
    assert escape_go_module_path("github.com/BurntSushi/toml") == "github.com/!burnt!sushi/toml"


def test_escape_go_module_path_leaves_lowercase_paths_untouched():
    assert escape_go_module_path("github.com/pkg/errors") == "github.com/pkg/errors"
    assert escape_go_module_path("rsc.io/quote") == "rsc.io/quote"


def test_escape_go_module_path_handles_multiple_uppercase_segments():
    assert (
        escape_go_module_path("github.com/GoogleCloudPlatform/foo")
        == "github.com/!google!cloud!platform/foo"
    )


def test_escape_go_module_path_empty_string():
    assert escape_go_module_path("") == ""


def test_registry_info_defaults_are_all_none():
    info = RegistryInfo()
    assert info.latest_version is None
    assert info.latest_release_date is None
    assert info.license is None
