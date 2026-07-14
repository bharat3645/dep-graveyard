"""dep-graveyard: supply-chain dependency risk & remediation advisor.

Combines vulnerability data (OSV.dev), registry staleness metadata
(PyPI / npm), and license-compatibility heuristics into a single
composite risk score per dependency, then drafts a remediation plan.
"""

__version__ = "0.1.0"
