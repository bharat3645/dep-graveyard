# dep-graveyard

**Supply-chain dependency risk & remediation advisor.**

Dependabot and Snyk tell you *"package X has CVE-2024-YYYY."* They do not tell
you whether that package is worth fixing *first*, whether it's actively
maintained, whether its license is a compliance landmine, or what to actually
do about it. dep-graveyard combines all three signals - **vulnerability
severity**, **maintenance staleness**, and **license risk** - into one
composite score per dependency, ranks your whole dependency tree by risk, and
drafts a remediation plan in plain English.

## Why this is different from Dependabot / Snyk

| | Dependabot / Snyk | dep-graveyard |
|---|---|---|
| CVE detection | Yes | Yes (via OSV.dev) |
| Prioritizes by "will anyone actually fix this" | No | Yes - staleness + license folded into one score |
| Flags unmaintained packages with no CVEs | No | Yes (900+ day staleness threshold) |
| License compatibility risk | Rarely, and usually a separate paid feature | Built in, first-class |
| One ranked list across an entire manifest | Partial (per-alert, not per-project view) | Yes - sorted Markdown/JSON report |
| Remediation *text*, not just a diff | No | Yes - "bump to X", "no fix upstream - replace", "flag for removal" |
| AI narrative summary for a stakeholder update | No | Optional, via `ANTHROPIC_API_KEY` |

dep-graveyard is **not** a CVE database and does not replace Dependabot/Snyk
for raw vulnerability detection - it's a triage and prioritization layer on
top of publicly available data, meant to answer "given 80 dependencies, what
do I fix this week?"

## Architecture

```
                    +---------------------+
  requirements.txt  |                     |
  package.json ---->|  Ecosystem parsers  |  (ABC: Ecosystem)
  go.mod            |  - PythonRequirements|
                    |  - NpmPackageJson    |
                    |  - GoMod             |
                    +----------+----------+
                               | List[Dependency]
                               v
              +---------------------------------+
              |        Pipeline (scan)         |
              |  for each dependency:          |
              |   - RegistryClient  -----------+---> PyPI JSON API / npm registry
              |       .get_registry_info()     |    / Go module proxy
              |   - VulnerabilityClient -------+---> OSV.dev API
              |       .query()                 |    (CVE / advisory severity)
              +---------------+-----------------+
                               |
                               v
                 +-------------------------+
                 |   scoring.py (pure fn)  |
                 |  severity   0-40 pts    |
                 |  staleness  0-30 pts    |
                 |  license    0-30 pts    |
                 |  = total 0-100, grade A-F|
                 +-----------+-------------+
                              |
                              v
                +---------------------------+
                |   report.py               |
                |  - sort by risk desc      |
                |  - per-package remediation|
                |  - Markdown / JSON output |
                +-------------+-------------+
                              |
                    +---------+----------+
                    v                    v
            stdout / --output    llm.py summarize_report()
                                 (templated, or Anthropic API
                                  if ANTHROPIC_API_KEY is set)
```

Adding a fourth ecosystem (e.g. Cargo, RubyGems) means writing one new class
that implements `Ecosystem.parse(text) -> List[Dependency]` and registering
it in `depgraveyard/ecosystems/__init__.py`. Nothing else in the pipeline
needs to change — that's exactly how Go module support was added.

## Installation

```bash
git clone https://github.com/bharat3645/dep-graveyard.git
cd dep-graveyard
pip install -r requirements.txt
```

Requires Python 3.9+.

## Usage

```bash
# Scan a Python project, print a Markdown report to stdout
python -m depgraveyard scan requirements.txt

# Scan an npm project, write JSON to a file
python -m depgraveyard scan package.json --format json --output report.json

# Scan a Go module
python -m depgraveyard scan go.mod

# Include a narrative summary paragraph (falls back to a deterministic
# template unless ANTHROPIC_API_KEY is set)
python -m depgraveyard scan requirements.txt --summary
```

### Sample output

Running against `examples/sample_requirements.txt` (with illustrative
registry/OSV data) produces a report like:

```
| Package     | Version     | Risk Score | Grade | Top Reason |
|---|---|---|---|---|
| left-pad-py | 0.1.0       | 40/100     | B     | No new release in 1400 days (maintenance risk). |
| django      | 3.2.0       | 30/100     | B     | High severity vulnerability GHSA-abcd-1234. |
| requests    | 2.31.0      | 0/100      | A     | No significant risk signals found. |
| flask       | >=2.0,<3.0  | 0/100      | A     | No significant risk signals found. |

## Remediation Plan

### left-pad-py (==0.1.0) - Grade B, 40/100
- Severity points: 0/40
- Staleness points: 30/30
- License points: 10/30
- Remediation: Unmaintained for 1400+ days - flag for removal or find an
  actively maintained alternative. License could not be determined - confirm
  compatibility before shipping.

### django (==3.2.0) - Grade B, 30/100
- Severity points: 30/40
- Known advisories: GHSA-abcd-1234
- Remediation: Bump to 4.2.7 or later to resolve known vulnerabilities.
```

`examples/sample_go.mod` is available for trying the Go path the same way.

## Scoring model

Every dependency gets a 0-100 risk score (higher = riskier), broken into
three independently-computed, pure-function signals:

- **CVE severity (0-40 pts):** the worst known OSV.dev advisory severity for
  the resolved version (CRITICAL=40, HIGH=30, MEDIUM=20, LOW=10), plus a
  small bump for multiple concurrent advisories.
- **Staleness (0-30 pts):** days since the registry's latest published
  release, tiered (0 pts for <90 days, up to 30 pts for >1095 days / unknown
  dates default to a moderate 15 pts).
- **License risk (0-30 pts):** permissive licenses (MIT, Apache-2.0, BSD,
  ISC) score 0; copyleft licenses needing legal review (GPL/AGPL/LGPL family)
  score 20; explicitly proprietary/unlicensed scores 30; unknown license
  scores a moderate 10.

Grade bands: **A** (0-20), **B** (21-40), **C** (41-60), **D** (61-80),
**F** (81-100).

## Optional AI narrative summary

`depgraveyard.llm.summarize_report(entries, llm_client=None)` returns a
one-paragraph plain-English summary of a scan.

- If `ANTHROPIC_API_KEY` is **not** set and no `llm_client` is injected, it
  returns a deterministic templated summary (grade breakdown + the single
  worst offender + its remediation). This is the path exercised by the test
  suite - no network or API key required.
- If `ANTHROPIC_API_KEY` **is** set, it builds a real `anthropic.Anthropic()`
  client and calls the Messages API to generate a richer narrative. Any API
  failure (bad key, network, rate limit) degrades gracefully back to the
  template rather than crashing the CLI.

## Testing

```bash
pip install -r requirements.txt
pytest
```

The full suite (manifest parsing for all three ecosystems, the scoring
functions with hand-computed expected scores, report generation/formatting,
the CLI, the Go module proxy path-escaping helper, and the LLM fallback
path) runs with **zero real network calls** - the registry and OSV.dev
clients are dependency-injected with in-memory fakes (`tests/fakes.py`)
everywhere except the small `LiveRegistryClient` / `OSVClient` HTTP
implementations themselves, which are only exercised when you actually run
a scan.

## Limitations

- **Heuristic, not authoritative.** The risk score is a prioritization aid,
  not a replacement for a real vulnerability database, a SCA tool, or legal
  license review.
- **CVSS approximation.** OSV.dev doesn't always expose a clean numeric CVSS
  score; severity is bucketed from whatever's available (numeric score or a
  database-specific severity label) and may not match another tool's exact
  number.
- **Three ecosystems today** (PyPI/requirements.txt, npm/package.json,
  Go/go.mod). Adding more is a small, well-isolated change (see Architecture
  above) but isn't done yet - no Cargo, RubyGems, etc.
- **Go license data isn't fetched yet.** The Go module proxy protocol
  doesn't expose license metadata the way PyPI/npm do (it lives on
  pkg.go.dev instead, with no equivalent simple JSON endpoint), so Go
  dependencies always score "unknown license" (10 pts) rather than a real
  assessment. Flagged honestly rather than guessed.
- **No dependency resolution.** Unpinned/range constraints (`>=2.0,<3.0`,
  `^4.17.21`) are reported as-is; dep-graveyard does not resolve them to a
  concrete installed version the way a lockfile-aware tool would. (Go's
  `require` directives are the exception - go.mod always records a
  concrete resolved version.)
- **License strings are registry-reported**, not verified against actual
  `LICENSE` file contents, and can be missing or wrong at the source.

## License

MIT - see [LICENSE](LICENSE). Copyright (c) 2026 Bharat Singh Parihar.
