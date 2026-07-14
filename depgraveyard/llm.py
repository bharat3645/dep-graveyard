"""Optional LLM narrative summary layer.

`summarize_report` produces a one-paragraph, human-readable summary of
a scan. If no LLM client is available (no `ANTHROPIC_API_KEY` and no
client injected), it falls back to a deterministic templated summary
— this fallback path is what's covered by the test suite, since it
requires no network access or API key.
"""

import os
from typing import List, Optional, Protocol

from .report import ReportEntry


class SupportsMessagesCreate(Protocol):
    """Structural type for anything shaped like an anthropic.Anthropic
    client (or a test double for one)."""

    def messages_create(self, **kwargs):  # pragma: no cover - protocol
        ...


def summarize_report(entries: List[ReportEntry], llm_client: Optional[object] = None) -> str:
    """Return a one-paragraph narrative summary of a risk report.

    Args:
        entries: Scored+sorted ReportEntry list (highest risk first).
        llm_client: Optional object exposing an Anthropic-Messages-API
            compatible interface. If None, we check ANTHROPIC_API_KEY;
            if that's also missing we return a deterministic templated
            summary instead of calling out to any network/API.
    """
    if llm_client is None and os.environ.get("ANTHROPIC_API_KEY"):
        llm_client = _build_default_anthropic_client()

    if llm_client is not None:
        return _summarize_with_llm(entries, llm_client)

    return _templated_summary(entries)


def _build_default_anthropic_client():
    """Construct a real anthropic.Anthropic() client using the API key
    from the environment. Only called when ANTHROPIC_API_KEY is set."""
    try:
        import anthropic
    except ImportError:
        return None
    return anthropic.Anthropic()


def _summarize_with_llm(entries: List[ReportEntry], llm_client) -> str:
    """Call out to an Anthropic-Messages-API-shaped client to get a
    narrative summary. Expects `llm_client.messages.create(...)` to
    behave like the real `anthropic` SDK.
    """
    top = entries[:5]
    bullet_lines = "\n".join(
        f"- {e.dependency.name} ({e.dependency.ecosystem}): score {e.assessment.total_score}/100, "
        f"grade {e.assessment.grade}, reason: {e.assessment.top_reason}"
        for e in top
    )
    prompt = (
        "You are a security engineer summarizing a dependency risk scan for "
        "a busy engineering lead. Write one concise paragraph (4-6 sentences) "
        "highlighting the overall risk posture and the most urgent items to "
        "fix first. Do not use markdown formatting.\n\n"
        f"Total dependencies scanned: {len(entries)}\n"
        f"Highest-risk dependencies:\n{bullet_lines}\n"
    )
    try:
        response = llm_client.messages.create(
            model="claude-sonnet-4-5",
            max_tokens=400,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text.strip()
    except Exception:
        # Any API failure (network, auth, quota, SDK shape mismatch) -
        # degrade gracefully rather than crashing the CLI.
        return _templated_summary(entries)


def _templated_summary(entries: List[ReportEntry]) -> str:
    if not entries:
        return "No dependencies were scanned, so there is nothing to summarize."

    total = len(entries)
    grade_counts = {}
    for entry in entries:
        grade_counts[entry.assessment.grade] = grade_counts.get(entry.assessment.grade, 0) + 1

    high_risk = [e for e in entries if e.assessment.grade in ("D", "F")]
    worst = entries[0]

    grade_summary = ", ".join(f"{count} {grade}" for grade, count in sorted(grade_counts.items()))

    if high_risk:
        risk_clause = (
            f"{len(high_risk)} dependenc{'y is' if len(high_risk) == 1 else 'ies are'} "
            f"rated high risk (grade D or F) and should be prioritized"
        )
    else:
        risk_clause = "no dependencies fall into the high-risk D/F range"

    sentence_start = risk_clause[0].upper() + risk_clause[1:]

    return (
        f"This scan covered {total} dependenc{'y' if total == 1 else 'ies'} "
        f"({grade_summary} by grade). {sentence_start}, starting with "
        f"{worst.dependency.name} (score {worst.assessment.total_score}/100, "
        f"grade {worst.assessment.grade}): {worst.assessment.top_reason} "
        f"Recommended next step: {worst.remediation} "
        "Set ANTHROPIC_API_KEY to enable a richer, model-generated narrative summary instead of this template."
    )
