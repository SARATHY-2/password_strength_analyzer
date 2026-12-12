"""report.py - build a downloadable plain-text security report.

The report is generated from an ``AnalysisResult`` only. That object never
contains the password, so the password cannot end up in the report.
"""

from __future__ import annotations

import textwrap
from datetime import datetime

from analyzer import AnalysisResult

REPORT_WIDTH = 88

DISCLAIMER = (
    "This report comes from an educational password assessment tool. It checks "
    "length, character variety and some well-known weak patterns using a small "
    "local list. It cannot guarantee that a password is secure, and it does not "
    "know whether a password has appeared in a data breach."
)


def _wrap(text: str, indent: str = "", first: str | None = None) -> str:
    return textwrap.fill(
        text,
        width=REPORT_WIDTH,
        initial_indent=indent if first is None else first,
        subsequent_indent=indent,
    )


def _yes_no(present: bool, count: int) -> str:
    return f"Yes ({count})" if present else "No"


def report_filename(now: datetime | None = None) -> str:
    """File name for the download, e.g. ``password-security-report-20261212-1530.txt``."""
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M")
    return f"password-security-report-{stamp}.txt"


def generate_report(result: AnalysisResult, generated_at: datetime | None = None) -> str:
    """Return the report text for an analysis result."""
    when = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M")
    s = result.stats
    rule = "-" * REPORT_WIDTH
    lines: list[str] = []

    lines += [
        "PASSWORD STRENGTH ANALYZER - SECURITY REPORT",
        "=" * REPORT_WIDTH,
        f"Generated: {when}",
        _wrap("The analyzed password is NOT included in this report."),
        "",
        "OVERALL RESULT",
        rule,
        f"Strength: {result.label}",
        f"Score:    {result.score} / 100",
        "",
        _wrap(result.explanation),
        "",
        "CHARACTER COMPOSITION",
        rule,
        f"Total characters:     {s.length}",
        f"Uppercase letters:    {_yes_no(s.has_uppercase, s.uppercase)}",
        f"Lowercase letters:    {_yes_no(s.has_lowercase, s.lowercase)}",
        f"Numbers:              {_yes_no(s.has_digits, s.digits)}",
        f"Special characters:   {_yes_no(s.has_special, s.special)}",
        f"Different characters: {s.unique} of {s.length}",
        f"Estimated entropy:    about {result.effective_entropy_bits:g} bits "
        f"(adjusted for predictable parts; {result.entropy_bits:g} bits if fully random)",
        "",
        "SCORE BREAKDOWN",
        rule,
    ]
    for c in result.components:
        lines.append(f"{c.name + ':':<22}{c.points:5.1f} / {c.max_points}")
        lines.append(_wrap(c.note, indent="    "))
    if result.caps_applied:
        lines.append("")
        lines.append("Limits applied to the score:")
        for cap in result.caps_applied:
            lines.append(_wrap(cap, indent="  ", first="  - "))

    lines += ["", "DETECTED WEAKNESSES", rule]
    if result.findings:
        for f in result.findings:
            lines.append(_wrap(f"{f.title} [{f.severity}]: {f.detail}", indent="  ", first="- "))
    else:
        lines.append("None of the checked weaknesses were detected.")

    lines += ["", "RECOMMENDATIONS", rule]
    for rec in result.recommendations:
        lines.append(_wrap(rec.text, indent="  ", first="- "))

    lines += ["", "IMPORTANT NOTE", rule, _wrap(DISCLAIMER), ""]
    return "\n".join(lines)
