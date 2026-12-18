"""Human-readable decision formatter for DiffGuard."""

from __future__ import annotations

from diffguard.core.types import Decision


def format_decision(decision: Decision) -> str:
    """Format a DiffGuard Decision into a concise, readable terminal report."""
    lines: list[str] = [
        f"DiffGuard Verdict: {decision.verdict} (policy={decision.policy_id})",
        f"Hashes: policy={decision.policy_hash[:12]}.. patch={decision.patch_hash[:12]}..",
        (
            "Churn: "
            f"files={decision.churn.files_changed}, "
            f"+{decision.churn.lines_added}/-{decision.churn.lines_removed} "
            f"(total={decision.churn.lines_changed}), "
            f"functions={decision.churn.functions_changed}"
        ),
    ]
    if decision.grant_id:
        lines.append(f"Exemption Grant: {decision.grant_id}")
    if decision.summary:
        lines.append(f"Summary: {decision.summary}")
    if decision.violations:
        lines.append(f"Violations ({len(decision.violations)}):")
        for v in decision.violations:
            loc = f"{v.path}:{v.line}" if v.line is not None else v.path
            sym = f" ({v.symbol})" if v.symbol else ""
            lines.append(f"  - [{v.code}] ({v.severity}) {loc}{sym} — {v.message}")
    return "\n".join(lines)
