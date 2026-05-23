"""
Remediation — applies HIGH-confidence fixes to a Dockerfile and produces
a patched version. MEDIUM/LOW fixes are listed in the summary as
advisory only (their diffs are shown but not committed).

Confidence tiers come from the vendored FIXERS list. Filtering by tier
is the single knob; the engine itself is unchanged from the web app.

Behaviour:
  - The patched file is always written, even if no fixes applied (it
    will be byte-identical to the input). The caller / workflow can
    diff to decide whether a PR is worth opening.
  - The summary section appended to GITHUB_STEP_SUMMARY shows what was
    applied and what was *suggested but not applied*, with the diffs
    inline so the developer can see each proposal.
"""
from pathlib import Path

from ._vendor.remediation import FIXERS, apply_fixes, preview_fixes


_TIER_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _parse_tiers(spec: str) -> set[str]:
    """`high,medium` → {'HIGH', 'MEDIUM'}."""
    return {t.strip().upper() for t in spec.split(",") if t.strip()}


def remediate(
    dockerfile: Path,
    out_path: Path,
    *,
    apply_tiers: set[str] | None = None,
) -> dict:
    """
    Run remediation. Returns a dict summarising what happened:
        {
            'changed': bool,
            'applied':   [ {id, rule, confidence, description, diff, messages} ],
            'suggested': [ {id, rule, confidence, description, diff} ],
            'patched':   <str — the patched content>,
        }
    `apply_tiers` defaults to {'HIGH'}.
    """
    if apply_tiers is None:
        apply_tiers = {"HIGH"}

    original = dockerfile.read_text()
    proposals = preview_fixes(original, filename=dockerfile.name)

    applied_ids = [
        p["fix_id"] for p in proposals
        if p.get("confidence", "LOW").upper() in apply_tiers
    ]
    patched, applied_messages = apply_fixes(original, applied_ids)

    # Re-preview against the patched file so the "suggested but not
    # applied" set reflects what remains after the high-tier pass.
    remaining = preview_fixes(patched, filename=dockerfile.name)

    applied_set = set(applied_ids)
    applied = [p for p in proposals if p["fix_id"] in applied_set]
    suggested = [
        p for p in remaining
        if p.get("confidence", "LOW").upper() not in apply_tiers
    ]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(patched)

    return {
        "changed":   patched != original,
        "applied":   applied,
        "suggested": suggested,
        "patched":   patched,
    }


def render_summary_section(result: dict) -> str:
    """Markdown section describing what was applied + what was suggested."""
    lines = []
    lines.append("## 🔧 Remediation")
    lines.append("")

    if not result["applied"] and not result["suggested"]:
        lines.append("_Nothing to remediate — no applicable fixes found._")
        return "\n".join(lines) + "\n"

    if result["applied"]:
        lines.append(f"### Applied — {len(result['applied'])} HIGH-confidence fix(es)")
        lines.append("")
        lines.append("These changes are in the bot-generated PR (if one was opened).")
        lines.append("")
        for p in result["applied"]:
            lines.append(f"- **[{p['confidence']}]** `{p['rule']}` — {p['description']}")
        lines.append("")
        # Diffs collapsed by default so the summary stays readable
        for p in result["applied"]:
            lines.append(f"<details><summary>diff: <code>{p['fix_id']}</code></summary>")
            lines.append("")
            lines.append("```diff")
            lines.append(p.get("diff", "").rstrip())
            lines.append("```")
            lines.append("</details>")
            lines.append("")

    if result["suggested"]:
        lines.append(f"### Suggested but NOT applied — {len(result['suggested'])} MEDIUM/LOW fix(es)")
        lines.append("")
        lines.append("Review and apply manually if appropriate. These were not "
                     "auto-applied because their confidence tier is below the "
                     "configured threshold.")
        lines.append("")
        for p in result["suggested"]:
            lines.append(f"- **[{p['confidence']}]** `{p['rule']}` — {p['description']}")
        lines.append("")
        for p in result["suggested"]:
            lines.append(f"<details><summary>diff: <code>{p['fix_id']}</code></summary>")
            lines.append("")
            lines.append("```diff")
            lines.append(p.get("diff", "").rstrip())
            lines.append("```")
            lines.append("</details>")
            lines.append("")

    return "\n".join(lines) + "\n"
