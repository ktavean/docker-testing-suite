"""
Remediation — applies HIGH-confidence fixes to a Dockerfile OR a
docker-compose YAML and produces a patched version. MEDIUM/LOW fixes
are listed in the summary as advisory only (their diffs are shown but
not committed).

The kind is auto-detected from the filename: anything matching
`compose*.y[a]ml` or `docker-compose*.y[a]ml` is treated as compose;
everything else is treated as Dockerfile. The two paths use different
vendored fixer libraries but expose the same {fix_id, rule, confidence,
description, diff} shape, so the rest of the code is uniform.
"""
from pathlib import Path


_TIER_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _parse_tiers(spec: str) -> set[str]:
    """`high,medium` → {'HIGH', 'MEDIUM'}."""
    return {t.strip().upper() for t in spec.split(",") if t.strip()}


def _is_compose(path: Path) -> bool:
    """
    Detect whether the file is a docker-compose YAML.

    Filename match (`*compose*.y[a]ml`) catches the common case. We
    also peek at the content because in CI workflows the file may be
    copied to a temp location with a renamed basename — in which case
    the presence of a top-level `services:` key gives it away. A
    Dockerfile cannot contain that string at column 0.
    """
    name = path.name.lower()
    if (name.endswith(".yml") or name.endswith(".yaml")) and "compose" in name:
        return True
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return False
    for line in text.splitlines()[:50]:
        if line.startswith("services:"):
            return True
    return False


def _engine(path: Path):
    """Return (preview_fixes, apply_fixes) for the right vendored engine."""
    if _is_compose(path):
        from ._vendor.compose_remediation import preview_fixes, apply_fixes
    else:
        from ._vendor.remediation import preview_fixes, apply_fixes
    return preview_fixes, apply_fixes


def remediate(
    file: Path,
    out_path: Path,
    *,
    apply_tiers: set[str] | None = None,
) -> dict:
    """
    Run remediation against either a Dockerfile or a compose YAML.
    Returns {changed, applied, suggested, patched}.
    """
    if apply_tiers is None:
        apply_tiers = {"HIGH"}

    preview_fixes, apply_fixes = _engine(file)

    original = file.read_text()
    proposals = preview_fixes(original, filename=file.name)

    applied_ids = [
        p["fix_id"] for p in proposals
        if p.get("confidence", "LOW").upper() in apply_tiers
    ]
    patched, _applied_messages = apply_fixes(original, applied_ids)

    # Re-preview against the patched file so the "suggested but not
    # applied" set reflects what remains after the high-tier pass.
    remaining = preview_fixes(patched, filename=file.name)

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
        "kind":      "compose" if _is_compose(file) else "dockerfile",
    }


def render_summary_section(result: dict) -> str:
    """Markdown section describing what was applied + what was suggested."""
    kind_label = "compose" if result.get("kind") == "compose" else "Dockerfile"
    lines = []
    lines.append(f"## 🔧 Remediation ({kind_label})")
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
