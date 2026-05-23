"""
Parse `# dhh:ignore=...` inline opt-out markers.

A finding is suppressed if either:
  - the line immediately ABOVE it has `# dhh:ignore=<RULE>[,<RULE>...] reason="..."`
  - the same line has a trailing `# dhh:ignore=...` comment

Only CIS and ENTROPY findings are eligible — Hadolint and Trivy have
their own ignore mechanisms (`# hadolint ignore=`, `.trivyignore`).

A `reason="..."` field is *required* by convention: the marker silences
the scanner but the justification lands in git history. The parser
doesn't enforce reasons, but the rendered job summary calls them out.
"""
import re
from pathlib import Path

from .models import Finding


_IGNORE_PATTERN = re.compile(
    r"#\s*dhh:ignore\s*=\s*([A-Z0-9.,\-_]+)"
    r"(?:\s+reason\s*=\s*\"([^\"]*)\")?",
    re.IGNORECASE,
)

_ELIGIBLE_TOOLS = frozenset({"cis", "entropy"})


def _parse_ignores(dockerfile: Path) -> dict[int, set[str]]:
    """
    Return {target_line: {rules}}. A standalone comment line on line N
    suppresses line N+1; a trailing comment on a code line suppresses
    that same line.
    """
    if not dockerfile.exists():
        return {}
    out: dict[int, set[str]] = {}
    for i, raw in enumerate(dockerfile.read_text().splitlines(), start=1):
        m = _IGNORE_PATTERN.search(raw)
        if not m:
            continue
        rules = {r.strip().upper() for r in m.group(1).split(",") if r.strip()}
        stripped = raw.lstrip()
        target = i if not stripped.startswith("#") else i + 1
        out.setdefault(target, set()).update(rules)
    return out


def _matches(rule: str, ignored: set[str]) -> bool:
    """Exact match, or family prefix (CIS-4 matches CIS-4.11)."""
    rule_u = (rule or "").upper()
    for ig in ignored:
        if rule_u == ig:
            return True
        if rule_u.startswith(ig + ".") or rule_u.startswith(ig + "-"):
            return True
    return False


def filter_ignored(findings: list[Finding], dockerfile: Path) -> list[Finding]:
    """Drop findings suppressed by dhh:ignore markers. CIS + entropy only."""
    if not findings:
        return findings
    ignores = _parse_ignores(dockerfile)
    if not ignores:
        return findings
    kept = []
    for f in findings:
        if f.tool not in _ELIGIBLE_TOOLS or f.line is None:
            kept.append(f)
            continue
        if _matches(f.rule, ignores.get(f.line, set())):
            continue
        kept.append(f)
    return kept
