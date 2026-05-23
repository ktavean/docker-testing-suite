"""Hadolint scanner — subprocess + JSON parse."""
import json
import subprocess
from pathlib import Path

from ..models import Finding


# Hadolint's `level` field → our canonical severity bucket.
_LEVEL_MAP = {
    "error":   "high",
    "warning": "warning",
    "info":    "info",
    "style":   "info",
}


def scan(dockerfile: Path) -> list[Finding]:
    if not dockerfile.exists():
        raise FileNotFoundError(dockerfile)
    try:
        result = subprocess.run(
            ["hadolint", "--format", "json", str(dockerfile)],
            capture_output=True, text=True, timeout=60,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("hadolint binary not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("hadolint timed out after 60s") from exc

    # Hadolint returns 1 when it finds issues — that's expected, not an
    # error. Anything else (2+) is a real failure.
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"hadolint failed (rc={result.returncode}): {result.stderr.strip()[:300]}"
        )

    try:
        items = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"hadolint JSON parse failed: {exc}") from exc

    findings: list[Finding] = []
    for item in items:
        findings.append(Finding(
            rule=item.get("code", "?"),
            tool="hadolint",
            severity=_LEVEL_MAP.get(item.get("level", "warning"), "warning"),
            file=item.get("file") or str(dockerfile),
            line=item.get("line"),
            title=(item.get("message") or "")[:120],
            message=item.get("message") or "",
        ))
    return findings
