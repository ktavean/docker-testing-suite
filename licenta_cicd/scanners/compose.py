"""
docker-compose security checks.

The actual rule logic is vendored from the web app's compose_advisor.py
into licenta_cicd._vendor. This module is a thin adapter that converts
the vendored Finding dataclass into the canonical
licenta_cicd.models.Finding shape.

Covers CIS Chapter 5 rules that map cleanly to compose fields:
privileged, capabilities, host volumes, host network/PID/IPC,
resource limits, read_only, no-new-privileges, seccomp/apparmor,
SSH exposure, privileged ports.
"""
from pathlib import Path

from .._vendor.compose_advisor import analyze_compose as _analyze
from ..models import Finding


def scan(compose_file: Path) -> list[Finding]:
    if not compose_file.exists():
        raise FileNotFoundError(compose_file)
    content = compose_file.read_text()
    out: list[Finding] = []
    for f in _analyze(content):
        # The compose advisor doesn't track line numbers — its findings
        # are keyed by service name. Embed the service in the title so
        # the report makes the source clear.
        msg = f.description
        if getattr(f, "suggestion", None):
            msg = f"{msg}\n\nSuggestion: {f.suggestion}"
        if getattr(f, "snippet", None):
            msg = f"{msg}\n\nRelevant config:\n```yaml\n{f.snippet}\n```"
        out.append(Finding(
            rule=f.rule,
            tool="compose",
            severity=f.severity,
            file=str(compose_file),
            line=None,
            title=f"[{f.service}] {f.title}",
            message=msg,
        ))
    return out
