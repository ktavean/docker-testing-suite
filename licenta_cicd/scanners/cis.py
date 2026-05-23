"""
CIS Docker Benchmark Chapter 4 checks.

The actual rule logic is the same code the web app uses — vendored from
licenta/backend/services/cis_advisor.py into licenta_cicd._vendor. This
module is a thin adapter that converts the vendored Finding dataclass
to the canonical licenta_cicd.models.Finding shape.

This is the "shared analysis core" referenced in the thesis: the web
app and the CI tool run the same CIS rules.
"""
from pathlib import Path

from .._vendor.cis_advisor import analyze_dockerfile as _analyze
from ..models import Finding


def scan(dockerfile: Path) -> list[Finding]:
    if not dockerfile.exists():
        raise FileNotFoundError(dockerfile)
    content = dockerfile.read_text()
    out: list[Finding] = []
    for f in _analyze(content):
        # vendored Finding has: rule, title, severity, line, description, suggestion
        msg = f.description
        if getattr(f, "suggestion", None):
            msg = f"{msg}\n\nSuggestion: {f.suggestion}"
        out.append(Finding(
            rule=f.rule,
            tool="cis",
            severity=f.severity,
            file=str(dockerfile),
            line=f.line,
            title=f.title,
            message=msg,
        ))
    return out
