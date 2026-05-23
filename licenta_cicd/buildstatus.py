"""
Build-status capture.

When `docker build` fails, the workflow has no image for Trivy/Dive to
scan. We still want the report to surface (a) that the build failed
and (b) the reason. This module writes a synthetic Finding into the
findings dir that the report layer can render as a banner.

The workflow runs `docker buildx build` in a shell step that pipes to a
log file and captures the exit code. Then it calls:

    licenta-cicd record-build --exit-code N --log build.log --out findings/build.json

Exit 0 means no finding is emitted (empty array). Exit != 0 emits one
CRITICAL finding with the tail of the log as the message.
"""
from pathlib import Path

from .models import Finding


# How many trailing lines of the build log to embed in the finding.
_LOG_TAIL_LINES = 30


def record(*, exit_code: int, log_path: Path | None, dockerfile: str = "Dockerfile") -> list[Finding]:
    """Return a list with zero or one Finding describing the build outcome."""
    if exit_code == 0:
        return []

    tail = ""
    if log_path and log_path.exists():
        try:
            lines = log_path.read_text(errors="replace").splitlines()
        except Exception:
            lines = []
        tail = "\n".join(lines[-_LOG_TAIL_LINES:]).strip()

    message_parts = [
        f"`docker build` exited with code {exit_code}. The image was not "
        f"produced, so Trivy and Dive could not run against it."
    ]
    if tail:
        message_parts.append("")
        message_parts.append("**Last lines of the build log:**")
        message_parts.append("```")
        message_parts.append(tail)
        message_parts.append("```")
    else:
        message_parts.append("")
        message_parts.append("_No build log captured._ See the workflow run's "
                             "**Build image** step for the full output.")

    return [Finding(
        rule="BUILD-FAILED",
        tool="build",
        severity="critical",
        file=dockerfile,
        line=None,
        title=f"Docker build failed (exit {exit_code})",
        message="\n".join(message_parts),
    )]
