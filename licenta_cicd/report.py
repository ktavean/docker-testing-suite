"""
Render reports for CI surfaces:

  - **Markdown summary** ($GITHUB_STEP_SUMMARY) — always, full report
  - **Workflow annotations** (`::warning file=...,line=...`) — HIGH/CRITICAL only,
    every run, capped at 10 by GitHub's own limit
  - **PR review comments** — MEDIUM/LOW inline at line, on `pull_request` triggers only

Trivy and Dive findings don't get inline PR comments because they're
image-level (no source line). They only appear in the summary and (if
HIGH/CRITICAL) the annotations.
"""
import json
import sys
import urllib.error
import urllib.request

from .models import Finding


_HIGH_LEVELS    = frozenset({"critical", "high"})
_INLINE_LEVELS  = frozenset({"medium", "low"})


def _verdict_icon(v: str) -> str:
    return {"APPROVED": "✓", "WARNING": "⚠", "POLICY_REJECTED": "✗"}.get(v, "?")


def _cat_icon(v: str) -> str:
    return {"PASS": "✓", "INFO": "ℹ", "WARNING": "⚠", "CRITICAL": "✗"}.get(v, "?")


# ── 1. Markdown summary ────────────────────────────────────────────────

def render_summary(findings: list[Finding], score: dict, *,
                   dockerfile: str | None = None,
                   image: str | None = None) -> str:
    lines = []
    lines.append(f"# {_verdict_icon(score['verdict'])} Container Hardening — **{score['verdict']}**")
    lines.append("")
    bits = []
    if dockerfile: bits.append(f"**Source:** `{dockerfile}`")
    if image:      bits.append(f"**Image:** `{image}`")
    bits.append(f"**Total findings:** {score['total_findings']}")
    lines.append("  ·  ".join(bits))
    lines.append("")

    # Build-failure banner — if the build step recorded a failure, show
    # it prominently before the category breakdown. The categorization
    # already routed it to critical_misconfig for scoring purposes, but
    # a banner is much clearer than burying it in the table.
    build_failures = [f for f in findings if f.tool == "build"]
    if build_failures:
        bf = build_failures[0]
        lines.append("> ## ⛔ Build failed")
        lines.append(">")
        lines.append(f"> **{bf.title}**")
        lines.append(">")
        for ml in bf.message.splitlines():
            lines.append(f"> {ml}")
        lines.append(">")
        lines.append("> Trivy and Dive did not run — the image was never produced.")
        lines.append("")

    lines.append("## Category breakdown")
    lines.append("")
    lines.append("| Category | Verdict | Findings |")
    lines.append("|---|---|---|")
    for _cid, c in score["categories"].items():
        lines.append(f"| {c['label']} | {_cat_icon(c['verdict'])} {c['verdict']} | {c['count']} |")
    lines.append("")

    if findings:
        lines.append("## Findings by tool")
        lines.append("")
        by_tool: dict[str, list[Finding]] = {}
        for f in findings:
            by_tool.setdefault(f.tool, []).append(f)
        for tool, items in sorted(by_tool.items()):
            items.sort(key=lambda x: (_sev_rank(x.severity), x.line or 0))
            lines.append(f"### {tool} — {len(items)} finding(s)")
            lines.append("")
            for f in items:
                loc = f"L{f.line}" if f.line else "—"
                lines.append(f"- **[{f.severity.upper()}]** `{f.rule}` @ {loc}: {f.title}")
            lines.append("")

    return "\n".join(lines)


def _sev_rank(s: str) -> int:
    order = {"critical": 0, "high": 1, "warning": 2, "medium": 3, "low": 4, "info": 5}
    return order.get((s or "").lower(), 9)


# ── 2. Workflow annotations ────────────────────────────────────────────

def emit_annotations(findings: list[Finding]) -> None:
    """
    Emit `::warning file=...,line=...::msg` lines for HIGH/CRITICAL.
    GitHub caps annotations at ~10 per run, so we only escalate the
    severe ones — MEDIUM/LOW go via PR review comments instead.
    """
    severe = [f for f in findings if (f.severity or "").lower() in _HIGH_LEVELS]
    severe.sort(key=lambda x: _sev_rank(x.severity))
    for f in severe[:10]:
        loc = f"file={f.file}"
        if f.line is not None:
            loc += f",line={f.line}"
        # GitHub command escaping
        msg = f"[{f.rule}] {f.title}"
        msg = (msg.replace("%", "%25").replace("\r", "%0D")
                  .replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C"))
        level = "error" if (f.severity or "").lower() == "critical" else "warning"
        print(f"::{level} {loc}::{msg}", file=sys.stdout)


# ── 3. PR review comments ──────────────────────────────────────────────

def emit_pr_comments(findings: list[Finding], *,
                     repo: str | None,
                     pr_number: int | None,
                     token: str | None) -> int:
    """
    Post inline PR review comments for MEDIUM/LOW findings that have a
    line number. Returns the number of comments successfully posted.
    """
    if not (repo and pr_number and token):
        print("warning: PR comments skipped — missing repo/pr/token", file=sys.stderr)
        return 0

    eligible = [
        f for f in findings
        if (f.severity or "").lower() in _INLINE_LEVELS and f.line is not None
    ]
    if not eligible:
        return 0

    sha = _gh_get_pr_head_sha(repo, pr_number, token)
    if not sha:
        return 0

    posted = 0
    for f in eligible:
        body = (
            f"**[{f.severity.upper()}]** `{f.rule}` — {f.title}\n\n"
            f"{f.message}\n\n"
            f"<sub>To silence this finding, add a comment above the line: "
            f"`# dhh:ignore={f.rule} reason=\"...\"`</sub>"
        )
        if _gh_post_pr_review_comment(
            repo=repo, pr_number=pr_number, token=token,
            commit_sha=sha, path=f.file, line=f.line, body=body,
        ):
            posted += 1
    return posted


# ── GitHub REST helpers ────────────────────────────────────────────────

def _gh_request(method: str, url: str, token: str,
                body: dict | None = None) -> tuple[int, dict | None]:
    """Single-shot GitHub REST call. Returns (status, parsed-json|None)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = resp.read().decode()
            return resp.status, (json.loads(payload) if payload else None)
    except urllib.error.HTTPError as e:
        print(f"warning: github {method} {url} -> {e.code}: {e.read()[:200]!r}",
              file=sys.stderr)
        return e.code, None
    except Exception as e:
        print(f"warning: github {method} {url} -> {e!r}", file=sys.stderr)
        return 0, None


def _gh_get_pr_head_sha(repo: str, pr_number: int, token: str) -> str | None:
    status, data = _gh_request(
        "GET", f"https://api.github.com/repos/{repo}/pulls/{pr_number}", token,
    )
    if status == 200 and data:
        return (data.get("head") or {}).get("sha")
    return None


def _gh_post_pr_review_comment(*, repo: str, pr_number: int, token: str,
                               commit_sha: str, path: str, line: int,
                               body: str) -> bool:
    status, _ = _gh_request(
        "POST",
        f"https://api.github.com/repos/{repo}/pulls/{pr_number}/comments",
        token,
        body={
            "body": body,
            "commit_id": commit_sha,
            "path": path,
            "line": line,
            "side": "RIGHT",
        },
    )
    return status in (200, 201)
