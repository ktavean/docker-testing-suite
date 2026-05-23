"""
Scoring policy.

Adapted from the web app's services/scoring.py. Same six-category model
(secrets, critical_misconfig, cve_base_image, cve_packages,
best_practices, code_quality) and same non-gating rule — CVE findings
warn but don't gate.

In CI mode, all Trivy CVE findings land in `cve_base_image` because
Trivy on the built image scans the image as a whole; the web app's
separate OSV/NVD path that populated `cve_packages` from the Dockerfile
text is not used here.
"""
from .models import Finding


# Categories whose findings — including CRITICAL ones — must NOT by
# themselves force POLICY_REJECTED. A critical CVE is real, but it's
# often not the author's fault (the base maintainer hasn't shipped a
# patch yet), and gating on it makes the verdict flip day to day as the
# CVE feed updates. The gate is reserved for things the author controls:
# hardcoded secrets and escape-vector misconfiguration.
_NON_GATING_CATEGORIES = frozenset({"cve_base_image", "cve_packages"})

# Container-escape vectors. These force critical severity for scoring
# regardless of how the advisor stamped them — same logic as the web
# app, so curl|bash (which CIS-4.11 emits as "high") still gates.
_CRITICAL_CIS_RULES = ("CIS-4.11", "CIS-5.4", "CIS-5.5", "CIS-5.32")

_WARNING_LEVELS = frozenset({"high", "medium", "warning", "error"})

_CATEGORIES = (
    ("secrets",            "Secrets",              "Hardcoded credentials in image content"),
    ("critical_misconfig", "Critical Misconfig",   "Container-escape vectors and dangerous patterns"),
    ("cve_base_image",     "CVEs — Base Image",    "Critical/high CVEs in the built image"),
    ("cve_packages",       "CVEs — Packages",      "Critical/high CVEs in packages declared in the Dockerfile (unused in CI mode)"),
    ("best_practices",     "Best Practices",       "Linter, CIS Chapter 4 and Dive recommendations"),
    ("code_quality",       "Code Quality",         "Style and informational findings"),
)


def _categorize(f: Finding) -> str | None:
    """Map a finding to a category id."""
    tool = f.tool
    severity = (f.severity or "info").lower()
    rule = f.rule or ""

    if tool == "entropy":
        return "secrets"
    if tool == "build":
        # Build failure is critical infrastructure — treat it the same
        # way as an escape-vector misconfig: gating, can't ship.
        return "critical_misconfig"
    if tool == "compose":
        # Compose findings are CIS Chapter 5 — all critical-misconfig
        # category. Severity (critical/high/medium/low) is preserved
        # from the advisor; gating happens via the severity, not the
        # category itself.
        return "critical_misconfig"
    if tool == "trivy" and rule.startswith("CVE-"):
        return "cve_base_image"
    if tool == "trivy" and rule.startswith("trivy-secret"):
        return "secrets"
    if tool == "trivy":                       # trivy config (misconfig)
        return "best_practices"
    if tool == "cis":
        if severity == "critical" or any(r in rule for r in _CRITICAL_CIS_RULES):
            return "critical_misconfig"
        return "best_practices"
    if tool == "hadolint":
        return "code_quality" if severity == "info" else "best_practices"
    if tool == "dive":
        return "best_practices"
    return "code_quality"


def _verdict_from_levels(levels) -> str:
    sevs = {s.lower() for s in levels}
    if not sevs:               return "PASS"
    if "critical" in sevs:     return "CRITICAL"
    if sevs & _WARNING_LEVELS: return "WARNING"
    return "INFO"


def compute_score(findings: list[Finding]) -> dict:
    """
    Return {verdict, total_findings, categories}.

    Overall verdict is worst-of per category, with one exception: a
    critical finding in a non-gating category demotes to WARNING for
    the *overall* gate, even though that category's own verdict in the
    breakdown still reports CRITICAL.
    """
    tally = {cid: {"count": 0, "severities": {}} for cid, _, _ in _CATEGORIES}
    total = 0

    for f in findings:
        cat = _categorize(f)
        if cat is None:
            continue
        level = (f.severity or "info").lower()
        # CIS escape-vector rules gate regardless of severity stamped
        # by the advisor.
        if f.tool == "cis" and any(r in (f.rule or "") for r in _CRITICAL_CIS_RULES):
            level = "critical"
        tally[cat]["count"] += 1
        tally[cat]["severities"][level] = tally[cat]["severities"].get(level, 0) + 1
        total += 1

    categories_out = {
        cid: {
            "label":       label,
            "description": desc,
            "count":       tally[cid]["count"],
            "severities":  tally[cid]["severities"],
            "verdict":     _verdict_from_levels(tally[cid]["severities"].keys()),
        }
        for cid, label, desc in _CATEGORIES
    }

    gating = set()
    for cid, c in categories_out.items():
        v = c["verdict"]
        if v == "CRITICAL" and cid in _NON_GATING_CATEGORIES:
            v = "WARNING"
        gating.add(v)
    if   "CRITICAL" in gating: overall = "POLICY_REJECTED"
    elif "WARNING"  in gating: overall = "WARNING"
    else:                      overall = "APPROVED"

    return {"verdict": overall, "total_findings": total, "categories": categories_out}
