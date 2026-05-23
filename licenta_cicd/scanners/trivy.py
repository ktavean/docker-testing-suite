"""
Trivy scanner.

Runs `trivy image` against the built image (vuln + secret scanners)
and, if a Dockerfile path is given, `trivy config` against the
Dockerfile source (misconfig). In CI mode Trivy is the sole CVE source
— OSV/NVD were dropped because Trivy on a built image reads the actual
installed package DB and uses the same upstream feeds anyway.

Limitations on output:
  - Trivy CVE findings are image-level; there's no source line to map
    them to. They land in the job summary but cannot become inline PR
    review comments.
  - `trivy config` findings DO have line numbers (from CauseMetadata)
    and ARE eligible for inline comments.
"""
import json
import subprocess
from pathlib import Path

from ..models import Finding


# Trivy image-scan timeout — generous because the first run downloads
# the vuln DB (~30s) on a cold cache. With actions/cache it's seconds.
_TRIVY_IMAGE_TIMEOUT = 300
_TRIVY_CONFIG_TIMEOUT = 60


def scan(image: str, *, dockerfile: Path | None = None) -> list[Finding]:
    findings = _trivy_image(image)
    if dockerfile and dockerfile.exists():
        findings.extend(_trivy_config(dockerfile))
    return findings


# ── trivy image (vuln + secret) ────────────────────────────────────────

def _trivy_image(image: str) -> list[Finding]:
    try:
        result = subprocess.run(
            ["trivy", "image",
             "--scanners", "vuln,secret",
             "--severity", "HIGH,CRITICAL",
             "--format", "json",
             "--quiet",
             image],
            capture_output=True, text=True, timeout=_TRIVY_IMAGE_TIMEOUT,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("trivy binary not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("trivy image timed out") from exc

    # Trivy exits non-zero when policy-relevant findings exist if
    # --exit-code is set; we don't set it, so non-zero IS a real error.
    if result.returncode != 0:
        raise RuntimeError(
            f"trivy image failed (rc={result.returncode}): {result.stderr.strip()[:400]}"
        )

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"trivy image JSON parse failed: {exc}") from exc

    findings: list[Finding] = []
    for tgt in data.get("Results") or []:
        target = tgt.get("Target", image)
        for v in tgt.get("Vulnerabilities") or []:
            findings.append(Finding(
                rule=v.get("VulnerabilityID", "CVE-?"),
                tool="trivy",
                severity=(v.get("Severity") or "unknown").lower(),
                file=target,
                line=None,
                title=f"{v.get('VulnerabilityID','?')} in {v.get('PkgName','?')}",
                message=(
                    f"{v.get('Title') or (v.get('Description','') or '')[:300]}\n"
                    f"Installed: {v.get('InstalledVersion','?')}  ·  "
                    f"Fixed in: {v.get('FixedVersion') or '—'}"
                ),
            ))
        for s in tgt.get("Secrets") or []:
            findings.append(Finding(
                rule=f"trivy-secret/{s.get('RuleID','?')}",
                tool="trivy",
                severity=(s.get("Severity") or "high").lower(),
                file=target,
                line=s.get("StartLine"),
                title=s.get("Title") or "Secret detected",
                message=(s.get("Match") or "")[:300],
            ))
    return findings


# ── trivy config (misconfig) ───────────────────────────────────────────

def _trivy_config(dockerfile: Path) -> list[Finding]:
    try:
        result = subprocess.run(
            ["trivy", "config",
             "--format", "json",
             "--severity", "MEDIUM,HIGH,CRITICAL",
             "--quiet",
             str(dockerfile)],
            capture_output=True, text=True, timeout=_TRIVY_CONFIG_TIMEOUT,
        )
    except FileNotFoundError:
        return []
    except subprocess.TimeoutExpired:
        return []

    if result.returncode != 0:
        return []

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return []

    findings: list[Finding] = []
    for tgt in data.get("Results") or []:
        for m in tgt.get("Misconfigurations") or []:
            cm = m.get("CauseMetadata") or {}
            findings.append(Finding(
                rule=m.get("ID", "?"),
                tool="trivy",
                severity=(m.get("Severity") or "medium").lower(),
                file=str(dockerfile),
                line=cm.get("StartLine"),
                title=m.get("Title", "?"),
                message=(m.get("Description", "") or "")[:400],
            ))
    return findings
