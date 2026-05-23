"""
Canonical Finding shape.

Every scanner adapter in licenta_cicd.scanners.* converts its native
output (hadolint JSON, trivy JSON, etc.) into Finding objects, so the
downstream policy + report layers see a single uniform type.
"""
from dataclasses import dataclass, asdict
from typing import Any


@dataclass
class Finding:
    rule: str              # "DL3008" | "CIS-4.11" | "CVE-2026-0861" | "ENTROPY-1" | ...
    tool: str              # "hadolint" | "cis" | "entropy" | "trivy" | "dive"
    severity: str          # "critical" | "high" | "medium" | "low" | "info" | "warning"
    file: str              # path relative to repo root (or image ref for trivy/dive)
    line: int | None       # 1-indexed source line; None if not line-specific
    title: str             # short headline (one line)
    message: str           # full description
    confidence: str = "HIGH"   # remediation confidence: HIGH | MEDIUM | LOW

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(**d)
