"""
Shannon-entropy secret backstop.

Trivy's image-level secret scanner catches known-format credentials
(AWS keys, GitHub PATs, Stripe keys, etc.) via regex. This scanner
exists for the gap Trivy doesn't cover: high-entropy random tokens
with no recognisable prefix, typically stuffed into ENV/ARG.

The 4.5 bits/char threshold matches gitleaks' tuning — empirically
separates English text (~3 bits/char) from random base64-ish tokens
(~5 bits/char) without flagging version strings or paths.
"""
import math
import re
from collections import Counter
from pathlib import Path

from ..models import Finding


_ENTROPY_THRESHOLD = 4.5
_MIN_LENGTH = 20

# Genuinely high-entropy strings that are NOT secrets — image digests,
# git SHAs, URLs, file paths with random-looking basenames.
_EXCLUDE = re.compile(
    r"(?:sha\d+:|@sha256:|^https?://|/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|"
    r"\.(?:jpg|jpeg|png|gif|svg|tar|tgz|zip|gz|bz2)$)",
    re.IGNORECASE,
)

_KV_ASSIGN = re.compile(r"\b([A-Z_][A-Z0-9_]*)\s*=\s*(\S+)")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan(dockerfile: Path) -> list[Finding]:
    if not dockerfile.exists():
        raise FileNotFoundError(dockerfile)

    findings: list[Finding] = []
    for ln_no, raw in enumerate(dockerfile.read_text().splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Looks at any KEY=VALUE in ENV/ARG/anywhere — we want broad
        # coverage, not just ENV.
        for m in _KV_ASSIGN.finditer(line):
            key, raw_value = m.group(1), m.group(2)
            value = raw_value.strip("'\"")
            if len(value) < _MIN_LENGTH:
                continue
            if _EXCLUDE.search(value):
                continue
            entropy = _shannon(value)
            if entropy < _ENTROPY_THRESHOLD:
                continue
            findings.append(Finding(
                rule="ENTROPY-1",
                tool="entropy",
                severity="high",
                file=str(dockerfile),
                line=ln_no,
                title=f"High-entropy value in {key} (~{entropy:.1f} bits/char)",
                message=(
                    f"The value assigned to {key} has Shannon entropy "
                    f"{entropy:.2f} bits/char (threshold {_ENTROPY_THRESHOLD}), "
                    f"suggesting it may be a random credential or token. "
                    f"If this is an intentional non-secret, suppress it "
                    f"with `# dhh:ignore=ENTROPY-1 reason=\"...\"` above the line."
                ),
            ))
    return findings
