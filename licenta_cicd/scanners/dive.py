"""
Dive scanner — layer-efficiency analysis of the built image.

Same threshold-based classification as the web app's dive_scanner.py:
size warning >1 GB, efficiency critical <85% / warning <95%, wasted
critical >200 MB / warning >50 MB. Kept identical so the web app and
CI tool produce comparable Dive numbers on the same image.
"""
import json
import os
import subprocess
import tempfile

from ..models import Finding


# Keep in sync with the web app's dive_scanner.py thresholds.
SIZE_WARN_BYTES   = 1024 * 1024 * 1024
EFFICIENCY_WARN   = 0.95
EFFICIENCY_CRIT   = 0.85
WASTED_WARN_BYTES = 50  * 1024 * 1024
WASTED_CRIT_BYTES = 200 * 1024 * 1024

_DIVE_TIMEOUT = 240


def _human(n: float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


def _classify_size(total_bytes: int) -> str:
    return "warning" if total_bytes > SIZE_WARN_BYTES else "info"


def _classify_efficiency(eff: float) -> str:
    if eff < EFFICIENCY_CRIT: return "critical"
    if eff < EFFICIENCY_WARN: return "warning"
    return "info"


def _classify_wasted(wasted_bytes: int) -> str:
    if wasted_bytes > WASTED_CRIT_BYTES: return "critical"
    if wasted_bytes > WASTED_WARN_BYTES: return "warning"
    return "info"


def scan(image: str) -> list[Finding]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_path = tf.name
    try:
        try:
            # Dive returns non-zero when its built-in CI thresholds
            # trip; we ignore that and read the JSON output regardless.
            subprocess.run(
                ["dive", "--ci", "--json", out_path, image],
                capture_output=True, timeout=_DIVE_TIMEOUT,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("dive binary not found on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("dive timed out") from exc

        if not os.path.exists(out_path):
            raise RuntimeError("dive produced no JSON output")

        try:
            data = json.loads(open(out_path).read())
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"dive JSON parse failed: {exc}") from exc
    finally:
        try: os.unlink(out_path)
        except OSError: pass

    img = data.get("image") or {}
    total  = int(img.get("sizeBytes") or 0)
    wasted = int(img.get("inefficientBytes") or 0)
    # Dive's schema has drifted across versions — check both names.
    eff    = float(img.get("efficiencyScore", img.get("efficiency", 1.0)) or 1.0)
    n_layers = len(data.get("layer") or [])
    wasted_pct = (wasted / total) if total else 0.0

    findings: list[Finding] = [
        Finding(
            rule="DIVE-SIZE",
            tool="dive",
            severity=_classify_size(total),
            file=image, line=None,
            title=f"Image size: {_human(total)} ({n_layers} layer{'s' if n_layers != 1 else ''})",
            message=f"Total image size {_human(total)} across {n_layers} layer(s). "
                    f"Warning threshold: {_human(SIZE_WARN_BYTES)}.",
        ),
        Finding(
            rule="DIVE-EFFICIENCY",
            tool="dive",
            severity=_classify_efficiency(eff),
            file=image, line=None,
            title=f"Layer efficiency: {eff * 100:.1f}%",
            message=(
                f"Layer efficiency {eff * 100:.1f}%. "
                f"Warning <{EFFICIENCY_WARN * 100:.0f}%, critical <{EFFICIENCY_CRIT * 100:.0f}%. "
                f"Low efficiency typically means files added in one layer are deleted in a "
                f"later layer — they still take space in the earlier layer."
            ),
        ),
        Finding(
            rule="DIVE-WASTED",
            tool="dive",
            severity=_classify_wasted(wasted),
            file=image, line=None,
            title=f"Wasted space: {_human(wasted)} ({wasted_pct * 100:.1f}% of image)",
            message=(
                f"{_human(wasted)} of duplicated or replaced bytes across layers. "
                f"Warning >{_human(WASTED_WARN_BYTES)}, critical >{_human(WASTED_CRIT_BYTES)}."
            ),
        ),
    ]
    return findings
