"""
licenta-cicd CLI.

Subcommands:
  scan hadolint <dockerfile>   --out FILE
  scan entropy  <dockerfile>   --out FILE
  scan cis      <dockerfile>   --out FILE
  scan trivy    --image IMG    [--dockerfile FILE]   --out FILE
  scan dive     --image IMG                          --out FILE
  report        --in DIR       --summary FILE [--annotations] [--pr-comments]
  policy        --in DIR       [--fail-on {WARNING,POLICY_REJECTED}]

Each scanner writes its findings as JSON to --out. `report` reads all
JSON from --in and produces the markdown summary + optional annotations
+ optional PR review comments. `policy` reads --in, computes the
verdict, and exits non-zero if it meets the --fail-on threshold.
"""
import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .ignore import filter_ignored
from .models import Finding
from .policy import compute_score
from .report import emit_annotations, emit_pr_comments, render_summary


# ── I/O helpers ────────────────────────────────────────────────────────

def _write_findings(out_path: Path, findings: list[Finding]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps([f.to_dict() for f in findings], indent=2))


def _read_findings(in_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    for jf in sorted(in_dir.glob("*.json")):
        for d in json.loads(jf.read_text() or "[]"):
            findings.append(Finding.from_dict(d))
    return findings


# ── Lazy imports — keep cli.py importable without scanner deps ─────────

def _hadolint(): from .scanners import hadolint; return hadolint
def _entropy():  from .scanners import entropy;  return entropy
def _cis():      from .scanners import cis;      return cis
def _compose():  from .scanners import compose;  return compose
def _trivy():    from .scanners import trivy;    return trivy
def _dive():     from .scanners import dive;     return dive


# ── scan subcommands ───────────────────────────────────────────────────

def cmd_scan_hadolint(args) -> int:
    df = Path(args.dockerfile)
    findings = _hadolint().scan(df)
    findings = filter_ignored(findings, df)
    _write_findings(Path(args.out), findings)
    print(f"hadolint: {len(findings)} finding(s) → {args.out}")
    return 0


def cmd_scan_entropy(args) -> int:
    df = Path(args.dockerfile)
    findings = _entropy().scan(df)
    findings = filter_ignored(findings, df)
    _write_findings(Path(args.out), findings)
    print(f"entropy: {len(findings)} finding(s) → {args.out}")
    return 0


def cmd_scan_cis(args) -> int:
    df = Path(args.dockerfile)
    findings = _cis().scan(df)
    findings = filter_ignored(findings, df)
    _write_findings(Path(args.out), findings)
    print(f"cis: {len(findings)} finding(s) → {args.out}")
    return 0


def cmd_scan_compose(args) -> int:
    cf = Path(args.compose)
    findings = _compose().scan(cf)
    _write_findings(Path(args.out), findings)
    print(f"compose: {len(findings)} finding(s) → {args.out}")
    return 0


def cmd_scan_trivy(args) -> int:
    df = Path(args.dockerfile) if args.dockerfile else None
    findings = _trivy().scan(args.image, dockerfile=df)
    _write_findings(Path(args.out), findings)
    print(f"trivy: {len(findings)} finding(s) → {args.out}")
    return 0


def cmd_scan_dive(args) -> int:
    findings = _dive().scan(args.image)
    _write_findings(Path(args.out), findings)
    print(f"dive: {len(findings)} finding(s) → {args.out}")
    return 0


# ── report subcommand ──────────────────────────────────────────────────

def cmd_report(args) -> int:
    findings = _read_findings(Path(args.in_dir))
    score = compute_score(findings)
    summary = render_summary(
        findings, score,
        dockerfile=args.dockerfile,
        image=args.image,
    )
    if args.summary:
        # GitHub job summaries are *appended* across steps if the path
        # already exists. Writing replaces; we want to append so other
        # steps' summaries aren't clobbered.
        with open(args.summary, "a") as fh:
            fh.write(summary)
            fh.write("\n")
    else:
        print(summary)
    if args.annotations:
        emit_annotations(findings)
    if args.pr_comments and os.getenv("GITHUB_EVENT_NAME") == "pull_request":
        pr_n = os.getenv("PR_NUMBER") or ""
        if pr_n.isdigit():
            posted = emit_pr_comments(
                findings,
                repo=os.getenv("GITHUB_REPOSITORY"),
                pr_number=int(pr_n),
                token=os.getenv("GITHUB_TOKEN"),
            )
            print(f"PR review comments posted: {posted}")
    return 0


# ── policy subcommand ──────────────────────────────────────────────────

def cmd_policy(args) -> int:
    findings = _read_findings(Path(args.in_dir))
    score = compute_score(findings)
    print(f"Verdict: {score['verdict']}  ·  Findings: {score['total_findings']}")
    rank = {"APPROVED": 0, "WARNING": 1, "POLICY_REJECTED": 2}
    threshold = rank[args.fail_on]
    if rank[score["verdict"]] >= threshold:
        print(f"✗ Verdict at or above threshold ({args.fail_on}) — failing.")
        return 1
    print(f"✓ Verdict below threshold ({args.fail_on}).")
    return 0


# ── record-build subcommand ───────────────────────────────────────────

def cmd_record_build(args) -> int:
    from . import buildstatus
    log = Path(args.log) if args.log else None
    findings = buildstatus.record(
        exit_code=args.exit_code,
        log_path=log,
        dockerfile=args.dockerfile,
    )
    _write_findings(Path(args.out), findings)
    if findings:
        print(f"record-build: build FAILED (exit {args.exit_code}) → {args.out}")
    else:
        print(f"record-build: build succeeded → {args.out} (empty)")
    return 0


# ── remediate subcommand ──────────────────────────────────────────────

def cmd_remediate(args) -> int:
    from .remediate import remediate, render_summary_section, _parse_tiers
    f = Path(args.file)
    out = Path(args.out)
    apply_tiers = _parse_tiers(args.apply_tiers) if args.apply_tiers else {"HIGH"}
    result = remediate(f, out, apply_tiers=apply_tiers)
    print(f"remediate ({result['kind']}): applied {len(result['applied'])} fix(es), "
          f"suggested {len(result['suggested'])} more  ·  changed={result['changed']}")
    if args.summary:
        with open(args.summary, "a") as fh:
            fh.write(render_summary_section(result))
            fh.write("\n")
    return 0


# ── argument parser ────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="licenta-cicd",
        description="Container hardening checks for CI/CD pipelines.",
    )
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    # scan
    sc = sub.add_parser("scan", help="Run a specific scanner")
    sc_sub = sc.add_subparsers(dest="scanner", required=True)

    sp = sc_sub.add_parser("hadolint", help="Hadolint linter")
    sp.add_argument("dockerfile"); sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_hadolint)

    sp = sc_sub.add_parser("entropy", help="Shannon-entropy secret backstop")
    sp.add_argument("dockerfile"); sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_entropy)

    sp = sc_sub.add_parser("cis", help="CIS Docker Benchmark Chapter 4 checks")
    sp.add_argument("dockerfile"); sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_cis)

    sp = sc_sub.add_parser("compose", help="docker-compose security checks (CIS Chapter 5)")
    sp.add_argument("compose", help="path to docker-compose YAML file")
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_compose)

    sp = sc_sub.add_parser("trivy", help="Trivy image (vuln+secret) + config")
    sp.add_argument("--image", required=True)
    sp.add_argument("--dockerfile", help="Dockerfile path for trivy config scan")
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_trivy)

    sp = sc_sub.add_parser("dive", help="Dive layer-efficiency analysis")
    sp.add_argument("--image", required=True)
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_scan_dive)

    # report
    rp = sub.add_parser("report", help="Aggregate findings and render report")
    rp.add_argument("--in", dest="in_dir", required=True,
                    help="directory of *.json files written by `scan` subcommands")
    rp.add_argument("--summary", help="path to write markdown summary "
                    "(e.g. $GITHUB_STEP_SUMMARY)")
    rp.add_argument("--annotations", action="store_true",
                    help="emit ::warning::/::error:: lines for HIGH/CRITICAL findings")
    rp.add_argument("--pr-comments", action="store_true",
                    help="post PR review comments for MEDIUM/LOW (pull_request triggers only)")
    rp.add_argument("--dockerfile", help="Dockerfile path for context in the summary")
    rp.add_argument("--image", help="image ref for context in the summary")
    rp.set_defaults(func=cmd_report)

    # policy
    pp = sub.add_parser("policy", help="Check policy and exit non-zero on failure")
    pp.add_argument("--in", dest="in_dir", required=True)
    pp.add_argument("--fail-on", default="POLICY_REJECTED",
                    choices=["WARNING", "POLICY_REJECTED"],
                    help="minimum verdict to treat as failure (default: POLICY_REJECTED)")
    pp.set_defaults(func=cmd_policy)

    # record-build
    rb = sub.add_parser("record-build",
                        help="Capture docker build status as a synthetic finding")
    rb.add_argument("--exit-code", type=int, required=True,
                    help="exit code of the `docker build` step")
    rb.add_argument("--log", help="path to the captured build log (last lines embedded on failure)")
    rb.add_argument("--out", required=True, help="JSON findings file to write")
    rb.add_argument("--dockerfile", default="Dockerfile", help="dockerfile path for the synthetic finding")
    rb.set_defaults(func=cmd_record_build)

    # remediate
    rm = sub.add_parser("remediate",
                        help="Apply confidence-tiered fixes to a Dockerfile or compose YAML")
    rm.add_argument("file", help="input Dockerfile or docker-compose YAML")
    rm.add_argument("--out", required=True,
                    help="output path for the patched file (may equal input to modify in place)")
    rm.add_argument("--apply-tiers", default="HIGH",
                    help="comma-separated tiers to auto-apply (default: HIGH; "
                         "e.g. HIGH,MEDIUM to also apply MEDIUM)")
    rm.add_argument("--summary", help="optional path to append a remediation section to "
                                       "(e.g. $GITHUB_STEP_SUMMARY)")
    rm.set_defaults(func=cmd_remediate)

    return p


def main() -> None:
    args = _build_parser().parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
