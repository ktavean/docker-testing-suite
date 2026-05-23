# licenta-cicd

Container hardening checks for CI/CD pipelines. Sister CLI to the
`licenta` web app — same analysis core, different deployment model:

| | Web app | This CLI |
|---|---|---|
| Where it runs | Local browser + Podman container | GitHub Actions runner |
| When it runs | Authoring time (Dockerfile source) | Post-build (built image) |
| Trigger | User uploads file | `push` / `pull_request` |
| CVE source | OSV → NVD against parsed packages | Trivy against the real image |
| Output | Live SSE console + report | Job summary + annotations + PR comments |

The web app catches authoring-time mistakes early (interactive, fast,
no build). This CLI catches things only a built image can reveal:
real resolved package versions, actual filesystem, layer efficiency.

## Install (dev)

```bash
pip install -e .
licenta-cicd --help
```

External tools the workflow needs on PATH: `hadolint`, `trivy`, `dive`,
`docker buildx`. The example workflow installs them.

## CLI surface

```
licenta-cicd scan hadolint <dockerfile> --out FILE
licenta-cicd scan entropy  <dockerfile> --out FILE
licenta-cicd scan cis      <dockerfile> --out FILE
licenta-cicd scan trivy    --image IMG  [--dockerfile FILE] --out FILE
licenta-cicd scan dive     --image IMG  --out FILE
licenta-cicd record-build  --exit-code N --log FILE --out FILE
licenta-cicd report        --in DIR --summary FILE [--annotations] [--pr-comments]
licenta-cicd remediate     <dockerfile> --out FILE [--apply-tiers HIGH,MEDIUM,LOW] [--summary FILE]
licenta-cicd policy        --in DIR [--fail-on {WARNING,POLICY_REJECTED}]
```

Each `scan` writes JSON findings to `--out`. `record-build` writes a
synthetic finding when `docker build` exits non-zero (the workflow's
build step captures stdout/stderr so the actual error reason is
embedded in the report). `report` reads every `*.json` in `--in` and
produces the markdown summary + (optionally) GitHub annotations and
inline PR review comments. `remediate` applies confidence-tiered fixes
(HIGH by default) to a copy of the Dockerfile; the workflow then opens
a PR with the diff via `peter-evans/create-pull-request`. `policy`
reads the findings dir and exits non-zero when the verdict trips the
threshold.

## Workflow

See `examples/workflow.yml`. Drop it in your repo at
`.github/workflows/dhh-scan.yml` and replace `YOUR-USER/licenta-cicd`
with the actual install path.

## Inline opt-out (CIS + ENTROPY)

Some findings are intentional and shouldn't gate. Suppress them with
an inline marker on or above the offending line:

```dockerfile
# dhh:ignore=CIS-4.3 reason="curl is required by HEALTHCHECK"
RUN apt-get install -y curl=8.5.0-2ubuntu10.6
```

Only CIS and ENTROPY findings respect this marker — Hadolint and
Trivy have their own ignore mechanisms (`# hadolint ignore=...`,
`.trivyignore`). The `reason="..."` field is by convention required
in the git-tracked source as an audit trail.

## Report surfaces

| Surface | What lands there | When |
|---|---|---|
| Markdown summary (`$GITHUB_STEP_SUMMARY`) | Full report — verdict, category breakdown, all findings | Every run |
| Workflow annotations (`::error::` / `::warning::`) | HIGH/CRITICAL only, capped at 10 by GitHub | Every run |
| PR review comments (inline) | MEDIUM/LOW with line numbers | `pull_request` triggers only |
| Artifact (`actions/upload-artifact`) | JSON findings | Every run, 90-day retention |
