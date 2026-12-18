# Reference

For the overview and maintainer workflow, see [README.md](README.md).

---

## Repository layout

```text
sbn-psi/.github/
├── README.md                              # Overview and day-to-day maintainer guide
├── REFERENCE.md                           # This file
├── default.json                           # Renovate Tier 1 preset (weekly)
├── monthly.json                           # Renovate Tier 2 preset (monthly)
├── dashboard-only.json                    # Renovate Tier 3 preset (quiet)
├── renovate.json5                         # Renovate config for this repository's pinned Actions
├── .github/
│   ├── workflows/security.yml             # Reusable GitHub Actions security workflow
│   └── actions/trivy-scan/
│       ├── action.yml                     # Composite action wrapping official trivy-action
│       └── evaluate.py                    # Report parser, job summary writer, and gate logic
└── examples/
    ├── renovate.json5                     # Annotated starter config for individual repos
    ├── ci.yml                             # Security-only starter (no tests yet, or alongside existing CI)
    ├── ci-node.yml                        # Starter for Node / TypeScript (npm) repos
    ├── ci-python-uv.yml                   # Starter for Python (uv + pyproject.toml) repos
    ├── ci-python-pip.yml                  # Starter for Python (requirements.txt) repos
    └── .trivyignore.yaml                  # Starter exception file (optional per repo)
```

This repository is public because GitHub does not let public repos call reusable workflows from a private repo. Keep private hostnames, internal repo lists, secrets, and actual vulnerability findings out of this repo.

---

## Renovate presets and why each default is set

Every repo's `renovate.json5` points at one of three presets in this repo. We use `.json5` in individual repos so we can include `//` comments right next to the config. The preset files here stay strict `.json` so Renovate resolves them reliably.

### `default.json` (Tier 1 — weekly)

| Setting | Value | Plain-English reason |
|---|---|---|
| `extends` | `config:recommended`, `helpers:pinGitHubActionDigests` | Turns on Renovate's standard discovery (npm, Python, Java, Dockerfiles, Compose, GitHub Actions) and pins GitHub Actions to exact commit hashes instead of movable tags like `@v1`, which protects against tag-hijack supply-chain attacks. |
| `timezone` | `America/Phoenix` | Tucson time (UTC-7 year-round, no daylight saving shifts). |
| `schedule` | `before 7am on monday` | Routine updates arrive once a week so Monday morning is a predictable review window instead of a constant drip of notifications. |
| `minimumReleaseAge` | `7 days` | Waits one week after a package or image is published before proposing it. Gives maintainers time to pull broken or compromised day-1 releases. |
| `osvVulnerabilityAlerts` | `true` | Checks dependencies against the open OSV database in addition to GitHub's advisory feed. |
| `vulnerabilityAlerts` | `schedule: ["at any time"]`, `minimumReleaseAge: null`, `dependencyDashboardApproval: false` | Known security fixes skip the Monday schedule, skip the 7-day wait, and bypass the Dependency Dashboard so they open immediately with the `security` label. |
| `prConcurrentLimit` | `3` | Caps routine open PRs at 3 per repo so a quiet project does not accumulate a wall of bot PRs. Immediate security PRs can exceed this cap. |
| `packageRules` (non-major) | Groups `minor`, `patch`, `pin`, `pinDigest`, `digest` into `all non-major dependencies` | Combines routine bumps into a single reviewable PR. |
| `packageRules` (major) | `dependencyDashboardApproval: true` | Holds breaking major upgrades on the Dependency Dashboard issue until a human checks the box. |
| `dependencyDashboardHeader` & `prBodyNotes` | Plain-English pointers back to this repo | Gives anyone seeing a Renovate PR or dashboard issue immediate context without hunting for docs. |

### `monthly.json` (Tier 2 — monthly)

Extends `default.json` and changes `schedule` to `before 7am on the first day of the month`. Everything else (grouping, 7-day wait, majors on the dashboard, immediate CVEs) stays identical.

### `dashboard-only.json` (Tier 3 — quiet)

Extends `default.json` and sets `dependencyDashboardApproval: true` globally. No routine PRs open on their own; updates sit as checkboxes in the Dependency Dashboard issue. Security fixes still override this and open immediately.

### Common per-repo overrides in `renovate.json5`

- **Enable Renovate on a fork:** Renovate skips forked repos by default. Add `"forkProcessing": "enabled"` to that fork's `renovate.json5` and turn on **Actions** (including scheduled workflows) and **Issues** in GitHub Settings.
- **Hold back a specific package or database series:** Add a `packageRules` block. For example, to keep MongoDB minor bumps on the Dependency Dashboard while still getting patch updates:
  ```json5
  "packageRules": [
    {
      "description": "Hold MongoDB minor series updates for planned migration.",
      "matchDatasources": ["docker"],
      "matchPackageNames": ["mongo"],
      "matchUpdateTypes": ["minor"],
      "dependencyDashboardApproval": true,
    },
  ]
  ```
- **Pause a single broken package:** Set `"enabled": false` in a `packageRules` entry matching that package name (see [`examples/renovate.json5`](examples/renovate.json5)).

### Transitioning away from Dependabot

- Keep **Dependabot alerts** enabled in GitHub repo settings. Renovate reads those alerts directly to trigger immediate security PRs.
- Once you confirm Renovate is running cleanly on a repo, turn off **Dependabot security updates** (PR creation) in repo settings and delete any `.github/dependabot.yml` that is no longer needed, so both bots do not open duplicate PRs.

---

## Shared Security workflow (`.github/workflows/security.yml`)

Caller repos reference it at a tag (`uses: sbn-psi/.github/.github/workflows/security.yml@v1`) and grant `contents: read` and `issues: write`.

### Triggers (set in each caller's `ci.yml`)

- `pull_request` — runs on every PR before merge.
- `push` to `main` or `master` — verifies the default branch after merge.
- `schedule: "0 14 * * 1"` — runs Mondays at 7:00 AM Tucson time to catch newly published CVEs even when no code changed.
- `workflow_dispatch` — lets anyone with write access trigger a manual run from the Actions tab.

### Inputs

All inputs are optional. Most repos need none of them.

| Input | Type | Default | When to set it |
|---|---|---|---|
| `fail-on-vuln` | boolean | `true` | Set `false` while working down an existing vulnerability backlog. Findings still appear in the job summary and open the Monday issue, but PRs are not marked red for CVEs. Leaked secrets and build/scan errors always fail. |
| `scan-images` | boolean | `true` | Set `false` if a repo has a stray Dockerfile or Compose file you do not want built or scanned. |
| `build` | string | `""` | Custom build command when a Dockerfile lives outside the repo root or needs a build script (for example, Maven + Docker). Must be paired with `built-images`. |
| `built-images` | JSON string | `""` | JSON array of local image names produced by `build` (for example, `'["app:ci"]'`). Must be paired with `build`. |

### What runs in each job

1. **`repo` (Dependencies and secrets):**
   - Walks the entire repository recursively (not just the root) to scan lockfiles and pinned manifests for fixable `HIGH` and `CRITICAL` vulnerabilities.
   - Scans repository files for leaked secrets at **all** severities (not filtered by `HIGH`/`CRITICAL`).
   - Checks every `requirements*.txt` file and prints a non-blocking GitHub Actions warning for unpinned entries (such as `requests>=2` or `requests; python_version == "3.11"`) and wildcard pins (`django==5.*`). Exact pins (`==1.2.3`) and direct URL pins (`@`) pass quietly.
2. **`discover` (Image discovery):**
   - Runs whenever `scan-images` is `true`. Passing both `build` and `built-images` skips automatic detection inside this job; setting `scan-images: false` skips the job. Otherwise it searches for `compose.yml`, `compose.yaml`, `docker-compose.yml`, and `docker-compose.yaml`, runs `docker compose config --format json`, and collects each build service.
   - If `docker compose config` fails (for example, because a required `.env` file is missing), the job fails loudly instead of silently skipping images.
   - Also discovers a root `Dockerfile` unless a Compose service already builds it (an inline `dockerfile_inline` does not hide a root `Dockerfile`).
   - Prints a GitHub Actions `notice` if other nested `Dockerfile*` files exist outside Compose/root, so legacy or test Dockerfiles are visible without being blindly built.
3. **`built-image` (Build and scan our images):**
   - Runs one matrix job per discovered or custom image target. Discovered Compose targets build only their own service (`docker compose -f <file> build <service>`), using argument arrays rather than shell string concatenation.
   - Checks `docker image inspect` before scanning so Trivy never silently pulls an unrelated remote image if a local tag is missing.
   - Scans each built image for fixable `HIGH`/`CRITICAL` vulnerabilities and for secrets at all severities.
   - Pre-built third-party images (such as `mongo` or `postgres`) are kept up to date by Renovate directly rather than scanned here, avoiding noisy alerts on bundled vendor helper tools we cannot patch.
4. **`weekly-issue` (Monday team notification):**
   - Runs only on `schedule` events and is the only job granted `issues: write`.
   - Opens or comments on a single issue titled **`Security scan is failing`** (matched by exact title and GitHub Actions bot author) if any security job failed or if a report-only (`fail-on-vuln: false`) scan reported actionable findings.
   - Closes the issue automatically once a scheduled run passes with no actionable findings. Cancelled runs never close or modify the issue.
   - Covers the shared Security workflow only, not a repo's separate `test` job.

### How `trivy-action` errors vs. findings are separated

Inside [`.github/actions/trivy-scan/`](.github/actions/trivy-scan), `aquasecurity/trivy-action` (pinned by commit SHA) runs with `exit-code: "0"` and writes JSON to a temporary file:
- If Trivy itself crashes, times out, or cannot pull an image, the step fails immediately and a fallback step writes a **"scan error — do not add an exception"** message to the job summary.
- When Trivy finishes normally, `evaluate.py` validates the JSON report envelope and writes a Markdown table to the job summary. In `gate` mode, fixable `HIGH`/`CRITICAL` vulnerabilities exit with code `2`. Report mode returns `0` for vulnerabilities. Secrets and invalid reports fail with code `1` in either mode.

### Temporary exceptions (`.trivyignore.yaml`)

You only need `.trivyignore.yaml` if a repo has a finding you cannot fix immediately. Put it at the repo root using Trivy's YAML format (see [`examples/.trivyignore.yaml`](examples/.trivyignore.yaml)):

```yaml
vulnerabilities:
  - id: CVE-2026-12345
    statement: Short reason this cannot be fixed yet and why the risk is acceptable.
    expired_at: 2027-03-01
```

Keep `expired_at` at most 90 days out so exceptions get re-checked instead of forgotten. When `.trivyignore.yaml` is absent, the shared action automatically supplies an empty temporary ignore file.
