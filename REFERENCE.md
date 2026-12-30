# Reference

For the overview and maintainer workflow, see [README.md](README.md).

---

## Repository layout

```text
sbn-psi/.github/
├── README.md                              # Overview and day-to-day maintainer guide
├── REFERENCE.md                           # This file
├── default.json                           # Renovate preset: Weekly tier (the default)
├── monthly.json                           # Renovate preset: Monthly tier
├── dashboard-only.json                    # Renovate preset: Quiet tier
├── renovate.json5                         # Renovate config for this repository's own pinned Actions
├── .github/
│   ├── workflows/security.yml             # Shared security check that every project calls
│   ├── workflows/ci.yml                   # Tests for this repository
│   └── security/
│       ├── scan.py                        # Finds what to scan, runs Trivy, writes the report
│       ├── publish.py                     # Posts the report on the PR or the Dependency Dashboard
│       └── test_security.py               # Tests for the two scripts
├── workflow-templates/                    # Starter CI workflows offered under Actions → New workflow
│   ├── ci-node.yml                        # Node / TypeScript (npm)
│   ├── ci-python-uv.yml                   # Python (uv + pyproject.toml)
│   ├── ci-python-pip.yml                  # Python (requirements.txt)
│   └── ci-security-only.yml               # No tests yet
└── examples/
    ├── renovate.json5                     # Annotated starter config for individual repos
    └── .trivyignore.yaml                  # Starter file for accepted findings (optional per repo)
```

This repository is public because GitHub does not let public repos call reusable workflows from a private repo, and organization workflow templates must live here. Keep private hostnames, internal repo lists, secrets, and actual vulnerability findings out of this repo.

---

## Renovate presets and why each default is set

Every repo's `renovate.json5` points at one of three presets in this repo. We use `.json5` in individual repos so we can include `//` comments right next to the config. The preset files here stay strict `.json` so Renovate resolves them reliably.

### `default.json` (Weekly tier)

| Setting | Value | Plain-English reason |
|---|---|---|
| `extends` | `config:recommended`, `docker:pinDigests`, `helpers:pinGitHubActionDigests` | Turns on Renovate's standard discovery (npm, Python, Java, Dockerfiles, Compose, GitHub Actions). Pins images and Actions to exact digests instead of movable tags: a hijacked tag can't run unreviewed code, the security check scans exactly what runs, and a vendor's rebuilt image shows up as an update. |
| `ignorePresets` | `:ignoreModulesAndTests` | Renovate normally skips folders such as `vendor/`, `test/` and `examples/`. We check them too, so copied third-party code and test requirements aren't silently missed. |
| `timezone` | `America/Phoenix` | Tucson time (UTC-7 year-round, no daylight saving shifts). |
| `schedule` | Mondays | Routine updates arrive once a week, so Monday morning is a predictable review window instead of a constant drip of notifications. |
| `minimumReleaseAge` | `7 days` | Waits one week after a package or image is published before proposing it. Gives maintainers time to pull broken or compromised day-1 releases. |
| `minimumReleaseAgeBehaviour` | `timestamp-optional` | Some registries (GitHub's `ghcr.io`, Quay, Amazon ECR) don't publish release dates. Without this, updates to images from those registries would wait forever. |
| `osvVulnerabilityAlerts` | `true` | Checks dependencies against the open OSV database in addition to GitHub's advisory feed. |
| `vulnerabilityAlerts` | `schedule: ["at any time"]`, `minimumReleaseAge: null`, `dependencyDashboardApproval: false`, own PR | Known security fixes skip the Monday schedule, the 7-day wait, and the Dependency Dashboard, so they open immediately as their own PR with the `security` label. |
| `packageRules` (routine) | Groups `minor`, `patch`, `pin`, `pinDigest`, `digest` into `all non-major dependencies` | Updates expected to be compatible are maintenance, reviewed together in one PR. |
| Major upgrades | No rule: Renovate's default | Each major upgrade opens its own PR. A major version may not be compatible, so it is its own piece of work and doesn't hold up the routine group. Version numbers are only a hint: if a minor update breaks the group, give it its own PR with a local rule. |
| `packageRules` (Python) | New Python minor versions in their own group | A new interpreter can break things like a major upgrade does, so it gets its own PR. |
| `packageRules` (shared workflow) | Renovate leaves `sbn-psi/.github` alone | Projects call the shared check from `main`, so fixes reach every project at once. |
| `dependencyDashboard.header` & `prBodyNotes` | Plain-English pointers back to this repo | Gives anyone seeing a Renovate PR or the dashboard immediate context without hunting for docs. |

Renovate's own default limits apply to how many PRs it opens at once. Security PRs are always created, even when a limit is reached.

### `monthly.json` (Monthly tier)

Extends `default.json` and moves every scheduled update PR, routine and major, to the first day of the month. Security fixes still open immediately.

### `dashboard-only.json` (Quiet tier)

Extends `default.json` and sets `dependencyDashboardApproval: true` for everything. No routine or upgrade PRs open on their own; they sit as checkboxes on the Dependency Dashboard. Security fixes still open immediately. Suited to a project without tests yet.

### Common per-repo overrides in `renovate.json5`

Entries under `packageRules` add to the shared rules. Most other settings replace the shared value.

- **Hold back a specific upgrade for a checkbox.** For example, MongoDB series changes need a data migration:
  ```json5
  "packageRules": [
    {
      "description": "Plan MongoDB series changes with the data migration.",
      "matchDatasources": ["docker"],
      "matchPackageNames": ["mongo"],
      "matchUpdateTypes": ["minor", "major"],
      "groupName": "MongoDB series",
      "groupSlug": "mongodb-series",
      "dependencyDashboardApproval": true,
    },
  ]
  ```
  Give a held update its own `groupName`, so requesting it doesn't hold up the routine group.
- **Skip a folder** (for example, unmodified upstream examples): use `packageRules` with `matchFileNames` and `"enabled": false`. Don't set `ignorePaths` in a project: it replaces the shared list instead of adding to it.
- **Pause a single broken package:** `"enabled": false` in a `packageRules` entry matching its name (see [`examples/renovate.json5`](examples/renovate.json5)).
- **Enable Renovate on a fork:** Renovate skips forked repos by default. Add `"forkProcessing": "enabled"` and turn on **Actions** and **Issues** in GitHub settings.

### When the routine PR fails

1. Read Renovate's own comment on the PR first. An **artifact update problem** means it couldn't update a lockfile, often because of a stale `overrides` or `resolutions` entry. Remove entries that are no longer needed (run `npm audit` without them to check), then tick the retry box on the PR.
2. If a test fails, find which package caused it. Fix the code in the PR branch, or give that package its own group with a local rule like the MongoDB one. The rest of the group can then merge.

### Transitioning away from Dependabot

- Keep **Dependabot alerts** enabled in GitHub repo settings. Renovate reads those alerts to open security PRs immediately.
- Once Renovate runs cleanly on a repo, turn off **Dependabot security updates** (PR creation) and delete any `.github/dependabot.yml` that is no longer needed, so both bots don't open duplicate PRs.

---

## Shared Security workflow (`.github/workflows/security.yml`)

Projects call it from `main` (`uses: sbn-psi/.github/.github/workflows/security.yml@main`) and grant `contents: read`, `issues: write` and `pull-requests: write`. The workflow templates already contain this.

### Triggers (set in each project's `ci.yml`)

- `pull_request`: every PR before merge.
- `push` to the default branch: verifies the default branch after merge.
- `schedule: "23 12 * * 1"`: Mondays at 5:23 AM Tucson time, to catch newly published advisories even when no code changed.
- `workflow_dispatch`: lets anyone with write access start a run from the Actions tab.

### Inputs

All inputs are optional. Most repos only set `notify`.

| Input | Type | Default | When to set it |
|---|---|---|---|
| `notify` | string | `""` | Team or people to mention when the default branch has something new to act on, for example `"@sbn-psi/psi-developers"`. The templates set it. |
| `fail-on-vuln` | boolean | `true` | Set `false` while working down an existing backlog. PRs still list the advisories but are not marked red for them. Credentials and incomplete scans always fail. |
| `build` | string | `""` | Custom build command when the image can't be built from a root `Dockerfile` or Compose (for example, it needs a build script or production-only settings). Must be paired with `built-images`. |
| `built-images` | JSON string | `""` | JSON array of local image names produced by `build`, for example `'["app:ci"]'`. Must be paired with `build`. |

### What runs

1. **Scan dependencies and images** (read-only access):
   - Scans the whole repository, including subfolders and development dependencies, for known vulnerabilities and for exposed secrets.
   - Builds and scans the root `Dockerfile` and each Compose service with a `build:` section, or runs the custom `build`. Reads every Compose file, including nested overrides, without needing a `.env` file, and never starts the stack.
   - Scans the base and build-stage images Docker actually used ("Build input" rows), and third-party images named in Compose files (`image: postgres:16`) straight from their registry.
   - Lists anything it couldn't check under **Not fully checked**: a `package.json` without a lockfile, unpinned `requirements*.txt` lines, copied `.min.js` files, an image set through a variable, a Dockerfile nothing builds.
2. **Update GitHub** (the only job that can write):
   - On a PR: one comment, updated in place, listing critical and high advisories in the code as it would be after merging. No comment if there are none.
   - On the default branch: one comment on the Dependency Dashboard issue, updated after every run, with everything still open. A short new comment mentions `notify` only when something new needs attention, never just because another week passed.
   - Doesn't run for Dependabot PRs or PRs from forks, which get read-only tokens; their check result still shows on the PR.

### Reading the security check

- **fixed in X:** upgrade the package to version X.
- **package fix:** inside a third-party image, a fixed package exists; a newer image from the vendor is needed. Look for a newer tag, or wait for Renovate's digest update.
- **no fix yet:** nothing to upgrade to. It stays on the dashboard until a fix appears.
- **Build input:** an image used while building, such as the base image or a build stage. A problem only in a build stage doesn't ship, but the base image's packages usually do.
- **Not fully checked:** a gap in coverage, not a vulnerability.

In a public repository the comments show counts only, without package names, credential paths or accepted findings, so they don't advertise open problems. The details are in the repository's private Dependabot alerts.

To reproduce locally: `trivy fs --scanners vuln,secret --include-dev-deps .` or `trivy image IMAGE`. Treat the output as private.

### Accepted findings (`.trivyignore.yaml`)

When an advisory doesn't apply to a project, for example the vulnerable function is never called, record that in Trivy's standard [ignore file](https://trivy.dev/docs/latest/configuration/filtering/#trivyignoreyaml) at the repo root (see [`examples/.trivyignore.yaml`](examples/.trivyignore.yaml)):

```yaml
vulnerabilities:
  - id: CVE-2026-12345
    statement: Short reason this doesn't apply or can't be fixed yet.
    expired_at: 2027-03-01   # optional: Trivy reports it again after this date
```

Accepted findings no longer turn PRs red. The dashboard comment keeps listing them with their reason, so they aren't forgotten.

### Containers and what runs in production

A tag can be broad (`mongo:7`) as long as it's the series you intend to run; the digest Renovate adds pins the exact build. The scan describes the default branch. Whether that's what runs in production depends on deployment, which is separate.
