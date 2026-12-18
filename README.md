# sbn-psi shared CI & Renovate config

This repository holds the shared dependency-update and security-scanning configuration for `sbn-psi` repositories. Instead of copy-pasting long configs into every repo and watching them drift apart, every repo stays tiny (two short files) and inherits updates from here.

---

## The big picture (if this is new to you)

We use **two** standard tools together:

| Tool | What it does | What you see |
|---|---|---|
| **Renovate** (GitHub App) | Watches libraries (npm, Python, Java, etc.), Dockerfiles, Docker Compose images, and GitHub Actions, and **opens PRs** when updates exist. | Grouped update PRs + one pinned **Dependency Dashboard** issue. |
| **Trivy** (via GitHub Actions) | Scans the repo for vulnerable dependencies and leaked secrets, builds/scans our Docker images, and reports on third-party images (like Mongo/Postgres). **Never opens PRs.** | A **Security** check on every PR + one **Security scan is failing** issue if a Monday scan fails. |

*(The repository's own **Test** job, whenever it has one, checks for regressions before merging.)*

---

## How Renovate works here

### The 3 tiers (pick one in `renovate.json5`)

Every repo chooses how quiet it should be by extending one of three presets in this repo:

| Tier | Preset in `extends` | Routine minor/patch PRs | Major updates | Security fixes (CVEs) | Best for |
|---|---|---|---|---|---|
| **Tier 1 (default)** | `github>sbn-psi/.github` | 1 grouped PR every **Monday** (before 7am Tucson) | Held on Dependency Dashboard | **Immediate PR** | Active repos with automated tests |
| **Tier 2 (monthly)** | `github>sbn-psi/.github:monthly` | 1 grouped PR on the **1st of each month** | Held on Dependency Dashboard | **Immediate PR** | Repos without a full test suite yet |
| **Tier 3 (quiet)** | `github>sbn-psi/.github:dashboard-only` | **None** — held on Dependency Dashboard | Held on Dependency Dashboard | **Immediate PR** | Dormant or minimal-noise repos |

### What's inside [`default.json`](default.json) (plain English)

- **`config:recommended`** — Renovate's standard sensible baseline (recursively discovers package managers, Dockerfiles, Compose files, and GitHub Actions).
- **`helpers:pinGitHubActionDigests`** — pins GitHub Actions to exact commit SHAs instead of movable tags (like `@v1`) to protect against supply-chain attacks.
- **`minimumReleaseAge: "7 days"`** — waits a week before proposing a brand-new release, giving upstream time to pull broken or compromised releases.
- **`vulnerabilityAlerts` + `osvVulnerabilityAlerts`** — reads both GitHub Dependabot alerts and the open OSV vulnerability database. Security fixes **bypass** the schedule, the 7-day wait, and the Dependency Dashboard so they open right away.
- **`groupName: "all non-major dependencies"`** — rolls all minor/patch/pin/digest updates into a single PR instead of spamming one PR per library.
- **`dependencyDashboardApproval: true` (on majors)** — major updates sit as checkboxes in the pinned **Dependency Dashboard** issue; check a box when you're ready for Renovate to open that PR.
- **`prConcurrentLimit: 3`** — keeps routine PRs capped at 3 open at once per repo (immediate security vulnerability PRs can exceed this cap).
- **`timezone: "America/Phoenix"`** — Tucson time (UTC-7 year-round, no DST shift).

### What about Dependabot?

- Keep **Dependabot alerts** turned **on** in GitHub repo settings — Renovate reads them directly.
- **After verifying Renovate is working on a repo**, turn **Dependabot security updates** (PR creation) **off** on that repo so both bots don't open duplicate PRs for the same CVE, and remove any unneeded `.github/dependabot.yml`.

### Common Renovate tweaks (in a single repo's `renovate.json5`)

- **Change tier:** edit the `extends` line to `:monthly` or `:dashboard-only`.
- **Re-trigger a PR or accept a major update:** check its box in the repo's **Dependency Dashboard** issue (or check "rebase" inside a PR).
- **Ignore one problematic package:** add a `packageRules` entry (see [`examples/renovate.json5`](examples/renovate.json5)).

---

## How the shared Security check works

[`.github/workflows/security.yml`](.github/workflows/security.yml) runs on every PR, push to `main`/`master`, and Monday at 7:00 AM Tucson time:

1. **Dependencies & secrets (`repo`):** recursively scans lockfiles/pinned manifests for fixable `HIGH`/`CRITICAL` vulnerabilities and scans for accidentally committed secrets at **all** severities.
2. **Unpinned Python warning:** emits non-blocking warnings if a `requirements*.txt` has unpinned lines or wildcard pins like `==1.*` (both Trivy and Renovate work best with exact pins or lockfiles).
3. **Image auto-discovery & build (`discover` + `built-image`):** automatically finds Compose files and any root `Dockerfile`, builds each target individually (acting as a baseline smoke test), verifies the built image exists locally, and scans it for vulnerabilities and secrets. If Compose rendering fails (for example, a missing `.env`), the check fails instead of silently skipping images. Any extra nested `Dockerfile*` files emit a notice so they are not silently overlooked.
4. **Third-party images (`third-party-image`):** scans pre-built images from Compose files (e.g. `mongo`, `postgres`). Findings are shown in the job summary as **informational** (they do not block PRs or open the weekly issue, since Renovate updates the image tag when a new vendor release ships). A failed pull/scan *does* still fail the check.
5. **Weekly issue (`weekly-issue`):** GitHub only emails the person who owns a scheduled workflow run. To notify the whole team, Monday runs open/update one **Security scan is failing** issue whenever a security job fails **or** a report-only (`fail-on-vuln: false`) scan reports actionable findings, and close it automatically when green. Cancelled runs never close the issue. Note: this covers the shared Security scan, not a repo's separate `test` job. Watch a repo (GitHub **Watch → All Activity** or **Custom → Issues**) to receive those notifications.

### When the Security check is red

Open the failing check and read its **Summary** tab first:

- **Summary says "scan error" (or the Build step failed):** the build or scanner itself broke. Fix the build/Dockerfile — **do not** add an exception.
- **Summary lists a leaked secret:** remove and rotate the secret immediately (secrets always fail the check, even when `fail-on-vuln: false`).
- **Summary lists a fixable HIGH/CRITICAL CVE:**
  - *Best option:* update the package or image (Renovate may already have a PR open).
  - *Can't fix it yet:* add `.trivyignore.yaml` at the repo root (copy [`examples/.trivyignore.yaml`](examples/.trivyignore.yaml)) with a brief reason and an `expired_at` date at most 90 days out.

---

## Onboarding a new repo (2 files)

1. Copy [`examples/renovate.json5`](examples/renovate.json5) to **`renovate.json5`** at the repo root (and pick Tier 1, 2, or 3).
2. Copy [`examples/ci.yml`](examples/ci.yml) to **`.github/workflows/ci.yml`**.
   - Optional: add a `test` job whenever the repo has tests.
   - Optional: pass `with: { fail-on-vuln: false }` while working through an initial CVE backlog (secrets still fail).
   - Optional: pass `build` / `built-images` / `third-party-images` if a Dockerfile lives outside the repo root.
3. Enable the Renovate GitHub App on the repo (if not enabled org-wide). For **forks** (which Renovate skips by default), add `"forkProcessing": "enabled"` to `renovate.json5` and make sure **Actions** (including scheduled workflows) and **Issues** are enabled in the fork's GitHub Settings.
4. Once Renovate is confirmed working on the repo, turn off Dependabot *security updates* PRs (keep *alerts* on).

*(You do **not** need `.trivyignore.yaml` unless you actually add an exception.)*
