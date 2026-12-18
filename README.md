# sbn-psi/.github

This repository contains the shared dependency update rules and security checks for sbn-psi projects.

**[Renovate](https://docs.renovatebot.com/)** proposes updates to libraries, Docker images, and GitHub Actions through pull requests (PRs). For updates held back from automatic PRs (such as major version upgrades), Renovate creates and maintains a single GitHub Issue titled **Dependency Dashboard** with a checkbox for each pending update; checking a box tells Renovate to open that PR. Maintainers review and merge all updates.

**GitHub Actions** runs automated checks on pull requests, pushes to `main` or `master`, manual runs, and every Monday at 7:00 AM Tucson time. These checks are part of continuous integration (CI).

**Trivy** checks dependencies and locally built Docker images for known vulnerabilities. It also checks repository files and built images for exposed passwords and keys. Each project adds its own automated tests or build checks alongside Trivy.

```mermaid
flowchart TD
    R[Renovate] --> U[Dependency updates]
    U --> P[Pull request]
    U --> D["Dependency Dashboard (GitHub Issue)"]
    D -->|Maintainer checks box| P
    P --> C[GitHub Actions]
    B[Push to main or master] --> C
    M[Monday at 7 AM Tucson] --> C
    A[Manual run] --> C
    C --> S[Security checks]
    C --> T[Project tests, if configured]
    S --> F[Check results]
    T --> F
    S -->|Scheduled runs only| I[Open, update or close security issue]
```

Shared defaults live in this repository. Renovate reads presets from `main`. Moving the `v1` tag updates callers referencing `@v1`; callers pinned to a commit SHA receive an update PR from Renovate. Individual repositories choose their update schedule, define their own tests, and store any temporary security exceptions.

## Day to day

- Renovate groups routine minor and patch updates into one PR unless the project uses Quiet mode.
- Available security fixes skip the schedule, the 7-day wait, and the Dependency Dashboard.
- Major version upgrades wait as checkboxes in the **Dependency Dashboard** issue until a maintainer checks a box.
- Renovate updates third-party image versions in Compose files. Trivy scans images the project builds.
- Monday scans open or update **Security scan is failing** when a security job fails or reports fixable vulnerabilities. A later Monday scan closes it when both conditions clear. Subscribe through **Watch → Custom → Issues**.

## When the Security check fails

Open **Details** on the failing check, inspect the failing step's logs, and read the **Summary** tab.

- If discovery, the Docker build, or Trivy failed (for example, a missing `.env` file), fix the build or configuration. Do not add an entry to `.trivyignore.yaml`.
- If the scan reports a potential secret, remove it from the repository and rotate the credential. Exposed secrets always fail the check.
- If the scan reports a fixable `HIGH` or `CRITICAL` vulnerability, update the package or base image. If it cannot be fixed yet, add an entry to `.trivyignore.yaml` at the repository root with a reason and an expiration date within 90 days (team policy; not enforced by the action). See [`examples/.trivyignore.yaml`](examples/.trivyignore.yaml).

To scan without failing PRs while clearing an existing vulnerability backlog, set `fail-on-vuln: false` under `jobs.security.with` in `.github/workflows/ci.yml`. The job summary lists findings. The Monday issue links to the run. Secrets and build or scan errors still fail.

## Update schedules

Each repository selects a preset in `renovate.json5` (JSON5 is JSON that allows `//` comments and trailing commas, so the config can explain itself inline; the shared presets here stay standard `.json`). Schedules define eligible update windows, not guaranteed delivery times.

| Tier | Preset | Minor and patch PRs | Major updates | Available security fixes |
|---|---|---|---|---|
| Weekly (default) | `github>sbn-psi/.github` | 1 grouped PR, Mondays before 7:00 AM Tucson | Dependency Dashboard | Skip schedule |
| Monthly | `github>sbn-psi/.github:monthly` | 1 grouped PR, 1st of the month before 7:00 AM Tucson | Dependency Dashboard | Skip schedule |
| Quiet | `github>sbn-psi/.github:dashboard-only` | Dependency Dashboard only | Dependency Dashboard | Skip schedule |

## Adding a repository

1. Confirm Renovate has repository access, enable the dependency graph and Dependabot alerts, and grant Renovate read access to those alerts.
2. Copy [`examples/renovate.json5`](examples/renovate.json5) to `renovate.json5` at the repository root and choose a tier.
3. Add or update `.github/workflows/ci.yml` using one of the templates in `examples/` (or add the `security` job to an existing workflow).
4. For forks, add `"forkProcessing": "enabled"` to `renovate.json5` and enable **Actions** and **Issues** in repository settings.
5. After confirming Renovate runs cleanly, turn off Dependabot security update PRs in repository settings (leave **Dependabot alerts** enabled) and remove any unneeded `.github/dependabot.yml`.

## Hooking up project tests

Renovate and Trivy track dependencies and known vulnerabilities, while a project's own checks show whether an update is safe to merge.

### What belongs in a PR test job

Keep the default PR check fast, deterministic, and runnable on a clean GitHub Linux runner:

- **Include:** unit tests, typechecks, linters, and production builds (`npm run build`, `tsc --noEmit`, `vitest`, `jest`, `pytest`, `ruff`, `mypy`, `docker build`).
- **Skip on the basic PR check (unless already maintained):** slow or flaky end-to-end browser suites that need live servers or external credentials.
- **No secrets or live services:** PRs from forks do not receive repository secrets, and automated update PRs should not rely on them either. Mock external APIs and avoid connecting to production databases.
- **Check the timezone:** GitHub runners use UTC. If tests format dates assuming Tucson time, set `TZ: America/Phoenix` on the `test` job.
- **Verify `npm test` before copying it:** some repos map `npm test` to E2E suites (use `npm run test:unit` instead) or leave npm's default failing placeholder (`"Error: no test specified"`).

### Three starting points

1. **The repo already has a working CI workflow** (for example, `build.yml` or `ci.yml`): keep its existing build and test jobs. Either add the shared `security` job to that workflow, or add `.github/workflows/ci.yml` from [`examples/ci.yml`](examples/ci.yml) alongside it.
2. **The repo has tests, but no workflow yet:** start from the matching template:
   - Node / TypeScript (npm, requires a committed `package-lock.json` or `npm-shrinkwrap.json`): [`examples/ci-node.yml`](examples/ci-node.yml)
   - Python (`uv` + `pyproject.toml`, requires a committed `uv.lock`): [`examples/ci-python-uv.yml`](examples/ci-python-uv.yml)
   - Python (`pip` / `requirements.txt`): [`examples/ci-python-pip.yml`](examples/ci-python-pip.yml)
3. **The repo has no tests yet:** do not block onboarding on writing a test suite. Start with [`examples/ci.yml`](examples/ci.yml) (which still builds and scans any discovered `Dockerfile` or Compose build service) plus a lightweight syntax or config check (`python -m compileall` or `docker compose config --quiet`) if appropriate, and use the **Monthly** or **Quiet** Renovate tier until real tests exist.

### Adding `security` to an existing workflow

```yaml
  security:
    uses: sbn-psi/.github/.github/workflows/security.yml@v1
    permissions:
      contents: read
      issues: write
```

Make sure the workflow also has a `schedule` trigger (for example, `cron: "0 14 * * 1"`, Mondays at 7:00 AM Tucson time) if you want Monday scans to run when no PRs are open.

## Good-to-know quirks

- **The double `.github/.github/` path is not a typo.** The repository itself is named `.github`, and GitHub Actions expects reusable workflows inside `.github/workflows/`.
- **Actions are pinned to commit hashes** (for example, `actions/checkout@3d3c42... # v7.0.1`) rather than movable tags so a hijacked tag cannot run unreviewed code. Renovate proposes SHA updates in installed workflows.
- **Closing a `"Configure Renovate"` PR opts a repo out** of further onboarding PRs. Committing a `renovate.json5` later activates Renovate on that repo.
- **Scheduled workflows run on the default branch and use UTC unless configured otherwise.** `"0 14 * * 1"` stays Monday at 7:00 AM Tucson year-round because Arizona does not observe daylight saving time. GitHub disables scheduled workflows in public repositories after 60 days without repository activity, and `sbn-psi/.github` does not re-enable them.
- **Trivy reports findings in the job summary and Monday issue.** GitHub's built-in secret scanning for private organization repositories requires GitHub Secret Protection.

See [REFERENCE.md](REFERENCE.md) for configuration options and overrides.
