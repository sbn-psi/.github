# sbn-psi/.github

This repository contains the shared dependency update rules and security checks for sbn-psi projects.

**[Renovate](https://docs.renovatebot.com/)** proposes updates to libraries, Docker images, and GitHub Actions through pull requests (PRs). In each repository it also keeps one GitHub issue titled **Dependency Dashboard**: a checklist of pending updates (checking a box tells Renovate to open that PR) and, in a comment, the latest security results for the default branch. Maintainers review and merge all updates.

**GitHub Actions** runs automated checks on pull requests, pushes to the default branch (`main` or `master`), manual runs, and every Monday at 5:23 AM Tucson time. These checks are part of continuous integration (CI).

**[Trivy](https://trivy.dev/)** checks dependencies and Docker images for known vulnerabilities (published as **advisories**, usually with an ID like `CVE-2026-12345`). It scans the images the project builds, the base images they start from, and third-party images the project runs from its Compose files. It also checks repository files and built images for exposed passwords and keys. Each project adds its own automated tests alongside Trivy.

```mermaid
flowchart TB
  subgraph shared["sbn-psi/.github (this repository)"]
    preset["default.json, monthly.json, dashboard-only.json<br/>update rules"]
    wf["security.yml<br/>shared security check"]
  end
  subgraph project["Each project"]
    rcfg["renovate.json5<br/>picks a tier, may add its own rules"]
    ci[".github/workflows/ci.yml<br/>project tests + calls the shared check"]
  end
  preset -. inherited by .-> rcfg
  wf -. called by .-> ci

  renovate["Renovate"] -->|opens| pr["Pull request"]
  renovate -->|keeps| dash["Dependency Dashboard issue"]
  dash -->|maintainer checks a box| pr
  pr -->|triggers| ci
  push["Push to default branch,<br/>Monday morning, or manual run"] -->|triggers| ci
  ci -->|comment on the PR| pr
  ci -->|comment on the dashboard| dash
```

Shared rules live in this repository, and projects use them from `main`: a change merged here reaches every project on its next run. Individual repositories choose their tier, define their own tests, and record any accepted findings.

## Day to day

- **Security fixes** open as their own PRs as soon as a fixed version exists, skipping the schedule and the 7-day wait. They carry the `security` label.
- **Routine updates** (minor, patch, and refreshed image or action pins) arrive as one grouped PR, "Update all non-major dependencies", on the tier's schedule.
- **Major upgrades**, and new Python versions, open as their own PRs, because they may need code changes. In the Quiet tier, or where a project adds a local rule, they wait on the Dependency Dashboard instead.
- **On a PR**, the Security check comments when the code, as it would be after merging, has critical or high advisories, a possible exposed credential, or a step it couldn't finish. Each advisory shows the fixed version, or "no fix yet".
- **On the default branch**, the Security check keeps one comment on the Dependency Dashboard up to date: everything still open, accepted findings, and anything it could not check. When something new needs attention it posts a short new comment that mentions the team.

Subscribe through **Watch → Custom → Issues and Pull requests** on the repositories you maintain.

## When the Security check fails

On a PR, the check is red for one of three reasons, and the PR comment says which. On the default branch only the last two turn it red: open advisories go in the dashboard comment instead, and the team is mentioned when a new one has a fix.

- **A critical or high advisory has a fix.** Update the package or image to the fixed version. For a third-party image, a fixed package may only arrive with the vendor's next image; check for a newer tag. If the advisory doesn't apply to this project, accept it in `.trivyignore.yaml` (see [accepted findings](REFERENCE.md#accepted-findings-trivyignoreyaml)).
- **Possible exposed credential.** Remove it and change the credential at its source. Removing it from the code does not make it safe again. Don't accept these.
- **Scan incomplete.** A build or scan step failed, for example because an image doesn't build or the scanner couldn't download its advisory database. Fix the build or configuration; results are missing, not clear.

A project with an existing backlog can set `fail-on-vuln: false` while it works through it. PRs still list the advisories, without failing. Credentials and incomplete scans still fail.

## Update schedules

Each repository selects a tier in `renovate.json5`. (JSON5 is JSON that allows `//` comments and trailing commas, so the config can explain itself inline; the shared presets here stay standard `.json`.) Schedules define when updates may arrive, not guaranteed delivery times.

| Tier | Preset | Routine updates | Major upgrades | Security fixes |
|---|---|---|---|---|
| Weekly (default) | `github>sbn-psi/.github` | 1 grouped PR on Mondays | Own PR each, on Mondays | Immediately |
| Monthly | `github>sbn-psi/.github:monthly` | 1 grouped PR on the 1st of the month | Own PR each, on the 1st | Immediately |
| Quiet | `github>sbn-psi/.github:dashboard-only` | Wait on the Dependency Dashboard | Wait on the Dependency Dashboard | Immediately |

Use Weekly when the project has tests. Use Monthly or Quiet for a project without tests yet, so it gets security fixes without extra noise.

## Adding a repository

1. Confirm Renovate has repository access, and enable the dependency graph and Dependabot alerts.
2. Copy [`examples/renovate.json5`](examples/renovate.json5) to `renovate.json5` at the repository root and choose a tier.
3. Add the CI workflow: **Actions → New workflow**, then pick the sbn-psi template that matches the project (Node, Python with uv, Python with pip, or security only). The templates live in [`workflow-templates/`](workflow-templates/). If the project already has a CI workflow, copy just the `security` job and the triggers into it.
4. In the first PR, check that the tests actually run (look at the test count) and that the dashboard comment lists the files and images you expect after merging. Anything under **Not fully checked** needs a lockfile, a build, or a pinned image.
5. For forks, add `"forkProcessing": "enabled"` to `renovate.json5` and enable **Actions** and **Issues** in repository settings.
6. After confirming Renovate runs cleanly, turn off Dependabot security update PRs in repository settings (leave **Dependabot alerts** enabled) and remove any unneeded `.github/dependabot.yml`.

## Hooking up project tests

Renovate and Trivy track dependencies and known vulnerabilities. A project's own tests show whether an update is safe to merge, which makes them one of the most important parts of this setup.

### What belongs in a PR test job

Keep the default PR check fast, deterministic, and runnable on a clean GitHub Linux runner:

- **Include:** unit tests, typechecks, linters, and production builds (`npm run build`, `tsc --noEmit`, `vitest`, `jest`, `pytest`, `ruff`, `mypy`, `docker build`).
- **Use a throwaway database when the code needs one.** Inventory runs its 372 tests against a PostgreSQL started by CI for the job ([GitHub's guide](https://docs.github.com/en/actions/tutorials/use-containerized-services/create-postgresql-service-containers)). Tests that skip when no database is present hide breakage, so check the skipped count.
- **Check that the image starts.** Build it and run its command once, for example `docker run --rm app:ci --help`, or start it and request a health URL. This catches a base image that dropped a system library.
- **One request in, the right answer out.** Call one or two important endpoints or functions with known input and compare the output, including one bad input that should be rejected.
- **Skip on the basic PR check (unless already maintained):** slow or flaky end-to-end browser suites that need live servers or external credentials.
- **No secrets or live services:** PRs from forks do not receive repository secrets, and automated update PRs should not rely on them either. Mock external APIs and avoid connecting to production databases.
- **Check the timezone:** GitHub runners use UTC. If tests format dates assuming Tucson time, set `TZ: America/Phoenix` on the `test` job.
- **Verify `npm test` before copying it:** some repos map `npm test` to end-to-end suites (use `npm run test:unit` instead) or leave npm's default failing placeholder (`"Error: no test specified"`).

### Three starting points

1. **The repo already has a working CI workflow** (for example, `build.yml` or `ci.yml`): keep its existing build and test jobs and add the `security` job and triggers from any template.
2. **The repo has tests, but no workflow yet:** start from the matching template:
   - Node / TypeScript (npm, requires a committed `package-lock.json`): **CI for a Node project (npm)**
   - Python (`uv` + `pyproject.toml`, requires a committed `uv.lock`): **CI for a Python project (uv)**
   - Python (`pip` / `requirements.txt`): **CI for a Python project (pip)**
3. **The repo has no tests yet:** don't block onboarding on writing a test suite. Start with **Security check only** (it still builds and scans any `Dockerfile` or Compose build service), and use the Monthly or Quiet tier until real tests exist.

## Good-to-know quirks

- **The double `.github/.github/` path is not a typo.** The repository itself is named `.github`, and GitHub Actions expects reusable workflows inside `.github/workflows/`.
- **Actions and images are pinned to exact digests** (for example, `actions/checkout@3d3c42... # v7.0.1` or `mongo:7@sha256:...`) rather than movable tags, so a hijacked tag cannot run unreviewed code and the scan checks exactly what runs. Renovate proposes the updates, and a vendor's rebuilt image arrives as a digest update in the routine PR.
- **Leave a Renovate PR open rather than closing it** unless you mean to skip that version. Renovate refreshes open PRs as new updates arrive; closing one tells it to ignore that version.
- **Closing a "Configure Renovate" PR opts a repo out** of further onboarding PRs. Committing a `renovate.json5` later activates Renovate on that repo.
- **Projects can add rules, not just replace them.** Entries under `packageRules` in a project's `renovate.json5` add to the shared ones. `ignorePaths` is different: a project's list replaces the shared one, so skip folders with a `packageRules` entry instead (see the [reference](REFERENCE.md#common-per-repo-overrides-in-renovatejson5)).
- **Scheduled workflows run on the default branch in UTC.** `"23 12 * * 1"` stays Monday 5:23 AM Tucson year-round because Arizona does not observe daylight saving time.
- **A dashboard checkbox only requests a PR.** You still review and merge it.

See [REFERENCE.md](REFERENCE.md) for every setting, input and override.
