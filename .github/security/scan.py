"""Scan clean checkouts with Trivy. Only the formatted report crosses into the write job.

On a pull request the report covers the code as it would be after merging.
On the default branch it lists everything still open, for the Dependency
Dashboard.
"""

import hashlib
import json
import os
import re
import subprocess
from collections import defaultdict
from contextlib import chdir
from pathlib import Path
from urllib.parse import unquote

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SERIOUS = ("CRITICAL", "HIGH")
COMPOSE = re.compile(r"(?:docker-)?compose(?:[.-].*)?\.ya?ml$", re.I)
JS_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
LOCKS = JS_LOCKS | {"uv.lock", "poetry.lock", "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock"}
DASHBOARD = "the Dependency Dashboard issue"
HELP = ("[What these terms mean](https://github.com/sbn-psi/.github/blob/main/REFERENCE.md#reading-the-security-check) · "
        "[Accepting a finding](https://github.com/sbn-psi/.github/blob/main/REFERENCE.md#accepted-findings-trivyignoreyaml)")


def safe(value):
    # Filenames and package metadata are untrusted. Keep them inside code spans.
    return re.sub(r"[^\w./:+,=~() -]", "_", str(value))[:200]


def repo_name(image):
    """`mongo:7@sha256:…` and `mongo:8` are the same source for comparison."""
    name = image.split("@", 1)[0]
    head, _, tag = name.rpartition(":")
    return head if head and "/" not in tag else name


def read_json(*args):
    return json.loads(subprocess.check_output(args))


def scan(kind, target, *options):
    # Trivy's standard ignore files record accepted findings. They stay listed
    # on the dashboard, so an exception is never silently forgotten.
    ignore = ("--ignorefile", ".trivyignore.yaml") if Path(".trivyignore.yaml").is_file() else ()
    return read_json("trivy", kind, "--quiet", "--timeout", "8m", "--offline-scan",
                     "--skip-version-check", "--config", "", "--secret-config", "",
                     *ignore, "--show-suppressed", "--format", "json", *options, "--", target)


def repository():
    return scan("fs", ".", "--scanners", "vuln,secret", "--include-dev-deps",
                "--file-patterns", "pip:requirements[^/]*\\.txt$")


def build_inputs(refs):
    """Use the images Docker actually resolved, including intermediate stages."""
    if not refs:
        raise ValueError("Missing build records")
    images = set()
    for ref in refs:
        record = read_json("docker", "buildx", "history", "inspect", ref, "--format", "json")
        for material in record["Materials"]:
            uri = material["URI"]
            if not uri.startswith("pkg:docker/"):
                continue
            name, _, tag = unquote(uri.split("?", 1)[0].removeprefix("pkg:docker/")).partition("@")
            digest = next((d for d in material["Digests"] if d.startswith("sha256:")), None)
            if not name or not digest:
                raise ValueError("Missing image identity")
            if tag and not tag.startswith("sha256:"):
                name += ":" + tag
            images.add(f"{name}@{digest}")
    if not images:
        raise ValueError("Missing Docker input images")
    return images


def history():
    return set(subprocess.check_output(
        ["docker", "buildx", "history", "ls", "--format", "{{.Ref}}"], text=True).splitlines())


class Report:
    def __init__(self):
        # (source, package, advisory) -> (severity, shown source, package, version, advisory, fix)
        self.findings = {}
        self.accepted = set()
        self.errors = []
        self.secrets = set()
        self.gaps = set()
        self.checked = set()
        self.images_scanned = set()
        self.built = False

    def collect(self, data, image=None, key=None):
        if data.get("SchemaVersion") != 2 or not isinstance(data.get("Results", []), list):
            raise ValueError("Invalid Trivy report")
        if image:
            self.images_scanned.add(image)
            if not data.get("Results"):
                self.gaps.add(f"No packages found in {image}. Check the image contents.")
        for result in data.get("Results", []):
            target = result["Target"]
            source = image or target
            if not image and (result.get("Packages") or result.get("Vulnerabilities")):
                self.checked.add(source)
            if result.get("Secrets"):
                self.secrets.add(f"{source} / {target}" if image else target)
            for v in result.get("Vulnerabilities", []):
                self.findings[key or source, v["PkgName"], v["VulnerabilityID"]] = (
                    v["Severity"], source, v["PkgName"], v["InstalledVersion"],
                    v["VulnerabilityID"], v.get("FixedVersion", ""))
            for m in result.get("ExperimentalModifiedFindings", []):
                f = m.get("Finding", {})
                self.accepted.add((key or source, f.get("PkgName", ""), f.get("VulnerabilityID", m.get("Type", "")),
                                   m.get("Statement", "")))

    def check_files(self, paths):
        for path in paths:
            if path.name in LOCKS and str(path) not in self.checked:
                self.gaps.add(f"{path} was not recognized by Trivy")
            if path.name == "package.json" and not any(path.parent / lock in paths for lock in JS_LOCKS):
                self.gaps.add(f"{path} needs a lockfile or confirmed workspace coverage")
            if path.name == "pyproject.toml" and not any(path.parent / name in paths for name in
                                                       ("uv.lock", "poetry.lock", "requirements.txt")):
                self.gaps.add(f"{path} needs a lockfile or pinned requirements")
            if path.match("*.min.js") or (path.suffix == ".js" and "vendor" in path.parts):
                self.gaps.add(f"{path} needs a version check against its source")
            if path.match("requirements*.txt"):
                for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    dep = line.partition("#")[0].strip()
                    if dep and not dep.startswith(("-", "\\")) and not re.search(r"==[^*\s;]+(?:[;\s]|$)", dep):
                        self.gaps.add(f"{path} line {n} needs an exact version or a lockfile")
                if str(path) not in self.checked and path.stat().st_size:
                    self.gaps.add(f"{path} returned no packages")

    def image(self, name, *, local, label=None, role=""):
        self.built |= local
        try:
            options = ("--image-src", "docker", "--scanners", "vuln,secret") if local else (
                "--image-src", "remote", "--scanners", "vuln")
            tag, _, digest = name.partition("@sha256:")
            shown = label or f"{role}{tag} {digest[:12]}".strip()
            self.collect(scan("image", name, *options), shown, key=label or role + repo_name(name))
        except (subprocess.CalledProcessError, ValueError, KeyError):
            self.errors.append(f"Could not scan {name}. Check the image name and registry access.")

    def images(self, paths, build="", built_images=""):
        files = {p.resolve() for p in paths if p.match("Dockerfile*") or p.match("*.Dockerfile")}
        vendors = set()
        root_build = False
        variables = defaultdict(set)
        names = []
        before = history() if os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" else set()
        if build or built_images:
            names = json.loads(built_images or "[]")
            if not build or not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
                self.errors.append("Set build and built-images together. Use a JSON list of image names.")
                return
            try:
                subprocess.run(["bash", "-eo", "pipefail", "-c", build], check=True)
            except subprocess.CalledProcessError:
                self.errors.append("The custom build command failed. Reproduce it locally.")
                return
            for name in names:
                self.image(name, local=True, label=f"Image {name}")
            files.discard(Path("Dockerfile").resolve())

        for path in sorted(p for p in paths if COMPOSE.fullmatch(p.name)):
            cmd = ["docker", "compose", "--profile", "*", "-f", str(path)]
            try:
                # Read overrides on their own, without requiring a production .env.
                project = read_json(*cmd, "config", "--no-interpolate", "--no-consistency",
                                    "--no-env-resolution", "--format", "json")
                services = project["services"]
            except (subprocess.CalledProcessError, KeyError, ValueError):
                self.errors.append(f"Could not read {path}. Check the Compose file.")
                continue
            for service, config in services.items():
                image = config.get("image")
                build_config = config.get("build")
                if build_config is not None:
                    if build:
                        context = Path(build_config.get("context", ".")).resolve()
                        if image and image in names:
                            continue
                        if (root_build or image or context != Path.cwd() or build_config.get("target")
                                or build_config.get("dockerfile_inline")
                                or build_config.get("dockerfile", "Dockerfile") != "Dockerfile"):
                            self.gaps.add(f"{path} / {service} needs confirmation in the custom build")
                        else:
                            root_build = True
                        continue
                    if not build_config.get("dockerfile_inline"):
                        files.discard((Path(build_config.get("context", ".")) /
                                       build_config.get("dockerfile", "Dockerfile")).resolve())
                    try:
                        subprocess.run([*cmd, "build", "--pull", service], check=True)
                        self.image(image or f"{project['name']}-{service}", local=True,
                                   label=f"Image {path} / {service}")
                    except subprocess.CalledProcessError:
                        self.errors.append(f"Build failed for {path} / {service}. Check its build inputs.")
                elif image:
                    if "$" in image:
                        var = re.match(r"\$\{?(\w+)", image)
                        variables[path].add(var[1] if var else service)
                    else:
                        vendors.add(image)

        root = Path("Dockerfile").resolve()
        if root in files:
            files.remove(root)
            tag = f"app:{Path.cwd().name}"
            try:
                subprocess.run(["docker", "build", "--pull", "-t", tag, "."], check=True)
                self.image(tag, local=True, label="Image Dockerfile")
            except subprocess.CalledProcessError:
                self.errors.append("Dockerfile build failed. Reproduce with docker build --pull .")
        for path in files:
            self.gaps.add(f"{path.relative_to(Path.cwd())} needs a build context if deployed")
        for path, keys in variables.items():
            self.gaps.add(f"Verify images set by {', '.join(sorted(keys))} in {path} separately.")
        for image in sorted(vendors):
            self.image(image, local=False)
        if self.built:
            # The hosted runner is fresh for this job. Never inspect a developer's build history.
            try:
                if os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
                    raise ValueError("Shared builder")
                for name in sorted(build_inputs(sorted(history() - before))):
                    self.image(name, local=False, role="Build input ")
            except (subprocess.CalledProcessError, KeyError, ValueError):
                self.gaps.add("Docker build records unavailable. Verify base and build-stage images separately.")

    # ---- Reporting -------------------------------------------------------

    def counts(self, keys=None):
        counts = defaultdict(int)
        for key in self.findings if keys is None else keys:
            counts[self.findings[key][0]] += 1
        return " · ".join(f"{level.title()} {counts[level]}" for level in SEVERITIES if counts[level])

    def serious(self, keys=None):
        """Critical or high advisories with a fixed version: the ones to act on now."""
        return {k for k in (self.findings if keys is None else keys)
                if self.findings[k][0] in SERIOUS and self.findings[k][5]}

    def rows(self, keys):
        # Many OS packages share advisories. Collapse repeated lists so the whole
        # image inventory fits in one comment, including advisories without a fix.
        out = []
        for severity in SEVERITIES:
            by_source = defaultdict(lambda: defaultdict(set))
            for key in keys:
                level, source, name, version, advisory, fix = self.findings[key]
                if level == severity:
                    vendor = source in self.images_scanned and not source.startswith("Image ")
                    # A package inside a vendor image is fixed by a new image, not by us.
                    what = (name, "", "package fix" if fix else "no fix yet") if vendor else (
                        name, version, f"fixed in {fix}" if fix else "no fix yet")
                    by_source[source][what].add(advisory)
            if not by_source:
                continue
            lines = []
            for source, packages in sorted(by_source.items()):
                lines.append(f"\n**{safe(source)}**\n")
                groups = defaultdict(list)
                for (name, version, fix), ids in sorted(packages.items()):
                    groups[tuple(sorted(ids)), fix].append(safe(f"{name} {version}".strip()))
                for (ids, fix), pkgs in groups.items():
                    lines.append(f"- `{', '.join(pkgs)}` ({safe(fix)}) " + " ".join(map(safe, ids)))
            out.append(f"<details><summary>{severity.title()} ({sum(len(v) for p in by_source.values() for v in p.values())})"
                       "</summary>\n" + "\n".join(lines) + "\n\n</details>")
        return out

    def problems(self, private, gaps=None):
        lines = []
        if self.errors:
            lines.append("**Scan incomplete.** Fix the failed step and rerun CI.\n" +
                         "\n".join(f"- {safe(e)}" for e in self.errors))
        if self.secrets:
            lines.append("**Possible exposed credential.** Remove it and rotate any real credential immediately.")
            if private:
                lines.extend(f"- `{safe(path)}`" for path in sorted(self.secrets))
        gaps = self.gaps if gaps is None else gaps
        if gaps:
            lines.append("**Not fully checked.** Each item below needs a lockfile, a build, or a "
                         "pinned image before Trivy can check it.\n" +
                         "\n".join(f"- {safe(g)}" for g in sorted(gaps)))
        return lines

    def render_pr(self, private):
        """The code as it would be after this PR. Critical and high advisories are
        listed; the rest are counted and listed on the dashboard."""
        lines = self.problems(private, gaps=set())
        serious = self.serious()
        if serious:
            lines.append(f"**{len(serious)} critical or high advisories have a fix.** "
                         "Update the package or image to the fixed version.")
        important = {k for k in self.findings if self.findings[k][0] in SERIOUS}
        if important and private:
            lines.extend(self.rows(important))
        elif important:
            lines.append(f"Details are in the private dependency alerts. {self.counts(important)}")
        rest = self.findings.keys() - important
        if lines and rest:
            lines.append(f"Also open: {self.counts(rest)}. Those are listed on {DASHBOARD}.")
        if lines:
            lines.append(HELP)
        return "\n\n".join(lines), bool(serious)

    def render_default(self, private):
        """Everything still open on the default branch, for the Dependency Dashboard."""
        lines = self.problems(private)
        if self.findings:
            serious = self.serious()
            if serious:
                lines.append(f"**{len(serious)} critical or high advisories have a fix.** "
                             "Merge the matching Renovate PR, or update the package or image by hand. "
                             "For a vendor image, a fixed package may still be waiting on the vendor's next image.")
            lines.append(f"Open advisories: {self.counts()}")
            if private:
                lines.extend(self.rows(self.findings.keys()))
        if self.accepted and private:
            lines.append("<details><summary>Accepted in .trivyignore.yaml "
                         f"({len(self.accepted)})</summary>\n\n" +
                         "\n".join(f"- `{safe(s)}` `{safe(p)}` {safe(a)} {safe(n)}"
                                   for s, p, a, n in sorted(self.accepted)) + "\n\n</details>")
        if private and (self.checked or self.images_scanned):
            lines.append("Checked " + ", ".join(
                f"`{safe(s)}`" for s in sorted(self.checked | self.images_scanned)) + ".")
        # A fingerprint of what needs attention. The publisher posts a notice
        # only when this set gains something, never because another week passed.
        if lines:
            lines.append(HELP)
        attention = sorted(
            [hashlib.sha256(repr(k).encode()).hexdigest()[:12] for k in self.serious()] +
            [hashlib.sha256(e.encode()).hexdigest()[:12] for e in self.errors] +
            [hashlib.sha256(s.encode()).hexdigest()[:12] for s in self.secrets])
        return "\n\n".join(lines), attention


def run(directory, build, built_images):
    with chdir(directory):
        report = Report()
        paths = {Path(name) for name in subprocess.check_output(
            ["git", "ls-files", "-z"], text=True).split("\0") if name and not Path(name).is_symlink()}
        try:
            report.collect(repository())
            report.check_files(paths)
        except (subprocess.CalledProcessError, OSError, ValueError, KeyError):
            report.errors.append("Could not scan the repository. Check the lockfiles and Trivy database access.")
        try:
            report.images(paths, build, built_images)
        except (ValueError, KeyError, TypeError):
            report.errors.append("Check the Compose build settings and the built-images JSON list.")
        return report


def main():
    private = os.getenv("PRIVATE") == "true"
    pr = os.getenv("GITHUB_EVENT_NAME") == "pull_request"
    # A project clearing an old backlog can report fixable advisories without failing.
    gate = os.getenv("FAIL_ON_VULN", "true") == "true"
    report = run("source", os.getenv("BUILD", ""), os.getenv("BUILT_IMAGES", ""))
    if pr:
        body, serious = report.render_pr(private)
        attention = []
    else:
        (body, attention), serious = report.render_default(private), False
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("report=" + json.dumps(body, ensure_ascii=False), file=out)
        print("attention=" + json.dumps(attention), file=out)
    if report.errors or report.secrets or (serious and gate):
        print("::error::" + ("Possible credential exposed. Remove and rotate it." if report.secrets
                             else f"Incomplete security check. {safe(report.errors[0])}" if report.errors
                             else "A critical or high advisory has a fix. See the PR comment."))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
