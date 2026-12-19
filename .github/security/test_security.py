"""Exercise file discovery, the PR comparison and publishing without posting to GitHub."""

import json
import os
import shutil
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

import publish
import scan


def advisory(pkg="example", vid="TEST-1", severity="HIGH", fix="2.0", version="1.0"):
    return {"Severity": severity, "PkgName": pkg, "VulnerabilityID": vid,
            "InstalledVersion": version, "FixedVersion": fix}


def result(*vulns, target="requirements.txt"):
    return {"SchemaVersion": 2, "Results": [{"Target": target, "Vulnerabilities": list(vulns)}]}


def report(*vulns, image=None, **kwargs):
    r = scan.Report()
    if image:
        r.collect(result(*vulns, target="os"), f"{image} abc", key=scan.repo_name(image))
    else:
        r.collect(result(*vulns, **kwargs))
    return r


class PullRequestTests(unittest.TestCase):
    def test_fixable_critical_after_the_pr_is_red_and_named(self):
        body, red = report(advisory("pkg", "NEW-1", "CRITICAL", "3.1"), advisory("b", "M-1", "MEDIUM")).render_pr(True)
        self.assertTrue(red)
        self.assertIn("NEW-1", body)
        self.assertIn("fixed in 3.1", body)
        self.assertNotIn("M-1", body)
        self.assertIn("Also open: Medium 1", body)

    def test_unfixed_high_is_listed_but_not_red(self):
        body, red = report(advisory(severity="HIGH", fix="")).render_pr(True)
        self.assertFalse(red)
        self.assertIn("no fix yet", body)

    def test_vendor_image_package_fix_is_shown_as_needing_a_new_image(self):
        body, red = report(advisory("openssl", "OS-1", "CRITICAL", "3.0.9"), image="mongo:7@sha256:aaa").render_pr(True)
        self.assertTrue(red)
        self.assertIn("package fix", body)

    def test_only_low_and_medium_means_no_comment(self):
        self.assertEqual(report(advisory(severity="MEDIUM")).render_pr(True), ("", False))

    def test_coverage_gaps_stay_on_the_dashboard(self):
        r = scan.Report()
        r.gaps = {"some gap"}
        self.assertEqual(r.render_pr(True), ("", False))
        self.assertIn("some gap", r.render_default(True)[0])

    def test_public_pr_hides_identifiers(self):
        body, _ = report(advisory(severity="CRITICAL")).render_pr(False)
        self.assertNotIn("TEST-1", body)
        self.assertIn("Critical 1", body)


class DefaultBranchTests(unittest.TestCase):
    def test_lists_open_and_accepted_items_and_a_stable_fingerprint(self):
        r = report(advisory(severity="CRITICAL"), advisory("b", "LOW-1", "LOW"))
        r.collect({"SchemaVersion": 2, "Results": [{"Target": "package-lock.json", "ExperimentalModifiedFindings": [
            {"Type": "vulnerability", "Statement": "not reachable", "Finding": advisory("c", "ACC-1")}]}]})
        body, attention = r.render_default(private=True)
        self.assertIn("1 critical or high advisories have a fix", body)
        self.assertIn("LOW-1", body)
        self.assertIn("Accepted in .trivyignore.yaml (1)", body)
        self.assertIn("not reachable", body)
        self.assertEqual(len(attention), 1)
        self.assertEqual(attention, r.render_default(private=True)[1])

    def test_scan_failure_and_unfixed_finding_are_distinct(self):
        r = report(advisory(severity="CRITICAL", fix=""), image="db:1")
        with patch.object(scan, "scan", side_effect=ValueError):
            r.image("api:ci", local=True)
        body, attention = r.render_default(private=True)
        self.assertIn("Scan incomplete", body)
        self.assertIn("no fix yet", body)
        self.assertIn("api:ci", body)
        self.assertEqual(len(attention), 1)

    def test_secret_value_never_leaves_the_scanner(self):
        r = report(advisory())
        r.collect({"SchemaVersion": 2, "Results": [
            {"Target": "settings.env", "Secrets": [{"Match": "sensitive", "Code": "sensitive"}]}]})
        self.assertNotIn("sensitive", r.render_default(True)[0])
        self.assertNotIn("settings.env", r.render_default(False)[0])
        self.assertNotIn("TEST-1", r.render_default(False)[0])

    def test_invalid_result_is_not_clear(self):
        for value in ({}, {"SchemaVersion": 2, "Results": {}}):
            with self.assertRaises(ValueError):
                scan.Report().collect(value)

    def test_image_names_compare_by_repository(self):
        self.assertEqual(scan.repo_name("mongo:7@sha256:abc"), "mongo")
        self.assertEqual(scan.repo_name("registry:5000/team/app:1.2"), "registry:5000/team/app")
        self.assertEqual(scan.repo_name("registry:5000/team/app"), "registry:5000/team/app")


class DiscoveryTests(unittest.TestCase):
    def test_base_and_builder_images_use_resolved_digests(self):
        base = {"URI": "pkg:docker/alpine@3.22?platform=linux%2Famd64", "Digests": ["sha256:" + "a" * 64]}
        tools = {"URI": "pkg:docker/ghcr.io/owner/tool@1.0?digest=sha256%3Abbb", "Digests": ["sha256:" + "b" * 64]}
        record = {"Materials": [base, tools, base, {"URI": "git+https://example.org/a.git"}]}
        with patch.object(scan, "read_json", return_value=record):
            self.assertEqual(scan.build_inputs(["first", "second"]),
                             {"alpine:3.22@sha256:" + "a" * 64, "ghcr.io/owner/tool:1.0@sha256:" + "b" * 64})
        with self.assertRaises(ValueError):
            scan.build_inputs([])

    def test_missing_build_records_are_visible(self):
        with patch.dict(os.environ, RUNNER_ENVIRONMENT="github-hosted"):
            r = scan.Report()
            with patch.object(scan, "scan", return_value=result(advisory())), \
                    patch.object(scan.subprocess, "run"), \
                    patch.object(scan.subprocess, "check_output", return_value=""):
                r.images(set(), "make image", '["web:ci"]')
            self.assertIn("Image web:ci", r.images_scanned)
            self.assertIn("build records unavailable", str(r.gaps))

    def test_build_and_image_list_go_together(self):
        r = scan.Report()
        r.images(set(), "", '["web:ci"]')
        self.assertIn("Set build and built-images together", str(r.errors))

    @unittest.skipUnless(shutil.which("docker"), "Needs the Compose CLI only")
    def test_custom_build_keeps_compose_images_and_overlays(self):
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            Path("compose.yaml").write_text(
                'services:\n  web:\n    build: .\n    environment:\n      - KEY=${KEY:?missing}\n'
                '  worker:\n    build:\n      context: .\n      target: worker\n'
                '  db:\n    image: postgres:16\n  other:\n    image: ${EXTERNAL_IMAGE:-other:local}\n')
            Path("dev").mkdir()
            Path("dev/docker-compose.dev.yml").write_text(
                "services:\n  db:\n    image: postgres:16\n  cache:\n    image: redis:7\n")
            Path("dev/Dockerfile").touch()
            r = scan.Report()
            real_run = scan.subprocess.run
            with patch.object(r, "image") as image, patch.object(
                    scan.subprocess, "run", side_effect=lambda cmd, **kw: None if cmd[0] == "bash" else real_run(cmd, **kw)):
                r.images(set(Path(".").rglob("*")), "make image", '["web:ci"]')
            self.assertEqual([c.args[0] for c in image.call_args_list], ["web:ci", "postgres:16", "redis:7"])
            self.assertEqual([c.kwargs["local"] for c in image.call_args_list], [True, False, False])
            self.assertFalse(r.errors)
            self.assertIn("EXTERNAL_IMAGE", str(r.gaps))
            self.assertIn("dev/Dockerfile", str(r.gaps))
            self.assertIn("worker", str(r.gaps))
            self.assertNotIn("/ web", str(r.gaps))

    def test_default_dockerfile_build_and_scan(self):
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp), patch.dict(os.environ, RUNNER_ENVIRONMENT="self-hosted"):
            Path("Dockerfile").touch()
            r = scan.Report()
            with patch.object(scan.subprocess, "run") as build, patch.object(r, "image") as image:
                r.images({Path("Dockerfile")})
            tag = f"app:{Path.cwd().name}"
            build.assert_called_once_with(["docker", "build", "--pull", "-t", tag, "."], check=True)
            image.assert_called_once_with(tag, local=True, label="Image Dockerfile")
            self.assertFalse(r.errors or r.gaps)

    def test_workspace_and_vendor_metadata_need_coverage(self):
        r = scan.Report()
        r.check_files({Path("vendor/pkg/package.json"), Path("uv.lock"), Path("site/library.min.js")})
        self.assertIn("vendor/pkg/package.json", str(r.gaps))
        self.assertIn("site/library.min.js", str(r.gaps))
        self.assertIn("uv.lock", str(r.gaps))

    @unittest.skipUnless(shutil.which("trivy"), "Trivy is needed for the file discovery test")
    def test_nested_dev_requirements_npm_dev_dependency_and_ignore_file(self):
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            Path("sub").mkdir()
            Path("sub/requirements-dev.txt").write_text("example-package==1.0.0\n")
            Path("package-lock.json").write_text(json.dumps({
                "name": "test", "lockfileVersion": 3,
                "packages": {"": {"devDependencies": {"example": "1.0.0"}},
                             "node_modules/example": {"version": "1.0.0", "dev": True}}}))
            Path(".trivyignore.yaml").write_text("vulnerabilities:\n  - id: TEST-0\n    statement: example\n")
            data = scan.repository()
            packages = {r["Target"]: [p["Name"] for p in r.get("Packages", [])] for r in data["Results"]}
            self.assertIn("example-package", packages["sub/requirements-dev.txt"])
            self.assertIn("example", packages["package-lock.json"])


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.issues = [{"number": 9, "title": "Dependency Dashboard", "user": {"type": "Bot", "login": "renovate[bot]"}}]
        self.comments = []
        self.writes = []
        fake = patch.object(publish, "api", self.api)
        fake.start()
        self.addCleanup(fake.stop)

    def api(self, path, method="GET", **data):
        if method == "GET":
            return [dict(i) for i in (self.issues if path.startswith("issues?") else self.comments)]
        self.writes.append((path, method, data.get("body", "")))
        if method == "POST" and path.endswith("/comments"):
            self.comments.append({"id": len(self.comments) + 1, "user": {"login": "github-actions[bot]"}, **data})
        elif method == "PATCH" and path.startswith("issues/comments/"):
            next(c for c in self.comments if c["id"] == int(path.rsplit("/", 1)[1])).update(data)

    def posts(self):
        return [w for w in self.writes if w[1] == "POST"]

    def test_dashboard_comment_is_updated_and_notices_only_new_items(self):
        publish.update_default("Open advisories: High 1", ["a"], "aaa", "@sbn-psi/team")
        self.assertEqual(len(self.posts()), 2)
        self.assertIn("@sbn-psi/team", self.posts()[1][2])
        publish.update_default("Open advisories: High 1", ["a"], "bbb", "@sbn-psi/team")
        self.assertEqual(len(self.posts()), 2)
        publish.update_default("Open advisories: High 2", ["a", "b"], "ccc", "")
        self.assertEqual(len(self.posts()), 3)
        publish.update_default("", [], "ddd", "")
        self.assertEqual(len(self.posts()), 3)
        self.assertIn("Nothing open", self.comments[0]["body"])

    def test_missing_dashboard_fails_with_a_plain_reason(self):
        self.issues = []
        with self.assertRaises(SystemExit) as stop:
            publish.update_default("x", [], "aaa", "")
        self.assertIn("Dependency Dashboard", str(stop.exception))

    def test_legacy_issue_is_closed_with_a_pointer(self):
        self.issues.append({"number": 4, "title": "Security maintenance", "user": {"type": "Bot"}})
        publish.update_default("", [], "aaa", "")
        self.assertIn(("issues/4", "PATCH", ""), self.writes)

    def test_human_comments_are_never_edited(self):
        self.comments.append({"id": 50, "user": {"login": "person"}, "body": publish.MARK})
        publish.update_default("x", [], "aaa", "")
        self.assertNotIn("issues/comments/50", [w[0] for w in self.writes])

    def test_pr_comment_only_when_something_changed(self):
        publish.update_pr("7", "")
        self.assertFalse(self.writes)
        publish.update_pr("7", "High 1")
        publish.update_pr("7", "")
        self.assertEqual([w[:2] for w in self.writes], [("issues/7/comments", "POST"), ("issues/comments/1", "PATCH")])
        self.assertIn("No critical or high advisories", self.comments[0]["body"])

    def test_long_reports_keep_the_fingerprint(self):
        publish.update_default("x" * 70000, ["a"], "aaa", "")
        publish.update_default("x" * 70000, ["a"], "bbb", "")
        self.assertLessEqual(len(self.comments[0]["body"]), 65536)
        self.assertEqual(len(self.posts()), 2)


if __name__ == "__main__":
    unittest.main()
