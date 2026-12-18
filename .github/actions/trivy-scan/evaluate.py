"""Parse a Trivy JSON report, append a Markdown summary, and enforce failure policy."""

from __future__ import annotations

import json
import os
import pathlib
import sys

BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}
MAX_ROWS = 50


def write_output(name: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def append_summary(text: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)


def load_findings(report_path: pathlib.Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Trivy report root must be a JSON object")
    if "SchemaVersion" not in data and "Results" not in data:
        raise ValueError("Trivy report missing both 'SchemaVersion' and 'Results'")
    results = data.get("Results")
    if results is not None and not isinstance(results, list):
        raise ValueError("Trivy report 'Results' must be a list or null")

    vulns: list[dict[str, str]] = []
    secrets: list[dict[str, str]] = []
    for result in data.get("Results") or []:
        target = str(result.get("Target") or "")
        for item in result.get("Vulnerabilities") or []:
            severity = str(item.get("Severity") or "").upper()
            if severity not in BLOCKING_SEVERITIES:
                continue
            vulns.append(
                {
                    "severity": severity,
                    "id": str(item.get("VulnerabilityID") or ""),
                    "package": str(item.get("PkgName") or ""),
                    "installed": str(item.get("InstalledVersion") or ""),
                    "fixed": str(item.get("FixedVersion") or ""),
                    "target": target,
                }
            )
        for item in result.get("Secrets") or []:
            secrets.append(
                {
                    "severity": str(item.get("Severity") or ""),
                    "rule": str(item.get("RuleID") or ""),
                    "target": target,
                    "line": str(item.get("StartLine") or ""),
                }
            )
    return vulns, secrets


def render_summary(
    label: str,
    mode: str,
    vulns: list[dict[str, str]],
    secrets: list[dict[str, str]],
    scanned_secrets: bool,
) -> str:
    heading = f"### {label}"
    if mode == "vendor":
        heading += " (informational — updated by Renovate)"
    elif mode == "report":
        heading += " (report-only for vulnerabilities)"

    lines = [heading]
    if secrets:
        lines.append(f"\n**{len(secrets)} potential secret(s) found** (always fails):\n")
        lines.append("| Severity | Rule | File | Line |\n|---|---|---|---|")
        for secret in secrets[:MAX_ROWS]:
            lines.append(
                f"| {secret['severity']} | `{secret['rule']}` | `{secret['target']}` | {secret['line']} |"
            )
        if len(secrets) > MAX_ROWS:
            lines.append(f"\n*…and {len(secrets) - MAX_ROWS} more.*")

    if vulns:
        if mode == "vendor":
            lines.append(
                f"\n**{len(vulns)} HIGH/CRITICAL finding(s)** with upstream fixes "
                "(may not yet be shipped by the vendor). Reported without blocking PRs:\n"
            )
        else:
            lines.append(f"\n**{len(vulns)} fixable HIGH/CRITICAL vulnerability(ies) found:**\n")
        lines.append("| Severity | ID | Package | Installed | Fixed | Target |\n|---|---|---|---|---|---|")
        for vuln in vulns[:MAX_ROWS]:
            lines.append(
                f"| {vuln['severity']} | `{vuln['id']}` | `{vuln['package']}` "
                f"| `{vuln['installed']}` | `{vuln['fixed']}` | `{vuln['target']}` |"
            )
        if len(vulns) > MAX_ROWS:
            lines.append(f"\n*…and {len(vulns) - MAX_ROWS} more.*")

    if not vulns and not secrets:
        if scanned_secrets:
            lines.append("\nNo fixable HIGH/CRITICAL vulnerabilities or secrets found.")
        else:
            lines.append("\nNo fixable HIGH/CRITICAL vulnerabilities found.")

    return "\n".join(lines) + "\n\n"


def main() -> int:
    label = os.environ["LABEL"]
    mode = os.environ.get("MODE", "gate")
    if mode not in {"gate", "report", "vendor"}:
        raise ValueError(f"Unsupported mode: {mode!r}")

    report_path = pathlib.Path(os.environ["REPORT_PATH"])
    if not report_path.exists():
        append_summary(
            f"### {label}: scan error\n"
            "Trivy did not produce a report. Check the logs — do **not** add an exception.\n\n"
        )
        return 1

    try:
        vulns, secrets = load_findings(report_path)
    except Exception as exc:
        append_summary(
            f"### {label}: scan error\n"
            f"Invalid Trivy report ({exc}). Check the logs.\n\n"
        )
        return 1

    scanners = {s.strip() for s in os.environ.get("SCANNERS", "vuln").split(",") if s.strip()}
    append_summary(render_summary(label, mode, vulns, secrets, scanned_secrets="secret" in scanners))
    has_findings = bool(secrets or (vulns and mode != "vendor"))
    write_output("has-findings", "true" if has_findings else "false")

    if secrets:
        return 1
    if vulns and mode == "gate":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
