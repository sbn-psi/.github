"""Write the scan result where people already look.

- On a PR: one bot comment, updated in place. No comment until there is something to show.
- On the default branch: one bot comment on Renovate's Dependency Dashboard issue,
  updated in place. A short new comment (which notifies watchers and the optional
  team) is posted only when something new needs attention.
"""

import json
import os
import re
import subprocess

MARK = "<!-- sbn-psi-security -->"
NOTICE = "<!-- sbn-psi-security-notice -->"
LEGACY_TITLE = "Security maintenance"
LIMIT = 65000


def api(path, method="GET", **data):
    cmd = ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}", "--method", method]
    if method == "GET":
        pages = json.loads(subprocess.check_output([*cmd, "--paginate", "--slurp"]))
        return [item for page in pages for item in page]
    subprocess.run([*cmd, "--input", "-", "--silent"], input=json.dumps(data), text=True, check=True)


def ours(items, mark=MARK):
    return next((item for item in items if item["user"]["login"] == "github-actions[bot]"
                 and (item.get("body") or "").startswith(mark)), None)


def fit(body):
    if len(body) > LIMIT:
        body = body[:LIMIT - 200] + "\n\n</details>\n\n**The list is longer than a GitHub comment allows.** Run Trivy locally for the rest."
    return body


def dashboard():
    issues = api("issues?state=open&per_page=100")
    return next((i for i in issues if "pull_request" not in i and i["user"]["type"] == "Bot"
                 and i["title"] == "Dependency Dashboard"), None)


def attention_of(body):
    found = re.search(r"<!-- attention: (\[.*?\]) -->", body or "")
    return set(json.loads(found[1])) if found else set()


def update_pr(pr, report):
    comments = f"issues/{int(pr)}/comments"
    comment = ours(api(comments + "?per_page=100"))
    if not report:
        if comment and "No critical or high advisories" not in comment["body"]:
            api(f"issues/comments/{comment['id']}", "PATCH",
                body=f"{MARK}\n### Security check\n\nNo critical or high advisories in the latest commit.")
        return
    body = fit(f"{MARK}\n### Security check\n\n{report}")
    if not comment:
        api(comments, "POST", body=body)
    elif comment["body"] != body:
        api(f"issues/comments/{comment['id']}", "PATCH", body=body)


def update_default(report, attention, sha, notify):
    issue = dashboard()
    if not issue:
        raise SystemExit("Renovate's Dependency Dashboard issue is not open. It appears after Renovate's "
                         "first run on this repository. Rerun this check once it exists.")
    path = f"issues/{issue['number']}/comments"
    comments = api(path + "?per_page=100")
    comment = ours(comments)
    body = fit(f"{MARK}\n### Security check of the default branch\n\n"
               f"Checked `{sha[:12]}`. This comment is updated after every check.\n\n"
               f"{report or 'Nothing open.'}") + f"\n\n<!-- attention: {json.dumps(attention)} -->"
    new = set(attention) - attention_of(comment and comment["body"])
    if not comment:
        api(path, "POST", body=body)
    elif comment["body"] != body:
        api(f"issues/comments/{comment['id']}", "PATCH", body=body)
    # Editing a comment notifies nobody. Post a short notice when something new
    # needs attention, never simply because another week passed.
    if new:
        who = f"{notify} " if notify else ""
        api(path, "POST", body=f"{NOTICE}\n{who}The security check of `{sha[:12]}` found "
                               f"{len(new)} new item(s) that need attention. See the security comment above.")

    # Earlier versions kept a separate issue. Close it so there is one place to look.
    for old in api("issues?state=open&creator=github-actions%5Bbot%5D&per_page=100"):
        if old["title"] == LEGACY_TITLE and "pull_request" not in old:
            api(f"issues/{old['number']}/comments", "POST",
                body=f"Security results now appear on #{issue['number']}.")
            api(f"issues/{old['number']}", "PATCH", state="closed")


if __name__ == "__main__":
    raw = os.environ.get("REPORT")
    if os.environ["RESULT"] != "success" and not raw:
        report = "**Scan incomplete.** The scan job stopped before it produced a report. Rerun CI."
    else:
        report = json.loads(raw) if raw else ""
    pr = os.environ.get("PR")
    sha = os.environ["GITHUB_SHA"]
    if pr:
        update_pr(pr, report)
    else:
        head = subprocess.check_output(
            ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/commits/HEAD", "--jq", ".sha"], text=True)
        if head.strip() != sha:
            print("The default branch has moved. A newer check will update the dashboard.")
            raise SystemExit(0)
        attention = json.loads(os.environ.get("ATTENTION") or "[]")
        if not raw:
            attention = ["incomplete"]
        update_default(report, attention, sha, os.environ.get("NOTIFY", "").strip())
