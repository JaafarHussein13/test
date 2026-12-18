"""Post a PR review with inline comments for findings introduced by this PR.

Behavior:
- findings inside the PR diff  -> inline review comments at file:line
- findings outside the diff    -> listed in the review body (pre-existing)
- inline comments are capped at 10 (GitHub review size and rate limits);
  the overflow is listed in the review body with explicit counts, so no
  finding is dropped
- verdict BLOCK -> event REQUEST_CHANGES, otherwise COMMENT
- one batched review per run; on a failed POST the full payload is saved to
  gate-reports/pr-review-payload.json (location from paths.py) so the review
  text is not lost

Why a REST bot instead of the SARIF upload action: code scanning via SARIF
requires Code Security on private repos (an org setting) and moves the
decision into GitHub's UI; this bot works on any repo with
`pull-requests: write` and keeps the decision in the engine. API contract:
POST /repos/{owner}/{repo}/pulls/{n}/reviews with
{commit_id, event, body, comments:[{path, line, body}]}. `side` is omitted;
it defaults to RIGHT, which is correct for findings on new-file lines (the
only lines a scan of the checked-out tree can flag). A comment's path must
be part of the PR's diff or GitHub answers 422, which is why the
inline/body split is computed from the PR's changed lines first.
Limitation: the POST itself runs only against a real pull request; the
payload construction and diff math are unit-tested offline in
tests/test_engine.py.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths

import requests

API = "https://api.github.com"
INLINE_CAP = 10


def _env():
    """Read Actions environment in one place (unit tests set these too)."""
    env = {
        "REPO": os.environ["GITHUB_REPOSITORY"],      # "owner/name", set by Actions
        "PR": int(os.environ["PR_NUMBER"]),
        "TOKEN": os.environ["GH_TOKEN"],
        "SHA": os.environ.get("GITHUB_SHA"),
    }
    env["HDR"] = {"Authorization": f"Bearer {env['TOKEN']}",
                  "Accept": "application/vnd.github+json"}
    return env


def gh(url, env, **kw):
    r = requests.get(f"{API}{url}", headers=env["HDR"], **kw)
    r.raise_for_status()
    return r


def pr_files(env):
    files, page = [], 1
    while True:
        batch = gh(f"/repos/{env['REPO']}/pulls/{env['PR']}/files",
                   env, params={"per_page": 100, "page": page}).json()
        files += batch
        if len(batch) < 100:
            return files
        page += 1


def changed_lines(f):
    """Parse the unified-diff 'patch' into a set of new-file line numbers.

    The `@@ -a,b +c,d @@` hunk header gives the new-file start line c;
    context and '+' lines advance it, '-' lines advance nothing, and '+'
    lines are recorded. The ',d' count in the header must not leak into the
    start line (a plain split() gets this wrong; caught by
    tests/test_engine.py). A renamed/deleted file has no patch -> empty set
    -> its findings land in the review body instead of a bogus 422.
    """
    lines, new = set(), None
    for ln in (f.get("patch") or "").splitlines():
        if ln.startswith("@@"):
            m = re.search(r"@@ -\d+(?:,\d+)? \+(\d+)", ln)
            new = int(m.group(1)) if m else None
        elif new is not None and not ln.startswith("-"):
            if ln.startswith("+"):
                lines.add(new)
            new += 1
    return lines


def split_findings(report, cmap):
    """Split non-waived findings into (inline, pre-existing) via the PR diff."""
    inline, body_findings = [], []
    for f in report["findings"]:
        if f["waived"]:
            continue
        if f["file"] in cmap and f["line"] in cmap[f["file"]]:
            inline.append(f)
        else:
            body_findings.append(f)
    return inline, body_findings


def build_review(report, inline, body_findings, env):
    """Build the batched review. All introduced findings are reported: the
    first INLINE_CAP as inline comments, the rest in the body table with
    explicit counts."""
    blocking = report["verdict"] == "BLOCK"
    inline_capped = inline[:INLINE_CAP]
    overflow = inline[INLINE_CAP:]
    rows = list(body_findings) + overflow
    table = "\n".join(
        f"| {f['severity']} | {f['layer']} | `{f['file']}:{f['line']}` | {f['title']} |"
        for f in rows) or "—"
    overflow_note = (" (over the inline cap — listed here instead)"
                     if overflow else "")
    body = (
        f"## Secure Code Gate — {report['verdict']}\n\n"
        f"{len(inline)} finding(s) introduced by this PR — "
        f"{len(inline_capped)} of {len(inline)} received inline comments"
        f"{' (cap: ' + str(INLINE_CAP) + ')' if overflow else ''}.\n\n"
        f"### Pre-existing findings (not introduced here){overflow_note}\n"
        f"| Severity | Layer | Location | Title |\n|---|---|---|---|\n{table}\n\n"
        f"_Verdict `{report['verdict']}` — "
        f"{'this PR cannot merge until blocking findings are fixed.'
            if blocking else 'no blocking findings.'}_")
    comments = [{
        "path": f["file"], "line": max(f["line"], 1),
        "body": (f"**{f['severity'].upper()}** — {f['title']} "
                 f"({f['scanner']} / {f['rule_id']}, {f['cwe'] or 'no CWE'})\n\n"
                 f"{f['description']}\n\n**Fix:** {f['remediation']}")
    } for f in inline_capped]
    return {"commit_id": env["SHA"], "body": body,
            "event": "REQUEST_CHANGES" if blocking else "COMMENT",
            "comments": comments}


def main():
    report_path = paths.reports_file("gate-report.json")
    if not os.path.exists(report_path):
        # missing artifact: clean config error, no stack trace
        print(f"CONFIG ERROR: {report_path} not found — the gate step did not "
              f"run or the artifact download failed. No review posted.",
              file=sys.stderr)
        return 2
    try:
        env = _env()
    except (KeyError, ValueError) as exc:      # missing/malformed Actions env
        # same clean config error outside Actions, no stack trace
        print(f"CONFIG ERROR: PR-review environment incomplete ({exc!r}) — "
              f"set GITHUB_REPOSITORY, PR_NUMBER and GH_TOKEN exactly like "
              f"the gate.yml review job does. No review posted.",
              file=sys.stderr)
        return 2
    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
    cmap = {f["filename"]: changed_lines(f) for f in pr_files(env)}
    inline, body_findings = split_findings(report, cmap)
    payload = build_review(report, inline, body_findings, env)
    r = requests.post(f"{API}/repos/{env['REPO']}/pulls/{env['PR']}/reviews",
                      headers=env["HDR"], json=payload)
    print("review status:", r.status_code, r.text[:400])
    if r.status_code >= 300:
        # keep the complete review text even when the API rejects it
        payload_path = paths.reports_file("pr-review-payload.json")
        paths.ensure_dir(paths.REPORTS_DIR)
        with open(payload_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"full review payload saved to {payload_path}",
              file=sys.stderr)
    r.raise_for_status()
    return 0


if __name__ == "__main__":
    sys.exit(main())
