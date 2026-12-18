"""Unified report renderer: severity-ordered table with a remediation
column, waived-findings section, per-layer timing, toolchain attestation.

The attestation header pins what produced the report: tool versions,
commit and UTC time.
"""
import datetime
import json
import os
import subprocess

ORDER = ["critical", "high", "medium", "low"]


def attestation():
    """Record the gate's git SHA + UTC time into every report header."""
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        sha = "unknown"
    return {"commit": sha,
            "utc_time": datetime.datetime.now(datetime.timezone.utc)
                        .strftime("%Y-%m-%dT%H:%M:%SZ")}


def fmt_tools(tools):
    return ", ".join(f"{k} {v}" for k, v in (tools or {}).items())


def write_json(data, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def pip_audit_crosscheck(pip_audit_path, findings):
    """SCA cross-check: pip-audit vs trivy.

    The engine consumes trivy's JSON; pip-audit is the independent second
    advisory database, run in CI. The section lists where the two agree and
    where they differ; disagreement is reported, not resolved.

    Returns markdown lines, or None when the pip-audit report is absent
    (local runs without the CI cross-check step): the report then has no
    cross-check section.
    """
    if not os.path.exists(pip_audit_path):
        return None
    try:
        with open(pip_audit_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError:
        data = None                      # cross-check is advisory; never fatal
    # pip-audit 1.x wrote a top-level list; pip-audit 2.x writes
    # {"dependencies": [...], "fixes": [...]}: accept both.
    if isinstance(data, dict):
        data = data.get("dependencies") or []
    pip_cves, packages = set(), set()
    for row in data or []:
        if not isinstance(row, dict):
            continue
        vulns = row.get("vulns") or []
        if vulns:
            packages.add(row.get("name", "?"))
        for v in vulns:
            ids = {v.get("id", "")} | set(v.get("aliases") or [])
            pip_cves |= {i for i in ids if i.startswith("CVE-")}
    trivy_cves = {f["rule_id"] for f in findings if f["layer"] == "sca"}

    lines = ["", "## SCA cross-check (pip-audit vs trivy)"]
    if not pip_cves:
        lines.append("- pip-audit reported no known vulnerabilities for the "
                     "scanned requirements.")
        return lines
    both, pip_only = pip_cves & trivy_cves, pip_cves - trivy_cves
    trivy_only = trivy_cves - pip_cves
    lines.append(
        f"- pip-audit flagged {len(pip_cves)} CVE advisory(ies) across "
        f"{len(packages)} package(s).")
    lines.append(f"- Found by BOTH advisory DBs: {', '.join(sorted(both)) or '—'}")
    lines.append(
        "- pip-audit only (not in the trivy results the engine consumes — "
        "review manually): " + (", ".join(sorted(pip_only)) or "—"))
    lines.append(
        "- trivy only: " + (", ".join(sorted(trivy_only)) or "—"))
    lines.append(
        "- The engine consumes trivy's JSON (decision #3); pip-audit is the "
        "independent second opinion. Disagreement is reported, never silently "
        "resolved.")
    return lines


def render_md(findings, blocking, warning, tools, att, timings, scan_ms=None,
              crosscheck=None):
    """Render the Markdown report: verdict header, severity-ordered table,
    waived section, timing table, optional SCA cross-check section."""
    verdict = "BLOCK" if blocking else ("WARN" if warning else "PASS")
    waived_ct = sum(1 for f in findings if f["waived"])
    lines = [
        "# Secure Code Gate — unified report", "",
        f"*Toolchain attestation:* {fmt_tools(tools)} · "
        f"commit {att['commit']} · {att['utc_time']}", "",
        f"**Verdict: {verdict}**  | findings: {len(findings)} total, "
        f"{waived_ct} waived, {len(blocking)} blocking, "
        f"{len(warning)} warning", "",
        "| Severity | Layer | Rule | Location | Title | Remediation |",
        "|---|---|---|---|---|---|",
    ]
    for f in sorted(findings,
                    key=lambda x: (ORDER.index(x["severity"]), x["layer"],
                                   x["file"], x["line"])):
        if f["waived"]:
            continue
        lines.append(
            f"| {f['severity']} | {f['layer']} | {f['rule_id']} | "
            f"`{f['file']}:{f['line']}` | {f['title']} | {f['remediation']} |")

    waived = [
        f"- `{f['fingerprint']}` {f['rule_id']} — {f['waiver']['reason']} "
        f"(owner {f['waiver']['owner']}, filed {f['waiver']['filed']}, "
        f"expires {f['waiver']['expires']})"
        for f in findings if f["waived"]]
    if waived:
        lines += ["", "## Waived findings (documented exceptions)"] + waived

    if timings:
        show_scan = bool(scan_ms)
        header = ("| Layer | scan ms | normalize ms | findings |"
                  if show_scan else "| Layer | normalize ms | findings |")
        sep = ("|---|---|---|---|" if show_scan else "|---|---|---|")
        lines += ["", "## Per-layer timing", "", header, sep]
        for k in timings:
            row = [k]
            if show_scan:
                row.append(str(scan_ms.get(k, "-")))
            row += [str(timings[k]),
                    str(sum(1 for f in findings if f["layer"] == k))]
            lines.append("| " + " | ".join(row) + " |")
    if crosscheck:
        lines += list(crosscheck)
    return "\n".join(lines) + "\n"
