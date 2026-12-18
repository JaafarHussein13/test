"""run_gate.py: pipeline entry point.

Reads the scanner JSON reports from gate-reports/ (see paths.py), normalizes
them, applies waivers, evaluates the policy, renders the reports, prints the
verdict and sets the exit code. Every output location is written
automatically: the transient reports into gate-reports/ and a date-stamped
copy of the unified report into docs/evidence/ — no directory has to be
created or moved by hand.

Exit codes: 0 = pass or warn (CI job green), 1 = BLOCK (CI job red),
2 = configuration error (message on stderr, no stack trace).
"""
import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import paths
from normalizers import (GateConfigError, normalize_gitleaks, normalize_semgrep,
                         normalize_trivy_misconfig, normalize_trivy_vuln)
from policy import evaluate_pol, load as load_policy
from report import attestation, pip_audit_crosscheck, render_md, write_json
from waivers import apply as apply_waivers

# Adding a scanner = one tuple here plus one normalizer in normalizers.py.
LAYERS = [
    ("secrets",   paths.reports_file("gitleaks.json"),        normalize_gitleaks),
    ("sast",      paths.reports_file("semgrep.json"),         normalize_semgrep),
    ("sca",       paths.reports_file("trivy-vuln.json"),      normalize_trivy_vuln),
    ("misconfig", paths.reports_file("trivy-misconfig.json"), normalize_trivy_misconfig),
]
DEFAULT_POLICY = "src/policy/policy.yaml"
DEFAULT_WAIVERS = "src/policy/waivers.yaml"


def _tool_versions():
    """Version strings for the report header.

    The first non-empty output line is taken as the version. Trivy prints
    "Version: x.y.z" first and advisory-DB metadata after it, so the last
    line would attest a download timestamp instead of a version.
    """
    out = {}
    for tool, cmd in [("semgrep", ["semgrep", "--version"]),
                      ("gitleaks", ["gitleaks", "version"]),
                      ("trivy", ["trivy", "--version"])]:
        try:
            raw = subprocess.check_output(
                cmd, text=True, stderr=subprocess.DEVNULL)
            lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
            out[tool] = lines[0] if lines else "unknown"
        except Exception:
            out[tool] = "not found"
    return out


def _scan_ms(outdir):
    """Per-layer scan timings written by the CI wrapper; empty if absent."""
    path = os.path.join(outdir, "scan-times.tsv")
    times = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    times[parts[0]] = int(parts[1])
    return times


def ingest(selected, outdir=paths.REPORTS_DIR):
    """Normalize the selected layers' scanner reports. Raises GateConfigError."""
    findings, timings = [], {}
    for name, default_in, norm in LAYERS:
        if selected and name not in selected:
            continue
        t0 = time.perf_counter()
        findings += norm(default_in)
        timings[name] = round((time.perf_counter() - t0) * 1000, 1)
    if not timings:
        raise GateConfigError("no layer selected (check --layer values)")
    return findings, timings


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="secure-code-gate",
        description="Unified security gate: ingest scanners, apply waivers, "
                    "evaluate policy, decide PASS/WARN/BLOCK.")
    ap.add_argument("--policy", default=DEFAULT_POLICY)
    ap.add_argument("--waivers", default=None,
                    help="override waivers file (default: policy.yaml's waivers_file)")
    ap.add_argument("--outdir", default=paths.REPORTS_DIR,
                    help="directory for the transient reports "
                         "(default: gate-reports; the evidence copy always "
                         "goes to docs/evidence)")
    ap.add_argument("--layer", action="append", choices=[l[0] for l in LAYERS],
                    help="run only these layers (default: all; repeatable)")
    args = ap.parse_args(argv)

    try:
        findings, timings = ingest(args.layer)
        pol = load_policy(args.policy)
        waiver_path = args.waivers or pol.get("waivers_file") or DEFAULT_WAIVERS
        findings = apply_waivers(findings, waiver_path)
        blocking, warning = evaluate_pol(pol, findings)
    except GateConfigError as exc:
        print(f"CONFIG ERROR (exit 2): {exc}", file=sys.stderr)
        return 2

    for i, f in enumerate(findings):
        f["id"] = f"{f['layer'].upper()[:4]}-{i + 1:03d}"

    verdict = "BLOCK" if blocking else ("WARN" if warning else "PASS")
    tools = _tool_versions()
    att = attestation()
    scan_ms = _scan_ms(paths.REPORTS_DIR)
    # The cross-check section only renders when a pip-audit report exists
    # (CI writes one; local runs without it omit the section).
    cross = pip_audit_crosscheck(paths.reports_file("pip-audit.json"), findings)

    os.makedirs(args.outdir, exist_ok=True)
    write_json({"verdict": verdict, "tools": tools, "attestation": att,
                "scan_ms": scan_ms, "timings_ms": timings, "findings": findings},
               os.path.join(args.outdir, "gate-report.json"))
    write_json({"verdict": verdict, "layer_ms": timings,
                "blocking": len(blocking), "warning": len(warning)},
               os.path.join(args.outdir, "metrics.json"))
    md = render_md(findings, blocking, warning, tools, att, timings, scan_ms,
                   crosscheck=cross)
    md_path = os.path.join(args.outdir, "gate-report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)

    # Evidence capture is part of the run, not a manual step: the unified
    # report lands in docs/evidence/ under its date-stamped name as soon as
    # it is rendered (also on BLOCK — evidence of a failure matters most).
    evidence = paths.save_evidence_copy(md_path, "gate-report")

    print(md)
    print(f"VERDICT: {verdict} | blocking={len(blocking)} "
          f"warning={len(warning)} | scan_ms={scan_ms} | "
          f"normalize_ms={timings}", file=sys.stderr)
    if evidence:
        print(f"evidence copy: {evidence}", file=sys.stderr)
    return 1 if blocking else 0     # exit 1 is what turns the CI job red


if __name__ == "__main__":
    sys.exit(main())
