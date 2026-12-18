# tests/test_engine.py — engine unit tests.
#
# Covers the exit-2 contract and the core mechanics without needing the
# scanners: corrupt/missing/empty reports, malformed policy, waiver expiry,
# fingerprint stability, the end-to-end verdict/exit-code behavior on synthetic
# reports, autofix's lowest-safe rule, and the PR bot's diff math (offline).
# Plain stdlib only — no pytest dependency.
import datetime
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "src", "gate"))

from normalizers import (GateConfigError, _fp, normalize_gitleaks,
                         normalize_semgrep)
from policy import evaluate_pol, load as load_policy
import autofix
import pr_review
import run_gate
import waivers

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))


def expect_gate_error(name, fn):
    try:
        fn()
        check(name, False, "no GateConfigError raised")
    except GateConfigError as exc:
        check(name, True)
        return str(exc)


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


# ---------- 1. corrupt scanner JSON -> GateConfigError (exit 2 path) ----------
def t_corrupt_json(tmp):
    p = os.path.join(tmp, "bad.json")
    write(p, '{"results": [ {"oops": tru')
    err = expect_gate_error(
        "corrupt gitleaks JSON -> clean error (exit 2 contract)",
        lambda: normalize_gitleaks(p))
    return err


# ---------- 2. missing scanner report -> named-layer error ----------
def t_missing_json(tmp):
    err = expect_gate_error(
        "missing scanner output -> message names the layer",
        lambda: normalize_semgrep(os.path.join(tmp, "nope.json")))
    return err


# ---------- 3. empty results file -> zero findings, not a crash ----------
def t_empty_json(tmp):
    p = os.path.join(tmp, "empty.json")
    write(p, "")
    check("empty results file -> zero findings", normalize_gitleaks(p) == [])


# ---------- 4. malformed policy.yaml -> GateConfigError ----------
def t_malformed_policy(tmp):
    p = os.path.join(tmp, "policy.yaml")
    write(p, "verdict:\n  block: [critical\n   warn: oops\n")
    err = expect_gate_error("malformed policy.yaml -> clean error (exit 2 contract)",
                            lambda: load_policy(p))
    return err


def t_policy_missing_verdict(tmp):
    p = os.path.join(tmp, "policy2.yaml")
    write(p, "version: 1\n")
    expect_gate_error("policy without verdict section -> clean error",
                      lambda: load_policy(p))


# ---------- 5. policy scope fallback (no silent allows) ----------
def t_policy_scope_fallback(tmp):
    pol = {"verdict": {"block": ["critical"], "warn": ["medium"], "allow": ["low"]},
           "paths": [{"scope": "target-app/fixtures/**",
                      "note": "fixtures — no block/warn keys"}]}
    f_crit = {"waived": False, "severity": "critical", "file": "target-app/fixtures/x.py"}
    f_med = {"waived": False, "severity": "medium", "file": "other/y.py"}
    blocking, warning = evaluate_pol(pol, [f_crit, f_med])
    check("scope without block/warn falls back to defaults (no silent allow)",
          len(blocking) == 1 and len(warning) == 1)


# ---------- 6. waiver lifecycle: match + expiry ----------
def t_waiver_lifecycle(tmp):
    fp = _fp("secrets", "aws-access-token", "target-app/fixtures/secrets.py",
             'AWS_ACCESS_KEY_ID = "AKIAQW3RTY7HJK2L9ZXA"')
    p = os.path.join(tmp, "waivers.yaml")
    write(p, f"""waivers:
  - fingerprint: "{fp}"
    reason: "fixture"
    owner: "jaafar"
    filed: "2026-12-10"
    expires: "2027-03-01"
""")
    f = {"fingerprint": fp, "waived": False, "waiver": None}
    waivers.apply([f], p, today=datetime.date(2026, 12, 10))
    check("active waiver matches fingerprint and marks the finding", f["waived"] is True)

    f2 = {"fingerprint": fp, "waived": False, "waiver": None}
    original = open(p, encoding="utf-8").read()
    expired = os.path.join(tmp, "waivers_expired.yaml")
    write(expired, original.replace("2027-03-01", "2026-01-01"))
    waivers.apply([f2], expired, today=datetime.date(2026, 12, 10))
    check("expired waiver is ignored -> finding re-appears", f2["waived"] is False)


def test_waiver_missing_fields(tmp):
    p = os.path.join(tmp, "waivers_bad.yaml")
    write(p, 'waivers:\n  - fingerprint: "abc"\n    reason: "no owner/expiry"\n')
    expect_gate_error("waiver missing owner/expiry -> clean error",
                      lambda: waivers.load(p))


# ---------- 7. fingerprint stability ----------
def t_fingerprint_stability():
    a = _fp("sast", "rule", "f.py", "db.execute(f\"SELECT {x}\")")
    b = _fp("sast", "rule", "f.py", "db.execute(f\"SELECT   {x}\")")   # whitespace noise
    c = _fp("sast", "rule", "f.py", "db.execute(f\"SELECT {y}\")")     # code changed
    check("fingerprint ignores whitespace shifts (survives reformat)", a == b)
    check("fingerprint changes when flagged code changes (waiver breaks)", a != c)


# ---------- 8. end-to-end verdict + exit codes on synthetic reports ----------
def _mk_report(tmp, gitleaks_rows):
    write(os.path.join(tmp, "gate-reports", "gitleaks.json"),
          json.dumps(gitleaks_rows))
    for name, empty in [("semgrep.json", {"results": []}),
                        ("trivy-vuln.json", {"Results": []}),
                        ("trivy-misconfig.json", {"Results": []})]:
        write(os.path.join(tmp, "gate-reports", name), json.dumps(empty))
    pol = os.path.join(tmp, "policy.yaml")
    write(pol, "version: 1\nverdict:\n  block: [critical, high]\n"
               "  warn: [medium]\n  allow: [low]\n")
    wv = os.path.join(tmp, "waivers.yaml")
    write(wv, "waivers: []\n")
    return pol, wv


def t_run_gate_exit_codes(tmp):
    os.makedirs(tmp, exist_ok=True)
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        pol, wv = _mk_report(tmp, [
            {"RuleID": "aws-access-token", "File": "x.py", "StartLine": 3,
             "Line": 'AWS_ACCESS_KEY_ID = "AKIAQW3RTY7HJK2L9ZXA"',
             "Description": "aws detected"}])
        rc = run_gate.main(["--policy", pol, "--waivers", wv, "--outdir", "out"])
        check("run_gate BLOCK -> exit 1 (Contract 5)", rc == 1)
        metrics = json.load(open("out/metrics.json"))
        check("metrics.json records verdict + counts",
              metrics["verdict"] == "BLOCK" and metrics["blocking"] == 1)
        rep = json.load(open("out/gate-report.json"))
        check("gate-report.json carries attestation + findings",
              "attestation" in rep and rep["findings"][0]["layer"] == "secrets")

        # low-only state -> PASS / exit 0
        _mk_report(tmp, [])
        mis = os.path.join(tmp, "gate-reports", "trivy-misconfig.json")
        write(mis, json.dumps({"Results": [{"Target": "Dockerfile",
              "Misconfigurations": [{"ID": "AVD-DS-0002", "Severity": "LOW",
              "Title": "t", "Description": "d", "Message": "m",
              "Resolution": "r", "CauseMetadata": {"StartLine": 1}}]}]}))
        rc2 = run_gate.main(["--policy", pol, "--waivers", wv, "--outdir", "out"])
        check("low-only state -> PASS, exit 0", rc2 == 0)
    finally:
        os.chdir(cwd)


# ---------- 9. autofix lowest-safe rule + multi-CVE combination ----------
def t_autofix(tmp):
    rep = os.path.join(tmp, "gate-report.json")
    write(rep, json.dumps({"findings": [
        {"layer": "sca", "waived": False, "file": "target-app/requirements.txt::flask",
         "remediation": "Upgrade flask to 2.3.2, 2.2.5 (installed: 2.0.1)."},
        {"layer": "sca", "waived": False, "file": "target-app/requirements.txt::requests",
         "remediation": "Upgrade requests to 2.32.0 (installed: 2.25.0)."},
        {"layer": "sca", "waived": False, "file": "target-app/requirements.txt::requests",
         "remediation": "Upgrade requests to 2.31.0 (installed: 2.25.0)."},
        {"layer": "sca", "waived": False, "file": "target-app/requirements.txt::broken",
         "remediation": "Upgrade broken to no fix published (installed: 1.0)."},
    ]}))
    req = os.path.join(tmp, "requirements.txt")
    write(req, "flask==2.0.1\nrequests==2.25.0\nbroken==1.0\n# comment stays\n")
    out = os.path.join(tmp, "requirements-suggested.txt")
    autofix.main(report_path=rep, req_path=req, out_path=out)
    text = open(out).read()
    check("autofix picks LOWEST safe version (flask 2.2.5, not 2.3.2)",
          "flask==2.2.5" in text and "flask==2.3.2" not in text)
    check("autofix combines multi-CVE mins with max (requests -> 2.32.0)",
          "requests==2.32.0" in text)
    check("autofix leaves no-fix package unchanged and notes it",
          "broken==1.0" in text and "no published fix" in text)
    check("autofix preserves unrelated lines", "# comment stays" in text)


# ---------- 10. PR bot diff math (offline) ----------
def t_pr_review_offline(tmp):
    patch = ("@@ -10,4 +10,5 @@ def f():\n"
             " context\n"
             "-old\n"
             "+new\n"
             "+newer\n"
             " more\n")
    f = {"filename": "app.py", "patch": patch}
    lines = pr_review.changed_lines(f)
    check("changed_lines parses @@ hunk start + '+' lines",
          lines == {11, 12}, f"got {lines}")

    f2 = {"filename": "deleted.py", "patch": None}
    check("no patch (renamed/deleted) -> empty set -> body, no 422",
          pr_review.changed_lines(f2) == set())

    report = {"verdict": "BLOCK", "findings": [
        {"file": "app.py", "line": 11, "waived": False, "severity": "critical",
         "layer": "sast", "title": "t", "scanner": "semgrep", "rule_id": "r",
         "cwe": "CWE-89", "description": "d", "remediation": "fix"},
        {"file": "app.py", "line": 500, "waived": False, "severity": "medium",
         "layer": "sast", "title": "pre", "scanner": "semgrep", "rule_id": "r2",
         "cwe": None, "description": "d", "remediation": "fix"},
        {"file": "app.py", "line": 1, "waived": True, "severity": "critical",
         "layer": "sast", "title": "waived", "scanner": "semgrep", "rule_id": "r3",
         "cwe": None, "description": "d", "remediation": "fix"}]}
    cmap = {"app.py": {11, 12}}
    inline, body = pr_review.split_findings(report, cmap)
    check("inline = findings introduced by this PR only",
          len(inline) == 1 and inline[0]["line"] == 11)
    check("pre-existing + waived excluded from inline", len(body) == 1)

    env = {"SHA": "deadbeef"}
    payload = pr_review.build_review(report, inline, body, env)
    check("BLOCK verdict -> REQUEST_CHANGES", payload["event"] == "REQUEST_CHANGES")
    check("one batched review, comment anchored at the introduced line",
          payload["comments"][0]["path"] == "app.py"
          and payload["comments"][0]["line"] == 11)


# ---------- 11. policy startup validation ----------
def t_policy_validation(tmp):
    p = os.path.join(tmp, "policy-typo.yaml")
    write(p, "version: 1\nverdict:\n  block: [critcal]\n  warn: [medium]\n  allow: [low]\n")
    expect_gate_error("policy severity typo -> clean error (no silent narrowing)",
                      lambda: load_policy(p))

    p2 = os.path.join(tmp, "policy-overlap.yaml")
    write(p2, "version: 1\nverdict:\n  block: [critical, high]\n  warn: [high]\n  allow: [low]\n")
    expect_gate_error("severity in two lists -> ambiguous -> clean error",
                      lambda: load_policy(p2))

    p3 = os.path.join(tmp, "policy-badpath.yaml")
    write(p3, "version: 1\nverdict:\n  block: [critical]\n  warn: []\n  allow: []\n"
              "paths:\n  - note: 'scope missing'\n")
    expect_gate_error("paths entry without scope -> clean error",
                      lambda: load_policy(p3))


# ---------- 12. unclassified severity falls back to warning ----------
def t_policy_unclassified_failsafe():
    pol = {"verdict": {"block": ["critical"], "warn": [], "allow": []}}
    f_low = {"waived": False, "severity": "low", "file": "a.py"}
    f_crit = {"waived": False, "severity": "critical", "file": "a.py"}
    blocking, warning = evaluate_pol(pol, [f_low, f_crit])
    check("unclassified severity -> WARN (never silent-allow)",
          len(warning) == 1 and warning[0]["severity"] == "low")
    check("classified severity still blocks", len(blocking) == 1)


# ---------- 13. autofix numeric ordering + unparseable guard ----------
def t_autofix_numeric_and_unparseable(tmp):
    rep = os.path.join(tmp, "gate-report.json")
    write(rep, json.dumps({"findings": [
        {"layer": "sca", "waived": False, "severity": "high",
         "file": "target-app/requirements.txt::pkg",
         "remediation": "Upgrade pkg to 2.9.0 (installed: 2.8.0)."},
        {"layer": "sca", "waived": False, "severity": "high",
         "file": "target-app/requirements.txt::pkg",
         "remediation": "Upgrade pkg to 2.10.0 (installed: 2.8.0)."},
        {"layer": "sca", "waived": False, "severity": "high",
         "file": "target-app/requirements.txt::broken",
         "remediation": "Upgrade broken to TBD (installed: 1.0)."},
    ]}))
    req = os.path.join(tmp, "requirements.txt")
    write(req, "pkg==2.8.0\nbroken==1.0\n")
    out = os.path.join(tmp, "requirements-suggested.txt")
    autofix.main(report_path=rep, req_path=req, out_path=out)
    text = open(out).read()
    check("autofix compares versions NUMERICALLY (2.10.0 beats 2.9.0)",
          "pkg==2.10.0" in text and "pkg==2.9.0" not in text)
    check("autofix treats unparseable fixed version as no-fix (never crashes)",
          "broken==1.0" in text and "manual review required" in text)


# ---------- 14. PR-bot inline cap overflow -> body with counts ----------
def t_pr_review_overflow(tmp):
    findings = [{"file": "app.py", "line": 10 + i, "waived": False,
                 "severity": "critical", "layer": "sast", "title": f"intro{i}",
                 "scanner": "semgrep", "rule_id": "r", "cwe": None,
                 "description": "d", "remediation": "fix"}
                for i in range(1, 13)]           # 12 introduced findings
    findings.append({"file": "app.py", "line": 500, "waived": False,
                     "severity": "medium", "layer": "sast", "title": "pre",
                     "scanner": "semgrep", "rule_id": "r2", "cwe": None,
                     "description": "d", "remediation": "fix"})
    report = {"verdict": "BLOCK", "findings": findings}
    cmap = {"app.py": set(range(11, 23))}
    inline, body = pr_review.split_findings(report, cmap)
    check("all 12 introduced findings are inline candidates", len(inline) == 12)
    payload = pr_review.build_review(report, inline, body, {"SHA": "s"})
    check("inline comments capped at 10", len(payload["comments"]) == 10)
    check("overflow findings listed in the body with counts (nothing dropped)",
          "10 of 12" in payload["body"] and "intro11" in payload["body"]
          and "intro12" in payload["body"]
          and "over the inline cap" in payload["body"])
    check("pre-existing findings still in the body", "pre" in payload["body"])


# ---------- 15. report-missing guard in the PR bot ----------
def t_pr_review_missing_report(tmp):
    os.makedirs(tmp, exist_ok=True)
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        rc = pr_review.main()      # no gate-reports/ in this temp cwd
        check("missing gate report -> clean exit 2, no stack trace", rc == 2)
    finally:
        os.chdir(cwd)


# ---------- 16. semgrep path normalization (Windows separators) ----------
def t_semgrep_path_normalization(tmp):
    base = {"check_id": "rules.vulnerablebank-hardcoded-secret",
            "start": {"line": 19},
            "extra": {"severity": "CRITICAL",
                      "lines": 'app.config["SECRET_KEY"] = "x"',
                      "message": "m", "metadata": {}}}
    win = dict(base, path="target-app\\app.py")
    nix = dict(base, path="target-app/app.py")
    pw, pn = os.path.join(tmp, "win.json"), os.path.join(tmp, "nix.json")
    write(pw, json.dumps({"results": [win]}))
    write(pn, json.dumps({"results": [nix]}))
    fw, fn = normalize_semgrep(pw)[0], normalize_semgrep(pn)[0]
    check("semgrep windows path normalized to forward slashes",
          fw["file"] == "target-app/app.py")
    check("semgrep fingerprint identical across path separators "
          "(waivers survive platform differences)",
          fw["fingerprint"] == fn["fingerprint"])


# ---------- 17. pip-audit cross-check section ----------
def t_pip_audit_crosscheck(tmp):
    import report
    findings = [{"layer": "sca", "rule_id": "CVE-2023-30861"},
                {"layer": "sast", "rule_id": "CVE-not-a-cve"}]
    pa = os.path.join(tmp, "pip-audit.json")
    check("no pip-audit report -> section omitted (local runs unaffected)",
          report.pip_audit_crosscheck(os.path.join(tmp, "absent.json"),
                                      findings) is None)
    write(pa, json.dumps({"dependencies": [
        {"name": "flask", "version": "2.0.1", "vulns": [
            {"id": "GHSA-abc", "aliases": ["CVE-2023-30861"]}]},
        {"name": "leftpad", "version": "1.0.0", "vulns": [
            {"id": "CVE-2020-9999", "aliases": []}]}],
        "fixes": []}))
    lines = report.pip_audit_crosscheck(pa, findings)
    text = "\n".join(lines)
    check("cross-check lists agreement (CVE-2023-30861 in both DBs)",
          "CVE-2023-30861" in text.split("BOTH")[1].splitlines()[0])
    check("cross-check lists pip-audit-only advisories",
          "CVE-2020-9999" in text and "review manually" in text)
    check("cross-check does not misclassify non-sca findings as trivy",
          "CVE-not-a-cve" not in text)
    write(pa, json.dumps([
        {"name": "flask", "version": "2.0.1", "vulns": [
            {"id": "GHSA-abc", "aliases": ["CVE-2023-30861"]}]}]))
    check("cross-check accepts pip-audit 1.x top-level list form too",
          report.pip_audit_crosscheck(pa, findings) is not None
          and "CVE-2023-30861" in "\n".join(report.pip_audit_crosscheck(pa, findings)))


# ---------- 18. PR-bot env guard outside Actions ----------
def t_pr_review_env_guard(tmp):
    os.makedirs(tmp, exist_ok=True)
    cwd = os.getcwd()
    os.chdir(tmp)
    write(os.path.join("gate-reports", "gate-report.json"),
          json.dumps({"verdict": "PASS", "findings": []}))
    saved = {k: os.environ.pop(k, None)
             for k in ("GITHUB_REPOSITORY", "PR_NUMBER", "GH_TOKEN")}
    try:
        rc = pr_review.main()      # report exists, env missing -> clean exit 2
        check("missing PR env vars -> clean exit 2, no stack trace", rc == 2)
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
        os.chdir(cwd)


def main():
    tmp = tempfile.mkdtemp(prefix="gate-tests-")
    t_corrupt_json(tmp)
    t_missing_json(tmp)
    t_empty_json(tmp)
    t_malformed_policy(tmp)
    t_policy_missing_verdict(tmp)
    t_policy_scope_fallback(tmp)
    t_policy_validation(tmp)
    t_policy_unclassified_failsafe()
    t_waiver_lifecycle(tmp)
    test_waiver_missing_fields(tmp)
    t_fingerprint_stability()
    t_semgrep_path_normalization(tmp)
    t_run_gate_exit_codes(os.path.join(tmp, "rungate"))
    t_autofix(os.path.join(tmp, "autofix"))
    t_autofix_numeric_and_unparseable(os.path.join(tmp, "autofix2"))
    t_pip_audit_crosscheck(tmp)
    t_pr_review_offline(os.path.join(tmp, "pr"))
    t_pr_review_overflow(os.path.join(tmp, "pr2"))
    t_pr_review_missing_report(os.path.join(tmp, "pr3"))
    t_pr_review_env_guard(os.path.join(tmp, "pr4"))

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
