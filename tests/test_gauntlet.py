# tests/test_gauntlet.py — Gauntlet acceptance: gate output vs the seeded register.
#
# CI runs this step with `if: always()`, so the result stays available even
# when the gate verdict is BLOCK (exit 1).
#
# For every registered flaw the test asserts:
#   1. the expected scanner/layer and rule/check id fired            (presence)
#   2. with the registered severity                                  (severity)
#   3. on the registered fixture path                                (location)
#   4. exactly the registered number of times (default 1)            (exact-once)
# plus:
#   5. no registered rule fires on the negative-control fixtures (the
#      forbidden list from expected_register.json is enforced)
#   6. trivy misconfig findings are included (see actual() below)
#   7. the gate verdict matches the registered policy outcome
# Findings not present in the register (e.g. DS-0026 no-HEALTHCHECK) are
# reported as INFO, not failures: the register binds the seeded flaws, while
# extra true-positive detections from the scanners are acceptable and listed.
import json
import os
import sys

sys.path.insert(0, os.path.join("src", "gate"))
from normalizers import (normalize_gitleaks, normalize_semgrep,
                         normalize_trivy_misconfig, normalize_trivy_vuln)


def actual():
    found = []
    found += normalize_semgrep("gate-reports/semgrep.json")
    found += normalize_gitleaks("gate-reports/gitleaks.json")
    found += normalize_trivy_vuln("gate-reports/trivy-vuln.json")
    found += normalize_trivy_misconfig("gate-reports/trivy-misconfig.json")
    return found


def main():
    with open("tests/expected_register.json", encoding="utf-8") as fh:
        exp = json.load(fh)
    real = actual()
    failures = []
    matched = set()
    for e in exp["expected"]:
        want_count = e.get("count", 1)
        hits = [f for f in real
                if f["rule_id"] == e["rule_id"] and f["layer"] == e["layer"]]
        if not hits:
            failures.append(
                f"MISSING  {e['flaw']}: {e['rule_id']} ({e['layer']})")
            continue
        matched.add((e["layer"], e["rule_id"]))
        wrong_sev = [f for f in hits if f["severity"] != e["severity"]]
        if wrong_sev:
            failures.append(
                f"SEVERITY {e['flaw']}: {e['rule_id']} expected "
                f"{e['severity']}, got "
                f"{sorted({f['severity'] for f in wrong_sev})}")
        wrong_file = [f for f in hits if f["file"] != e["file"]]
        if wrong_file:
            failures.append(
                f"LOCATION {e['flaw']}: {e['rule_id']} expected "
                f"{e['file']}, fired on "
                f"{sorted({f['file'] for f in wrong_file})}")
        if len(hits) != want_count:
            failures.append(
                f"COUNT    {e['flaw']}: {e['rule_id']} expected "
                f"{want_count} finding(s), got {len(hits)}")

    # negative control: the forbidden list is enforced, and no semgrep rule
    # of ours may fire on the clean fixtures
    forbidden = set(exp.get("forbidden_rule_ids_on_controls") or [])
    for f in real:
        if not f["file"].startswith("target-app/controls"):
            continue
        if f["scanner"] == "semgrep" or f["rule_id"] in forbidden:
            failures.append(
                f"CONTROL LEAK: {f['rule_id']} fired on {f['file']}:{f['line']}")

    # verdict must match the registered policy outcome for this fixture state
    with open("gate-reports/metrics.json", encoding="utf-8") as fh:
        verdict = json.load(fh)["verdict"]
    if verdict != exp["verdict"]:
        failures.append(
            f"VERDICT mismatch: expected {exp['verdict']}, got {verdict}")

    # unregistered detections: informational, never a failure
    unregistered = [f for f in real if (f["layer"], f["rule_id"]) not in matched]
    for f in unregistered:
        print(f"INFO     unregistered (acceptable true positive): "
              f"{f['layer']}/{f['rule_id']} {f['file']}:{f['line']} "
              f"[{f['severity']}]")

    if failures:
        print("GAUNTLET FAILED:")
        print("\n".join(failures))
        return 1
    print(f"GAUNTLET PASSED: {len(exp['expected'])} flaws detected exactly as "
          f"registered (layer, severity, location, count); controls clean; "
          f"verdict {verdict}; {len(unregistered)} unregistered detection(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
