#!/usr/bin/env bash
# gate.sh - Secure Code Gate: one-command local runner for Linux/macOS.
# (the local twin of .github/workflows/gate.yml and of gate.ps1 on Windows).
#
# Put this file in the repo root (next to README.md), then:
#   chmod +x gate.sh                       # one-time
#   ./gate.sh            # full run: prereq check -> rule tests -> 4 scans -> gate
#                        #           -> autofix -> metrics -> tests (all outputs land
#                        #           in their directories automatically)
#   ./gate.sh check      # verify the toolchain is installed (prints install hints)
#   ./gate.sh scan       # scanners only (writes gate-reports/*.json)
#   ./gate.sh gate       # decision only (needs gate-reports/*.json to exist;
#                        #             also copies the report to docs/evidence/, dated)
#   ./gate.sh tests      # gauntlet + engine unit tests + semgrep rule tests
#                        #             (outputs captured to docs/evidence/, dated)
#   ./gate.sh fix        # autofix suggestions only (docs/autofix/)
#   ./gate.sh metrics    # append this run to docs/metrics/history.csv
#   ./gate.sh app        # run the (vulnerable!) demo app on localhost:5000
#   ./gate.sh clean      # delete the transient gate-reports/ outputs
#
# Where every output goes (created automatically, never by hand - the shell
# counterpart of src/gate/paths.py):
#   gate-reports/      raw scanner JSONs + gate-report.* + metrics.json (transient)
#   docs/evidence/     date-stamped evidence pack: YYYY-MM-DD-gate-report.md,
#                      YYYY-MM-DD-gauntlet.txt, YYYY-MM-DD-engine-tests.txt,
#                      YYYY-MM-DD-semgrep-test.txt (same-day reruns overwrite)
#   docs/metrics/      history.csv, one appended row per recorded run
#   docs/autofix/      requirements-suggested.txt
#
# Exit codes:
#   ./gate.sh gate  -> the ENGINE's own contract: 0 = PASS/WARN, 1 = BLOCK
#                      (EXPECTED on the fixture state - seeded flaws are
#                      intentional; CI shows red on purpose), 2 = config error
#   ./gate.sh all   -> 0 = the whole flow ran and all tests passed (a BLOCK
#                      verdict is reported but is the expected fixture outcome),
#                      2 = prerequisite/scan/test/config failure
#
# Tool lookup: gitleaks / trivy must be on PATH, OR sitting in a "tools"
# folder next to this script (auto-detected, no PATH editing needed).

set -u
cd "$(dirname "$0")" || exit 2

SEMGREP_PIN='1.189.0'
GITLEAKSPIN='8.28.0'
TRIVYPIN='0.77.0'
LASTRC=0
GATERC=0

# Output destinations - keep in sync with src/gate/paths.py.
REPORTS_DIR='gate-reports'
EVIDENCE_DIR='docs/evidence'
METRICS_DIR='docs/metrics'
AUTOFIX_DIR='docs/autofix'
EVIDENCE_DATE="$(date -u +%F)"

# Create every destination up front: nothing downstream needs a manual mkdir.
ensure_output_dirs() {
  mkdir -p "$REPORTS_DIR" "$EVIDENCE_DIR" "$METRICS_DIR" "$AUTOFIX_DIR"
}

# Resolve tools once: repo ./tools first, then the active PATH (including an
# activated venv). Python prefers .venv/bin/python when present.
if [ -d "$PWD/tools" ]; then
  PATH="$PWD/tools:$PATH"
fi
if [ -x "$PWD/.venv/bin/python" ]; then
  PYTHON="$PWD/.venv/bin/python"
else
  PYTHON="$(command -v python3 || command -v python || true)"
fi
SEMGREP_BIN="$(command -v semgrep || true)"
GITLEAKS="$(command -v gitleaks || true)"
TRIVY="$(command -v trivy || true)"

step() { printf '\n== %s ==\n' "$1"; }
ok()   { printf '[OK] %s\n' "$1"; }
bad()  { printf '[X ] %s\n' "$1"; }
note() { printf '%s\n' "$1"; }

ms_now() { date +%s%N; }

invoke_check() {
  step "Toolchain check (expected versions: semgrep $SEMGREP_PIN / gitleaks $GITLEAKSPIN / trivy $TRIVYPIN)"
  MISSING=""
  if [ -n "$PYTHON" ] && "$PYTHON" --version >/dev/null 2>&1; then
    ok "python $("$PYTHON" --version 2>&1) [$PYTHON]"
  else
    bad "python missing or failed - install Python 3.10+ or activate the intended virtual environment"
    MISSING="$MISSING python"
  fi
  if [ -n "$SEMGREP_BIN" ] && "$SEMGREP_BIN" --version >/dev/null 2>&1; then
    ok "semgrep $("$SEMGREP_BIN" --version 2>/dev/null) [$SEMGREP_BIN]"
  else
    bad "semgrep missing or failed - install with: pip install 'semgrep==$SEMGREP_PIN'"
    MISSING="$MISSING semgrep"
  fi
  if [ -n "$GITLEAKS" ] && "$GITLEAKS" version >/dev/null 2>&1; then
    ok "gitleaks $("$GITLEAKS" version 2>/dev/null) [$GITLEAKS]"
  else
    bad "gitleaks missing or failed - put the gitleaks binary in tools/ or on PATH"
    MISSING="$MISSING gitleaks"
  fi
  if [ -n "$TRIVY" ] && "$TRIVY" --version >/dev/null 2>&1; then
    ok "trivy $("$TRIVY" --version 2>/dev/null | head -1) [$TRIVY]"
  else
    bad "trivy missing or failed - put the trivy binary in tools/ or on PATH"
    MISSING="$MISSING trivy"
  fi
  if [ -n "$PYTHON" ] && "$PYTHON" -c "import yaml, requests" >/dev/null 2>&1; then
    ok "Python engine dependencies (PyYAML, requests)"
  else
    bad "Python dependencies missing - run: \"${PYTHON:-python3}\" -m pip install -r src/gate/requirements.txt"
    MISSING="$MISSING python-dependencies"
  fi
  if [ -n "$MISSING" ]; then
    note "Missing or failed:$MISSING"
    LASTRC=2
  else
    ok "All prerequisites present."
    LASTRC=0
  fi
}

invoke_scan() {
  ensure_output_dirs

  step "Layer 0: rule regression tests"
  cp src/rules/semgrep/vulnerablebank-rules.yaml src/rules/semgrep/tests/
  semgrep --test src/rules/semgrep/tests || { bad 'Rule tests FAILED'; LASTRC=2; return; }

  step "Layer 1/4: secrets (gitleaks)"
  S=$(ms_now)
  gitleaks dir . --config .gitleaks.toml \
    --report-format json --report-path "$REPORTS_DIR/gitleaks.json" \
    --exit-code 0 --redact --no-banner || { bad 'gitleaks FAILED'; LASTRC=2; return; }
  E=$(ms_now)
  printf 'secrets\t%d\n' $(( (E-S)/1000000 )) >> "$REPORTS_DIR/scan-times.tsv"

  step "Layer 2/4: SAST (semgrep, 9 custom rules)"
  S=$(ms_now)
  semgrep scan --config src/rules/semgrep/vulnerablebank-rules.yaml \
    --json --output "$REPORTS_DIR/semgrep.json" target-app/ || { bad 'semgrep FAILED'; LASTRC=2; return; }
  E=$(ms_now)
  printf 'sast\t%d\n' $(( (E-S)/1000000 )) >> "$REPORTS_DIR/scan-times.tsv"

  step "Layer 3/4: SCA (trivy vuln)"
  S=$(ms_now)
  trivy fs --scanners vuln --format json \
    --output "$REPORTS_DIR/trivy-vuln.json" --exit-code 0 target-app/ || { bad 'trivy vuln FAILED'; LASTRC=2; return; }
  E=$(ms_now)
  printf 'sca\t%d\n' $(( (E-S)/1000000 )) >> "$REPORTS_DIR/scan-times.tsv"

  step "Layer 4/4: misconfig (trivy)"
  S=$(ms_now)
  trivy fs --scanners misconfig --format json \
    --output "$REPORTS_DIR/trivy-misconfig.json" --exit-code 0 target-app/ || { bad 'trivy misconfig FAILED'; LASTRC=2; return; }
  E=$(ms_now)
  printf 'misconfig\t%d\n' $(( (E-S)/1000000 )) >> "$REPORTS_DIR/scan-times.tsv"

  ok "All scanner reports written to $REPORTS_DIR/"
  LASTRC=0
}

invoke_gate() {
  ensure_output_dirs
  if [ ! -f "$REPORTS_DIR/gitleaks.json" ]; then
    note "No scanner reports - run './gate.sh scan' first."
    LASTRC=2
    return
  fi
  # run_gate.py writes gate-reports/gate-report.* AND the date-stamped
  # docs/evidence/YYYY-MM-DD-gate-report.md copy itself (see paths.py).
  "$PYTHON" src/gate/run_gate.py
  GATERC=$?
  LASTRC=$GATERC
}

invoke_tests() {
  ensure_output_dirs
  step "Gauntlet acceptance test"
  GAUNTLET_LOG="$EVIDENCE_DIR/$EVIDENCE_DATE-gauntlet.txt"
  "$PYTHON" tests/test_gauntlet.py > "$GAUNTLET_LOG" 2>&1 \
    || { bad "Gauntlet FAILED - full output: $GAUNTLET_LOG"; LASTRC=2; return; }
  tail -n 2 "$GAUNTLET_LOG"
  ok "evidence saved: $GAUNTLET_LOG"

  step "Engine unit tests"
  ENGINE_LOG="$EVIDENCE_DIR/$EVIDENCE_DATE-engine-tests.txt"
  "$PYTHON" tests/test_engine.py > "$ENGINE_LOG" 2>&1 \
    || { bad "Engine tests FAILED - full output: $ENGINE_LOG"; LASTRC=2; return; }
  tail -n 1 "$ENGINE_LOG"
  ok "evidence saved: $ENGINE_LOG"

  step "Semgrep rule regression tests"
  cp src/rules/semgrep/vulnerablebank-rules.yaml src/rules/semgrep/tests/
  RULES_LOG="$EVIDENCE_DIR/$EVIDENCE_DATE-semgrep-test.txt"
  semgrep --test src/rules/semgrep/tests > "$RULES_LOG" 2>&1 \
    || { bad "Rule tests FAILED - full output: $RULES_LOG"; LASTRC=2; return; }
  tail -n 2 "$RULES_LOG"
  ok "evidence saved: $RULES_LOG"
  LASTRC=0
}

invoke_fix() {
  ensure_output_dirs
  "$PYTHON" src/gate/autofix.py
  LASTRC=$?
}

invoke_metrics() {
  ensure_output_dirs
  if "$PYTHON" src/gate/record_metrics.py; then
    ok "metrics row appended to $METRICS_DIR/history.csv"
  else
    note 'metrics recording failed (non-fatal: the run verdict stands)'
  fi
}

invoke_app() {
  note 'WARNING: VulnerableBank is deliberately insecure. localhost demo only - never expose it.'
  # Run the demo in its OWN venv (.venv-demo). The fixture pins requests==2.25.0
  # (seeded SCA finding D2 - do NOT change that pin), which requires urllib3<1.27,
  # while the gate toolchain needs semgrep==1.189.0 (urllib3~=2.0). Installing
  # the demo into the gate venv downgrades urllib3 and breaks the pinned
  # toolchain. pyyaml is added because app.py imports yaml.
  DEMOPY="$PWD/.venv-demo/bin/python"
  if [ ! -x "$DEMOPY" ]; then
    step 'Creating .venv-demo (isolated venv for the demo app)'
    "$PYTHON" -m venv .venv-demo || { bad 'Could not create .venv-demo'; LASTRC=2; return; }
  fi
  "$DEMOPY" -m pip install -q -r target-app/requirements.txt 'werkzeug==2.2.3' 'pyyaml>=6.0' \
    || { bad 'Demo dependencies failed to install into .venv-demo'; LASTRC=2; return; }
  export FLASK_APP=app
  ( cd target-app && "$DEMOPY" -m flask run --port 5000 )
  LASTRC=$?
}

invoke_clean() {
  rm -rf "$REPORTS_DIR"
  ok "Removed $REPORTS_DIR/ (docs/evidence, docs/metrics, docs/autofix are kept - they are the committed record)"
  LASTRC=0
}

invoke_all() {
  invoke_check
  [ "$LASTRC" -ne 0 ] && { LASTRC=2; return; }
  invoke_scan
  [ "$LASTRC" -ne 0 ] && { LASTRC=2; return; }

  printf '\n================ THE GATE ================\n'
  invoke_gate
  printf '==========================================\n\n'

  invoke_fix            # autofix is informational; never fails the run
  invoke_metrics        # one history row per run; never fails the run
  invoke_tests
  [ "$LASTRC" -ne 0 ] && { LASTRC=2; return; }

  printf '\n'
  if [ "$GATERC" -eq 1 ]; then
    note 'Verdict: BLOCK (exit 1) - EXPECTED on the fixture state: the seeded flaws are intentional.'
    note "Report: $REPORTS_DIR/gate-report.md (evidence copy: $EVIDENCE_DIR/$EVIDENCE_DATE-gate-report.md)"
  elif [ "$GATERC" -eq 0 ]; then
    ok 'Verdict: PASS/WARN (exit 0).'
    ok "Report: $REPORTS_DIR/gate-report.md (evidence copy: $EVIDENCE_DIR/$EVIDENCE_DATE-gate-report.md)"
  else
    bad 'Configuration error (exit 2) - check scanner reports and policy.yaml.'
    LASTRC=2
  fi
}

show_usage() { head -36 "$0"; }

T="${1:-all}"
case "$T" in
  all)     invoke_all ;;
  check)   invoke_check ;;
  scan)    invoke_scan ;;
  gate)    invoke_gate ;;
  tests)   invoke_tests ;;
  fix)     invoke_fix ;;
  metrics) invoke_metrics ;;
  app)     invoke_app ;;
  clean)   invoke_clean ;;
  *)       show_usage; LASTRC=0 ;;
esac

exit "$LASTRC"
