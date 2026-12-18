# Work Log - Week 2

Date: from 6-12-2026 to 13-12-2026

## What I did this week

- Built the decision engine in src/gate/: run_gate.py is the single decision point, normalizers.py converts the four scanner dialects into the unified schema I sketched last week, and every finding carries a context fingerprint (sha256 over the layer, rule, file and snippet, cut to 16 characters).
- Added policy.py and policy.yaml: block on critical and high, warn on medium, allow with counting on low, with path scopes that inherit what they don't override and a special scope for the engine's own code so it gets reviewed the same way; waivers.py and waivers.yaml hold two documented exceptions for the fake secrets S1 and S2, each with a reason, an owner and a hard expiry (2027-03-01).
- Wrote report.py (the unified report sorted by severity, with remediations and a toolchain attestation), autofix.py (suggests the lowest safe version per package, came out flask 2.2.5 and requests 2.33.0, never touches dependency files) and record_metrics.py (per-layer timings into docs/metrics/history.csv).
- Wrote pr_review.py: a REST review bot that posts one batched review per run, inline comments at the exact vulnerable lines capped at 10 with the rest listed in the body, and REQUEST_CHANGES when the verdict is BLOCK.
- Wrote .github/workflows/gate.yml: the four scanners at exit 0, then the decision step, the review job wired with needs: gate and if: always(), push trigger on all branches, and a concurrency queue so metrics pushes don't collide.
- Added the local runner gate.ps1 with the verbs (scan, gate, tests, fix, app, clean) and .vscode/tasks.json to run it from the editor.
- Wrote the tests: test_gauntlet.py ties the full gate output to the flaw register (expects BLOCK, exact counts per rule, and zero findings on the negative control file target-app/controls/clean_patterns.py), expected_register.json as the reference, and test_engine.py as unit tests for the engine.

## Problems I faced

1. Uploading SARIF to GitHub code scanning needs Code Security, which is not available on our private repo, and it also moves the decision into GitHub's UI; the review API has rate limits that a finding-per-comment bot would hit fast.
2. Waiver matching by line number is fragile: gitleaks' own fingerprint uses file:rule:line, so a reformat that just moves lines would re-match a waived finding on the wrong code.
3. The workflow commits the metrics history back to the repo, and two runs pushing at the same time could race on that commit.
4. With needs: gate, the review job gets skipped exactly when the gate blocks, but posting the BLOCK review is the whole point of the bot.

## How I solved them

1. Went with a REST review bot using pull-requests: write permission, one batched review per run, inline comments capped at 10 with the overflow counted in the body.
2. Built the waiver match on a context fingerprint over the whitespace-normalized snippet: it survives line shifts, but touching the flagged code changes it and the finding comes back; the hard expiry date brings it back too.
3. Queued runs per ref with concurrency and restricted the metrics commit step to main only.
4. Kept needs: gate but added if: always() so the review always posts; the gate's exit 1 failing the job is the intended red demonstration on the fixture app.
