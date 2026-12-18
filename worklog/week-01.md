# Work Log - Week 1

Date: from 29-11-2026 to 6-12-2026

## What I did this week

- Set the basic contracts before writing code: scanners are sensors that always exit 0 and never decide anything, the final call belongs to one engine I write myself, and every scanner leaves a JSON file that the engine reads.
- Built the intentionally vulnerable Flask app (VulnerableBank in target-app) as the scan target: numbered flaws from F1 to F8 and F14, like a hardcoded secret, SQL injection, yaml.load without SafeLoader, shell=True, eval on user input, MD5, disabled TLS verification, and debug=True.
- Wrote 9 custom Semgrep rules for Python/Flask in src/rules/semgrep/, with severity authored as part of each rule (critical for direct-compromise flaws, high for the rest), plus annotated test files that run with semgrep --test.
- Built the secrets layer: .gitleaks.toml extends gitleaks' default rules (more than 150 ready detectors) with one custom rule for our internal DBT- token format, plus target-app/fixtures/secrets.py with documented fake secrets (S1 and S2) to test the detectors on.
- Built the SCA layer: requirements.txt with deliberately old versions (flask 2.0.1 and requests 2.25.0), scanned with trivy vuln and pip-audit, which showed CVE-2023-30861 in flask and four CVEs in requests.
- Built the IaC layer: a deliberately bad Dockerfile (root user, no HEALTHCHECK, a secret in ENV) and docker-compose.yml with privileged and network_mode: host, scanned with trivy misconfig.
- Ran all four scanners end to end and pushed the four JSON reports into gate-reports/, with pinned versions (semgrep 1.189.0, gitleaks 8.28.0, trivy 0.77.0) so any result can be reproduced.

## Problems I faced

1. My first rule drafts were not precise: the subprocess rule matched any call, even safe ones, and some rules fired more than once on the same line.
2. The path traversal rule (F14) caught nothing with a normal pattern, because the flaw depends on data flowing from request.args into open, not on the shape of a single line.
3. I first wrote custom rules for AWS keys inside .gitleaks.toml, then found out gitleaks' default rules already catch them, so they were duplicated and useless.
4. gitleaks output writes the actual secret value into the JSON file, meaning even the fake test secrets would have published their values in a public repo.
5. Every scanner speaks a different JSON dialect with different field names and severity words, and trivy misconfig severities follow its check catalog, not CVSS, so the results can't be compared directly.

## How I solved them

1. Tightened the rules using metavariable-regex and pattern-not inside each rule, and locked their behavior with ruleid comments inside the test files until the result was exactly 9/9, once per flaw.
2. Rewrote the rule as a taint pattern with explicit pattern-sources and pattern-sinks, so it follows the path from the source to the file instead of matching a single line.
3. Deleted the duplicated rules and kept only the DBT- rule, because the internal token format is specific to our project and has no default detector.
4. Added --redact to every gitleaks run so all values become REDACTED inside the reports, and documented this as a fixed project decision, not an optional flag.
5. Decided the unification happens inside the engine, not at the scanners: sketched one unified finding schema that collects the shared fields, postponed implementing it to next week with the engine, and settled on remapping misconfig severity by one notch (CRITICAL becomes high, HIGH becomes medium, MEDIUM becomes low) so it stays explicit and editable.
