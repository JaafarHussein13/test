# Secure Code Gate — Pre-Merge Security Review for CI/CD

## Participant Information

- **Participant:** Jaafar Marwan Hussein — Study year: Fifth year-Sofware Engineering — GitHub: [@JaafarHussein13](https://github.com/JaafarHussein13)
- **Project:** Secure Code Gate (DevSecOps — PRJ_03), individual participation

## Project Idea in Brief

An automated security gate that runs on every Push and every Pull Request via GitHub Actions: it scans the code through four layers (secrets detection with gitleaks, static analysis with nine Semgrep rules authored by me, dependency scanning with Trivy + pip-audit, and infrastructure misconfiguration scanning with Trivy), then consolidates all outputs into one report sorted by severity with suggested remediations. A deployment policy that is adjustable from a single `policy.yaml` file blocks the merge when a critical or high-severity finding exists, and warns on medium ones. The value of the project is not in running the tools, but in their integration, normalization, and the gate's decision.

## Core Requirements

- **R1** — Integration with GitHub Actions or GitLab CI so that scanning runs automatically on every Push or Pull Request. (`.github/workflows/gate.yml`)
- **R2** — A layer for detecting exposed secrets, such as passwords and API keys. (gitleaks + a custom rule: `.gitleaks.toml`)
- **R3** — A layer for static application security testing (SAST). (nine Semgrep rules: `src/rules/semgrep/`)
- **R4** — A layer for scanning libraries with known vulnerabilities (SCA). (Trivy vuln + pip-audit)
- **R5** — A layer for scanning infrastructure configuration, such as Dockerfiles and configuration files. (Trivy misconfig)
- **R6** — An adjustable deployment policy that blocks merging when a critical vulnerability is present, and allows it with a warning when a medium one is present.
  (`src/policy/policy.yaml` — "high" added to the block list as a documented design decision)
- **R7** — Writing at least 8 Semgrep rules authored by the participant, customized for a language or framework of their choice. (9 rules for Python/Flask, with regression tests)
- **R8** — A unified report that aggregates the findings, ranks them by severity, and suggests remediation. (`src/gate/report.py` → `gate-report.md`)

## Competitive Additions

Additions I implemented beyond the core requirements:

- **A1 — Pull-request review bot:** one batched review per run; findings introduced by the PR become inline comments at the exact vulnerable line (capped at 10, the overflow listed in the body with explicit counts), and a BLOCK verdict posts REQUEST_CHANGES. (`src/gate/pr_review.py`)
- **A2 — Documented waivers:** every accepted exception is a versioned record with a reason, an owner, a filing date and a hard expiry. Matching is by fingerprint over the flagged code, so a waived finding re-appears the moment the code changes or the date passes. (`src/policy/waivers.yaml`, `src/gate/waivers.py`)
- **A3 — Measured scan cost:** per-layer scan timings plus a committed metrics history, one row per gate run, so the cost trend is visible over time. (`src/gate/record_metrics.py`, `docs/metrics/history.csv`)
- **A4 — Auto-fix suggestions:** for every vulnerable dependency, the lowest published version that satisfies all of its CVEs, written to a suggestion file — dependency files are never modified automatically. (`src/gate/autofix.py`)
- **Rule regression tests + Gauntlet acceptance test:** `semgrep --test` proves each of my 9 rules fires where it should and nowhere else; `tests/test_gauntlet.py` verifies the whole pipeline's output against the fixture app's registered ground truth. (`src/rules/semgrep/tests/`, `tests/test_gauntlet.py`)
- **CWE + OWASP mapping and toolchain attestation:** every finding carries its CWE and OWASP Top 10:2025 category, and every report header pins the tool versions, commit and UTC time that produced it. (`src/gate/normalizers.py`, `src/gate/report.py`)

## How to Run

### Required Software and Tools

- Python 3.10 or newer (3.11 recommended) and git
- semgrep 1.189.0, pip-audit (installed with pip)
- gitleaks 8.28.0 and trivy 0.77.0 (single binaries, on PATH or in a `tools/` folder)
- PyYAML and requests (engine dependencies, installed with pip)

### Run Steps

1. Clone the repository and enter it: `git clone https://github.com/JaafarHussein13/codegate-jaafarhussein13.git && cd codegate-jaafarhussein13`
2. Create and activate a virtual environment, then install the pinned tools: `python -m venv .venv`, activate it (`.\.venv\Scripts\Activate.ps1` on Windows, `source .venv/bin/activate` on Linux/macOS), `pip install "semgrep==1.189.0" pyyaml requests pip-audit`, and place `gitleaks` / `trivy` binaries in `tools/`.
3. Run the four scanners (writes `gate-reports/*.json`): `.\gate.ps1 scan` on Windows or `./gate.sh scan` on Linux/macOS.
4. Run the gate — it reads the scanner reports, applies waivers, evaluates `src/policy/policy.yaml` and prints the verdict: `python src/gate/run_gate.py`. On the bundled fixture app the shipped policy yields BLOCK (exit 1) by design; exit 0 = pass/warn, exit 2 = configuration error.
5. Run the test suite: `python tests/test_gauntlet.py` (acceptance test against the seeded flaw register), `python tests/test_engine.py` (engine unit tests), `semgrep --test src/rules/semgrep/tests` (rule regression tests, expected 9/9).
6. Bonus outputs: `python src/gate/autofix.py` writes suggested lowest-safe versions to `docs/autofix/requirements-suggested.txt`, and `python src/gate/record_metrics.py` appends the run to `docs/metrics/history.csv`.
7. Or run everything with one command: `.\gate.ps1` (Windows) / `./gate.sh` (Linux/macOS) — prerequisite check, rule tests, the four scans, the gate, then the tests. Subcommands: `check`, `scan`, `gate`, `tests`, `fix`, `app`, `clean`.
8. On GitHub, `.github/workflows/gate.yml` runs the same pipeline automatically on every Push and Pull Request; on pull requests the review bot posts its findings inline on the PR.

## Originality Assurance

- **Code gate:** repository [codegate-jaafarhussein13](https://github.com/JaafarHussein13/codegate-jaafarhussein13); the gate was exercised on the bundled fixture app `target-app/` (VulnerableBank) locally, and on real Pushes and Pull Requests to the repository via GitHub Actions.

## Technical Report

The technical report is delivered as a PDF of at most 5 pages in `docs/report.pdf`. (Not done yet)

## Demo Video

- **Link:** 【paste the Google Drive link here after uploading the video】(Not done yet)
- The video must not exceed 5 minutes, and the link must stay viewable while logged out.

## Tools and Sources Used

- **AI tools:** z.ai (GLM) + ChatGPT (GPT-6) — for explaining concepts, structuring the project, drafting code that I reviewed, ran, and verified line by line before committing, and for preparing the project defense.
- **Open-source tools:**
  1. [gitleaks 8.28.0](https://github.com/gitleaks/gitleaks) — SAST layer
  2. [Semgrep 1.189.0](https://github.com/semgrep/semgrep) — secrets detection layer
  3. [Trivy 0.77.0](https://github.com/aquasecurity/trivy) — SCA and misconfiguration layers
  4. [pip-audit](https://github.com/pypa/pip-audit) — complementary SCA scan
  5. [PyYAML](https://github.com/yaml/pyyaml) — YAML parsing and serialization
  6. [GitHub Actions](https://docs.github.com/en/actions) — CI automation
- **References**:
  1. OWASP Top 10:2025 — https://owasp.org/Top10/
  2. OWASP Top 10 CI/CD Security Risks — https://owasp.org/www-project-top-10-ci-cd-security-risks/
  3. OWASP DevSecOps Guideline — https://owasp.org/www-project-devsecops-guideline/
  4. Semgrep rule syntax docs — https://semgrep.dev/docs/writing-rules/rule-syntax
  5. GitHub REST API, Pull Request reviews — https://docs.github.com/en/rest/pulls/reviews
  6. CWE (MITRE) — https://cwe.mitre.org/
