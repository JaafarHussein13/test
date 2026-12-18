# target-app — VulnerableBank (the gate's guarded application)

A deliberately insecure miniature Flask banking API. It is the project's **instrumentation**: every finding in every report,
and video scene comes from scanning this folder.

The Gauntlet has three parts:

1. **The flaw register** — the table below. Every seeded flaw is documented.
2. **Positive controls** — the flaws themselves: the gate must find each one,
   with the expected layer and severity.
3. **Negative controls** — `controls/clean_patterns.py`: safe equivalents
   (parameterized query, `yaml.safe_load`, env-loaded secret, TLS default).
   The custom rules must produce **ZERO** findings on it.

## Flaw register

| ID     | File                | Flaw                                                                                                                                                                                                                                                                                                   | CWE     | OWASP 2025                                     | Layer that must catch it | Unified severity |
| ------ | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------- | ---------------------------------------------- | ------------------------ | ---------------- |
| F1     | app.py              | hardcoded `SECRET_KEY` string                                                                                                                                                                                                                                                                          | CWE-798 | A07:2025 – Authentication Failures             | sast (also gitleaks)     | critical         |
| F2     | app.py              | SQL injection: f-string inside `execute()`                                                                                                                                                                                                                                                             | CWE-89  | A05:2025 – Injection                           | sast                     | critical         |
| F3     | app.py              | `yaml.load` without SafeLoader — fixture uses the legacy **no-Loader** form, which can instantiate arbitrary Python objects on every PyYAML version (unambiguous ground truth); `FullLoader` stays flagged by the rule too, with version-dependent guarantees (bypass CVE-2020-14343, fixed 5.3.1/5.4) | CWE-502 | A08:2025 – Software or Data Integrity Failures | sast                     | high             |
| F4     | app.py              | `subprocess(..., shell=True)` on request data                                                                                                                                                                                                                                                          | CWE-78  | A05:2025 – Injection                           | sast                     | critical         |
| F5     | app.py              | `eval()` on request input                                                                                                                                                                                                                                                                              | CWE-95  | A05:2025 – Injection                           | sast                     | critical         |
| F6     | app.py              | MD5 digest for security use                                                                                                                                                                                                                                                                            | CWE-327 | A04:2025 – Cryptographic Failures              | sast                     | high             |
| F7     | app.py              | `requests.get(..., verify=False)`                                                                                                                                                                                                                                                                      | CWE-295 | A04:2025 – Cryptographic Failures              | sast                     | high             |
| F8     | app.py              | `app.run(debug=True)` prod entrypoint                                                                                                                                                                                                                                                                  | CWE-489 | A02:2025 – Security Misconfiguration           | sast                     | medium           |
| F9–F12 | Dockerfile          | unpinned base image; runs as root; secret in ENV layer; `curl … \| bash`                                                                                                                                                                                                                               | misc    | A02:2025 – Security Misconfiguration           | misconfig                | per Trivy remap  |
| F13    | docker-compose.yml  | `privileged: true`, `network_mode: host`, secret in env                                                                                                                                                                                                                                                | misc    | A02:2025 – Security Misconfiguration           | misconfig                | per Trivy remap  |
| F14    | app.py              | path traversal: `open()` on request-args path                                                                                                                                                                                                                                                          | CWE-22  | A01:2025 – Broken Access Control               | sast                     | high             |
| D1     | requirements.txt    | `flask==2.0.1` → CVE-2023-30861 (fixed in 2.2.5/2.3.2)                                                                                                                                                                                                                                                 | —       | A03:2025 – Software Supply Chain Failures      | sca                      | high             |
| D2     | requirements.txt    | `requests==2.25.0` → multiple CVEs                                                                                                                                                                                                                                                                     | —       | A03:2025 – Software Supply Chain Failures      | sca                      | medium/high      |
| S1     | fixtures/secrets.py | AWS-format fake key (AKIA + 16 uppercase, high entropy)                                                                                                                                                                                                                                                | CWE-798 | A07:2025 – Authentication Failures             | secrets                  | critical         |
| S2     | fixtures/secrets.py | custom `DBT-` token (own gitleaks rule)                                                                                                                                                                                                                                                                | CWE-798 | A07:2025 – Authentication Failures             | secrets                  | critical         |

The misconfig rows (F9–F13) are extended with the concrete Trivy check IDs
(`AVD-*` / `DS-*`) observed in `gate-reports/trivy-misconfig.json` — see
`tests/expected_register.json`, which binds the register to the gate's actual
output and is enforced by `tests/test_gauntlet.py` in CI.

Verified detections on the pinned toolchain (semgrep 1.189.0 / gitleaks 8.28.0 /
trivy 0.77.0): F10 → DS-0002 (high→medium after the documented remap), F11 →
DS-0031 (critical→high), F1–F8 + F14 caught 1:1 by rules R1–R9, S1/S2 caught by
the secrets layer, D1 → CVE-2023-30861 (high) and D2 → the requests CVE set
(medium). Honest limitation: the pinned trivy 0.77.0 catalog reports 3 checks on
the Dockerfile and does NOT detect `docker-compose.yml` ("Detected config files
num=0"), so F13 — like F9 and F12 — remains a seeded flaw that this toolchain
does not report; the register keeps it and `tests/expected_register.json` notes it.

## Honesty paragraph

All keys/hosts are fictional. Nothing here is deployable. This app is never run
against any external system — it exists so the gate has a reproducible target
(the repository/application tested, per the README authenticity requirement).
