# Secure Code Gate — unified report

*Toolchain attestation:* semgrep 1.189.0, gitleaks 8.28.0, trivy Version: 0.77.0 · commit 7a0c47f · 2026-12-13T22:42:03Z

**Verdict: BLOCK**  | findings: 20 total, 2 waived, 10 blocking, 6 warning

| Severity | Layer | Rule | Location | Title | Remediation |
|---|---|---|---|---|---|
| critical | sast | vulnerablebank-hardcoded-secret | `target-app/app.py:19` | Hardcoded secret assigned to Flask config | Load the secret from the environment or a secret store, e.g. os.environ["SECRET_KEY"] |
| critical | sast | vulnerablebank-flask-sql-injection | `target-app/app.py:39` | SQL query built from non-literal parts (SQL injection) | Use a parameterized query: cursor.execute("... WHERE id = ?", (value,)) |
| critical | sast | vulnerablebank-subprocess-shell-true | `target-app/app.py:56` | subprocess call with shell=True | Use the list form without a shell: subprocess.run(["cmd", arg], shell=False) |
| critical | sast | vulnerablebank-eval-user-input | `target-app/app.py:66` | eval() on request-controlled input | Parse input with ast.literal_eval or an explicit parser — never eval() request data |
| high | misconfig | DS-0031 | `Dockerfile:5` | Secrets passed via `build-args` or envs or copied secret files | Use secret mount if secrets are needed during image build. Use volume mount if secret files are needed during container runtime. |
| high | sast | vulnerablebank-yaml-unsafe-load | `target-app/app.py:48` | Unsafe yaml.load without SafeLoader | Use yaml.safe_load(data), or Loader=yaml.SafeLoader if you need Loader= explicitly |
| high | sast | vulnerablebank-weak-hash | `target-app/app.py:72` | Weak hash (MD5/SHA-1) used for security purposes | Use hashlib.sha256 or better; for passwords use argon2/bcrypt/scrypt |
| high | sast | vulnerablebank-requests-verify-off | `target-app/app.py:78` | TLS certificate verification disabled (verify=False) | Remove verify=False and keep requests' default certificate verification |
| high | sast | vulnerablebank-request-path-traversal | `target-app/app.py:86` | File path built from request data (path traversal) | Restrict to a fixed directory: os.path.basename() the input and reject separators and '..' |
| high | sca | CVE-2023-30861 | `requirements.txt::flask:0` | Known vulnerability in flask (CVE-2023-30861) | Upgrade flask to 2.3.2, 2.2.5 (installed: 2.0.1). |
| medium | misconfig | DS-0002 | `Dockerfile:0` | Image user should not be 'root' | Add 'USER <non root user name>' line to the Dockerfile |
| medium | sast | vulnerablebank-flask-debug-on | `target-app/app.py:92` | Flask debug mode enabled on entrypoint | Run with debug=False; turn the debugger on only for local development via an env var |
| medium | sca | CVE-2023-32681 | `requirements.txt::requests:0` | Known vulnerability in requests (CVE-2023-32681) | Upgrade requests to 2.31.0 (installed: 2.25.0). |
| medium | sca | CVE-2024-35195 | `requirements.txt::requests:0` | Known vulnerability in requests (CVE-2024-35195) | Upgrade requests to 2.32.0 (installed: 2.25.0). |
| medium | sca | CVE-2024-47081 | `requirements.txt::requests:0` | Known vulnerability in requests (CVE-2024-47081) | Upgrade requests to 2.32.4 (installed: 2.25.0). |
| medium | sca | CVE-2026-25645 | `requirements.txt::requests:0` | Known vulnerability in requests (CVE-2026-25645) | Upgrade requests to 2.33.0 (installed: 2.25.0). |
| low | misconfig | DS-0026 | `Dockerfile:0` | No HEALTHCHECK defined | Add HEALTHCHECK instruction in Dockerfile |
| low | sca | CVE-2026-27205 | `requirements.txt::flask:0` | Known vulnerability in flask (CVE-2026-27205) | Upgrade flask to 3.1.3 (installed: 2.0.1). |

## Waived findings (documented exceptions)
- `4d6ffd3bd7a21dad` vbank-internal-token — Intentional test fixture exercising our custom gitleaks rule (vbank-internal-token); value is fake (flaw register S2). (owner jaafar, filed 2026-12-10, expires 2027-03-01)
- `89279a34573b55b0` aws-access-token — Intentional test fixture for the secrets detector; value is fake (docstring + flaw register S1). Not a real credential. (owner jaafar, filed 2026-12-10, expires 2027-03-01)

## Per-layer timing

| Layer | scan ms | normalize ms | findings |
|---|---|---|---|
| secrets | 870 | 0.4 | 2 |
| sast | 5742 | 0.7 | 9 |
| sca | 219 | 0.5 | 6 |
| misconfig | 1820 | 0.3 | 3 |
