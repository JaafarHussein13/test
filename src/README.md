# src/

`src/gate/` — the gate engine (policy orchestration): run_gate.py orchestrator+CLI,
normalizers.py (four scanner JSON dialects → one unified schema), policy.py (R6
evaluator), waivers.py (A2 registry with expiry), report.py (R8 renderer),
pr_review.py (A1 inline PR comments), autofix.py (A4 lowest-safe versions),
record_metrics.py (A3 history). `src/rules/semgrep/` — the 9 custom Semgrep rules
and their regression tests. `src/policy/` — deployment policy.yaml and the
waivers.yaml exception registry. `target-app/` — the demo application this gate
protects (see its README for the flaw register).

Engine dependencies: `pip install -r src/gate/requirements.txt` (pyyaml + requests — deliberately tiny).
