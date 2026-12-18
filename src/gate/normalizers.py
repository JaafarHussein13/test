"""Normalize scanner-specific JSON into the unified finding schema.

Every scanner dialect enters the engine here and leaves as one dict with
exactly the unified-schema fields (id/layer/scanner/rule_id/title/severity/
cwe/owasp/file/line/snippet/description/remediation/fingerprint/waived/
waiver); see docs/architecture.md.

Adapted to the JSON actually emitted by the pinned toolchain:
  gitleaks 8.28.x  -> camelCase keys (RuleID / File / StartLine / Line)
  semgrep 1.189.x  -> results[] / check_id / start.line / extra.severity
  trivy 0.77.x     -> Results[] / Vulnerabilities[] / Misconfigurations[]

Missing, empty or corrupt reports raise GateConfigError so run_gate exits 2
with a readable message instead of a stack trace.
"""
import hashlib
import json
import os

SEVERITY_MAP = {  # scanner-native -> unified vocabulary (policy.py consumes this)
    "CRITICAL": "critical", "HIGH": "high", "ERROR": "high",
    "MEDIUM": "medium", "MODERATE": "medium", "WARNING": "medium",
    "LOW": "low", "INFO": "low", "UNKNOWN": "low",
}

# Trivy's misconfig severities follow its check-catalog conventions (most
# infra checks rate HIGH), not CVSS bands. One-notch de-escalation keeps
# infrastructure findings out of the default blocking band; policy.yaml can
# re-escalate per path. Rationale in docs/architecture.md decision #4.
MISCONFIG_SEVERITY_MAP = {
    "CRITICAL": "high", "HIGH": "medium", "MEDIUM": "low", "LOW": "low",
}


class GateConfigError(Exception):
    """Missing/corrupt scanner output or policy file -> engine exit code 2."""


def load_json(path, layer):
    """Load a scanner report with the gate's exit-2 error contract.

    An empty file (0 bytes, scan never wrote) is treated as zero findings,
    not a crash. A non-empty unparseable file is a configuration error.
    """
    if not os.path.exists(path):
        raise GateConfigError(
            f"missing scanner output for layer '{layer}': {path}\n"
            f"  -> run the {layer} scan first (see README), "
            f"or restrict the run with --layer")
    if os.path.getsize(path) == 0:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise GateConfigError(
            f"corrupt JSON for layer '{layer}' ({path}): {exc}") from exc


def _fp(layer, rule, path, snippet):
    """Context fingerprint: sha256(layer|rule|file|whitespace-normalized snippet)[0:16].

    Survives line shifts (the snippet, not the line number, is the identity)
    and changes when the flagged code changes, so a waived finding re-appears
    as soon as the code is edited.
    """
    basis = f"{layer}|{rule}|{path}|{' '.join((snippet or '').split())}"
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


def _mk(layer, scanner, rule, sev, path, line, snippet, title, desc, fix,
        cwe=None, owasp=None):
    return {
        "id": None, "layer": layer, "scanner": scanner, "rule_id": rule,
        "title": title,
        "severity": SEVERITY_MAP.get((sev or "").upper(), "low"),
        "cwe": cwe, "owasp": owasp,
        "file": path, "line": line, "snippet": (snippet or "")[:160],
        "description": desc, "remediation": fix,
        "fingerprint": _fp(layer, rule, path, snippet),
        "waived": False, "waiver": None,
    }


def normalize_gitleaks(path):
    """gitleaks `dir` JSON -> secrets-layer findings.

    gitleaks 8.x carries the matched line in `Match`, not `Line`. The gate
    runs gitleaks with `--redact`, so `Match` is the constant string
    "REDACTED": fingerprints stay stable across runs and no secret value,
    even a fixture one, reaches a report.
    """
    data = load_json(path, "secrets")
    if not data:
        return []
    out = []
    for f in data:
        out.append(_mk(
            "secrets", "gitleaks", f["RuleID"], "CRITICAL",
            f["File"], f["StartLine"], (f.get("Match") or f.get("Line") or "")[:160],
            "Hardcoded secret committed to the repository",
            f.get("Description", ""),
            "Remove the secret; rotate it if ever real; load it from the "
            "environment or a secret store; add pre-commit detection."))
    return out


def normalize_semgrep(path):
    """semgrep `--json` output -> sast-layer findings."""
    data = load_json(path, "sast")
    results = (data or {}).get("results") or []
    out = []
    for r in results:
        ex = r.get("extra", {}) or {}
        meta = ex.get("metadata", {}) or {}
        message = ex.get("message") or ""
        # Prefer the explicit short title in rule metadata (a rule message can
        # start with dotted text like "yaml.load", which breaks sentence-splitting).
        title = meta.get("title") or message.split(". ")[0]
        # Windows runs of semgrep emit backslash separators; normalize to
        # forward slashes so paths match the register and policy scopes on
        # every platform, and so fingerprints are platform-independent.
        # Locked by tests/test_engine.py::t_semgrep_path_normalization.
        path = r["path"].replace("\\", "/")
        out.append(_mk(
            "sast", "semgrep", str(r.get("check_id", "?")).split(".")[-1],
            ex.get("severity", "LOW"),
            path, r.get("start", {}).get("line", 0),
            (ex.get("lines") or "")[:160],
            title, message,
            ex.get("fix") or meta.get("remediation") or _remediation_from_rule(meta),
            cwe=_first_cwe(meta), owasp=_owasp(meta)))
    return out


def normalize_trivy_vuln(path):
    """trivy fs --scanners vuln JSON -> sca-layer findings.

    File is encoded as '<target>::<package>' so downstream consumers
    (autofix, PR bot) can recover the package name.
    """
    data = load_json(path, "sca")
    out = []
    for res in (data or {}).get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion") or "no fix published"
            out.append(_mk(
                "sca", "trivy", v["VulnerabilityID"], v.get("Severity", "UNKNOWN"),
                f"{res['Target']}::{v['PkgName']}", 0,
                f"{v['PkgName']}=={v['InstalledVersion']}",
                f"Known vulnerability in {v['PkgName']} ({v['VulnerabilityID']})",
                v.get("Title") or v.get("Description") or
                "Dependency has a published vulnerability in the installed version.",
                f"Upgrade {v['PkgName']} to {fixed} (installed: {v['InstalledVersion']}).",
                cwe=_trivy_cwe(v),
                owasp="A03:2025 – Software Supply Chain Failures"))
    return out


def normalize_trivy_misconfig(path):
    """trivy fs --scanners misconfig JSON -> misconfig-layer findings.

    Severities pass through MISCONFIG_SEVERITY_MAP before entering the
    unified schema.
    """
    data = load_json(path, "misconfig")
    out = []
    for res in (data or {}).get("Results") or []:
        for m in res.get("Misconfigurations") or []:
            native = (m.get("Severity") or "MEDIUM").upper()
            out.append(_mk(
                "misconfig", "trivy", m["ID"],
                MISCONFIG_SEVERITY_MAP.get(native, native),
                res["Target"],
                (m.get("CauseMetadata") or {}).get("StartLine", 0),
                (m.get("Message") or "")[:160],
                m.get("Title", m["ID"]),
                m.get("Description", ""),
                m.get("Resolution") or "Follow the check's recommended configuration.",
                owasp="A02:2025 – Security Misconfiguration"))
    return out


def _first_cwe(meta):
    cwe = meta.get("cwe")
    if isinstance(cwe, list) and cwe:
        return str(cwe[0]).split(":")[0]
    return cwe if isinstance(cwe, str) else None


def _owasp(meta):
    val = meta.get("owasp")
    if isinstance(val, list) and val:
        return str(val[0])
    return val if isinstance(val, str) else None


def _trivy_cwe(vuln):
    cwes = vuln.get("CweIDs") or []
    return cwes[0] if cwes else None


def _remediation_from_rule(meta):
    refs = meta.get("references") or [None]
    ref = refs[0]
    return (f"Apply the rule's guidance"
            f"{' — see ' + ref if ref else ''}.")
