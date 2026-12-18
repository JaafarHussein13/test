"""policy.yaml evaluator.

The engine, not a scanner or a CI condition, makes the decision.
evaluate() splits non-waived findings into (blocking, warning) using the
policy's verdict lists, with per-path overrides.

Semantics, all validated at load time:

* Inheritance: a path scope that omits `block`/`warn`/`allow` falls back to
  the default verdict lists. A path entry overrides only the fields it
  explicitly sets, so a narrow scope cannot silently allow a finding
  (unit-tested).
* `allow`: a severity listed in `allow` is explicitly allowed - it is
  counted in the report and never blocks.
* Unclassified severities: a finding whose severity is in none of the three
  lists falls back to `warning`, never to a silent allow. The shipped policy
  classifies all four severities; this guards against a hand-edited policy
  that drops one from every list.
* Startup validation: severity names are checked against the unified
  vocabulary (critical/high/medium/low - normalizers map everything else to
  `low`, so the vocabulary is closed), verdict lists must not overlap (a
  severity in two lists would be ambiguous), and path entries must carry a
  `scope` glob. Without these checks a typo like `critcal` in `block` would
  silently narrow the blocking set.
"""
import fnmatch

import yaml

from normalizers import GateConfigError

# The unified severity vocabulary (normalizers.SEVERITY_MAP maps every
# scanner-native severity onto exactly these four values).
SEVERITY_VOCAB = ("critical", "high", "medium", "low")


def load(policy_path):
    """Load + validate policy.yaml. Malformed file -> GateConfigError (exit 2)."""
    try:
        with open(policy_path, encoding="utf-8") as fh:
            pol = yaml.safe_load(fh)
    except OSError as exc:
        raise GateConfigError(f"cannot read policy file {policy_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise GateConfigError(
            f"malformed policy file {policy_path}: {exc}") from exc
    if not isinstance(pol, dict) or not isinstance(pol.get("verdict"), dict):
        raise GateConfigError(
            f"policy file {policy_path} has no usable 'verdict' section "
            f"(expected verdict.block / verdict.warn / verdict.allow)")
    for key in ("block", "warn", "allow"):
        if pol["verdict"].get(key) is None:
            pol["verdict"][key] = []
    _validate(pol, policy_path)
    return pol


def _check_severity_list(lst, where, policy_path):
    if not isinstance(lst, list) or any(s not in SEVERITY_VOCAB for s in lst):
        raise GateConfigError(
            f"policy file {policy_path}: {where} must be a list of severities "
            f"from {list(SEVERITY_VOCAB)}, got {lst!r}")


def _validate(pol, policy_path):
    verdict = pol["verdict"]
    for key in ("block", "warn", "allow"):
        _check_severity_list(verdict[key] or [], f"verdict.{key}", policy_path)
    for a, b in (("block", "warn"), ("block", "allow"), ("warn", "allow")):
        overlap = sorted(set(verdict[a]) & set(verdict[b]))
        if overlap:
            raise GateConfigError(
                f"policy file {policy_path}: severity(ies) {overlap} appear in "
                f"both verdict.{a} and verdict.{b} — a severity must be "
                f"classified in exactly one list")
    for p in pol.get("paths") or []:
        if not isinstance(p, dict) or not p.get("scope"):
            raise GateConfigError(
                f"policy file {policy_path}: every paths entry needs a "
                f"'scope' glob, got {p!r}")
        for key in ("block", "warn", "allow"):
            if p.get(key) is not None:
                _check_severity_list(p[key], f"paths[{p['scope']}].{key}",
                                     policy_path)
    wf = pol.get("waivers_file")
    if wf is not None and not isinstance(wf, str):
        raise GateConfigError(
            f"policy file {policy_path}: waivers_file must be a path string")


def evaluate_pol(pol, findings):
    """Evaluate an already-loaded policy against non-waived findings.

    Path entries override ONLY the fields they explicitly set; the rest is
    inherited from the default verdict lists. A severity classified in no
    list fails safe to `warning` (never a silent allow).
    """
    verdict = pol["verdict"]
    blocking, warning = [], []
    for f in findings:
        if f["waived"]:
            continue
        scope_pol = verdict
        for p in pol.get("paths", []):
            if fnmatch.fnmatch(f["file"], p["scope"]):
                scope_pol = p          # last matching scope wins
        if f["severity"] in (scope_pol.get("block", verdict["block"]) or []):
            blocking.append(f)
        elif f["severity"] in (scope_pol.get("warn", verdict["warn"]) or []):
            warning.append(f)
        elif f["severity"] in (scope_pol.get("allow", verdict["allow"]) or []):
            pass                       # explicitly allowed by policy
        else:
            # unclassified severity falls back to warning, never a silent allow
            warning.append(f)
    return blocking, warning


def evaluate(policy_path, findings):
    """Convenience wrapper: load policy.yaml, then evaluate."""
    return evaluate_pol(load(policy_path), findings)
