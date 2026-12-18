"""Waiver registry: documented, expiring exceptions.

A waiver applies only while `expires >= today` AND the fingerprint matches.
Change the flagged code and the fingerprint changes, so the finding returns;
pass the expiry date and it returns too. Every run prints the waived list
into the report. Unlike inline `# nosemgrep` / `# gitleaks:allow`, a waiver
has an owner, a reason, a filing date and a hard expiry, all in one
versioned file.
"""
import datetime
import os

import yaml

from normalizers import GateConfigError

REQUIRED_FIELDS = ("fingerprint", "reason", "owner", "filed", "expires")


def load(path):
    """Load + validate the waiver registry. Broken registry -> exit 2."""
    if not os.path.exists(path):
        raise GateConfigError(
            f"waivers file not found: {path} "
            f"(the policy's waivers_file must exist; create it or fix policy.yaml)")
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise GateConfigError(f"malformed waivers file {path}: {exc}") from exc
    waivers = (data or {}).get("waivers") or []
    for i, w in enumerate(waivers):
        missing = [k for k in REQUIRED_FIELDS if not w.get(k)]
        if missing:
            raise GateConfigError(
                f"waiver #{i + 1} in {path} is missing required fields: "
                f"{', '.join(missing)}\n"
                f"  every waiver MUST have: fingerprint, reason, owner, filed, expires")
    return waivers


def apply(findings, waiver_path, today=None):
    """Mark findings whose fingerprint has an active (unexpired) waiver."""
    today = today or datetime.date.today()
    active = []
    for w in load(waiver_path):
        try:
            if datetime.date.fromisoformat(str(w["expires"])) >= today:
                active.append(w)
        except ValueError as exc:
            raise GateConfigError(
                f"waiver with fingerprint {w['fingerprint']} has a bad "
                f"'expires' date: {w['expires']} (use YYYY-MM-DD)") from exc
    for f in findings:
        w = next((w for w in active if w["fingerprint"] == f["fingerprint"]), None)
        if w:
            f["waived"] = True
            f["waiver"] = {"reason": w["reason"], "owner": w["owner"],
                           "filed": w["filed"], "expires": w["expires"]}
    return findings
