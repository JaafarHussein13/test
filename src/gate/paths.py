"""paths.py — single source of truth for where every generated file goes.

Every entry point (run_gate, autofix, record_metrics, pr_review) and the
runners (gate.ps1 / gate.sh / .github/workflows/gate.yml) take their output
locations from the constants here, so a report can never land in the wrong
place and no directory ever has to be created or moved by hand: ensure_dir()
makes each destination before the first write, and the save_evidence_*
helpers stamp and place evidence files automatically.

Output map (the committed structure, produced automatically):

  gate-reports/    raw scanner outputs + engine reports (transient,
                   gitignored; CI uploads them as a build artifact)
      gitleaks.json / semgrep.json / trivy-vuln.json / trivy-misconfig.json
      pip-audit.json            (CI only)
      scan-times.tsv            (written by the timed scan steps)
      gate-report.json          (machine-readable unified report)
      gate-report.md            (human-readable unified report)
      metrics.json              (per-run verdict + timing summary)
      pr-review-payload.json    (PR review bot, CI only)

  docs/evidence/   the committed, date-stamped evidence pack
      YYYY-MM-DD-gate-report.md   (copy of the unified report)
      YYYY-MM-DD-gauntlet.txt     (captured gauntlet test output)
      YYYY-MM-DD-engine-tests.txt (captured engine unit test output)
      YYYY-MM-DD-semgrep-test.txt (captured semgrep rule-test output)
      A fresh run overwrites the same day's file in place; run history
      lives in git commits and docs/metrics/history.csv, not in extra
      copies. Screenshots are added here manually, named
      YYYY-MM-DD-what.png (they need the GitHub UI).

  docs/metrics/    history.csv — one appended row per recorded gate run

  docs/autofix/    requirements-suggested.txt — suggested lowest-safe pins

Changing one constant here moves that whole family of outputs; keep the
$-constants in gate.ps1 and the shell variables in gate.sh in sync.
"""
import datetime
import os
import shutil

# --- destination directories -------------------------------------------------
REPORTS_DIR = "gate-reports"        # transient scanner/engine outputs
EVIDENCE_DIR = "docs/evidence"      # committed date-stamped evidence pack
METRICS_DIR = "docs/metrics"        # committed metrics history
AUTOFIX_DIR = "docs/autofix"        # committed autofix suggestion


def ensure_dir(path):
    """Create a destination directory (and parents); safe to call always."""
    os.makedirs(path, exist_ok=True)


def _today():
    """UTC date used in every evidence file name (YYYY-MM-DD)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def evidence_path(kind, ext="txt", date=None):
    """The date-stamped evidence file name for one artifact kind."""
    return os.path.join(EVIDENCE_DIR, f"{date or _today()}-{kind}.{ext}")


def save_evidence_text(text, kind, ext="txt"):
    """Write captured output as docs/evidence/YYYY-MM-DD-<kind>.<ext>.

    Overwrites the same day's file in place, so a re-run always leaves the
    freshest evidence under the same name. Returns the path written.
    """
    path = evidence_path(kind, ext)
    ensure_dir(os.path.dirname(path))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def save_evidence_copy(src, kind):
    """Copy an existing generated report into the evidence pack.

    Missing source (e.g. a partial run) is not an error: returns None and
    writes nothing, so evidence capture never breaks the pipeline.
    """
    if not src or not os.path.exists(src):
        return None
    ext = os.path.splitext(src)[1].lstrip(".") or "txt"
    dst = evidence_path(kind, ext)
    ensure_dir(os.path.dirname(dst))
    shutil.copyfile(src, dst)
    return dst


def reports_file(name):
    """Path of a transient file inside gate-reports/."""
    return os.path.join(REPORTS_DIR, name)
