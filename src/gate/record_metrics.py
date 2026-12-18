"""Record one gate run into docs/metrics/history.csv (path from paths.py).

Called automatically by the runners (gate.ps1 / gate.sh 'all'/'metrics') and
by CI on push to main, after the gate ran — the directory and the header row
are created on the fly, never by hand. Columns:
date,sha,total_ms,blocking,warning,source. total_ms is the sum of the
per-layer scan timers (gate-reports/scan-times.tsv, written by the timed
scan steps). Without that file, total_ms falls back to the engine's
normalize timings; the `source` column records which one the row holds so
the trend never mixes the two.
"""
import csv
import datetime
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths

HISTORY = os.path.join(paths.METRICS_DIR, "history.csv")
HEADER = ["date", "sha", "total_ms", "blocking", "warning", "source"]


def _commit():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip() or "unknown"
    except Exception:
        return "unknown"


def _sum_scan_times(path=paths.reports_file("scan-times.tsv")):
    if not os.path.exists(path):
        return None
    total = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                total += int(parts[1])
    return total or None


def main(metrics_path=paths.reports_file("metrics.json")):
    if not os.path.exists(metrics_path):
        # clean config error, no stack trace: the gate has not run yet
        print(f"CONFIG ERROR (exit 2): {metrics_path} not found — run the gate "
              f"first ('gate' step / python src/gate/run_gate.py); docs/metrics/ "
              f"is created automatically once the report exists.",
              file=sys.stderr)
        return 2
    with open(metrics_path, encoding="utf-8") as fh:
        m = json.load(fh)
    scan_total = _sum_scan_times()
    if scan_total is not None:
        total_ms, source = scan_total, "scan-timers"
    else:
        total_ms, source = int(round(sum(m.get("layer_ms", {}).values()))), "normalize"
    row = [datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
           _commit(), total_ms, m.get("blocking", 0), m.get("warning", 0), source]

    exists = os.path.exists(HISTORY)
    os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
    with open(HISTORY, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if not exists:
            w.writerow(HEADER)
        w.writerow(row)
    print(f"recorded {row} -> {HISTORY}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
