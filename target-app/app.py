"""VulnerableBank — deliberately insecure demo application.

This application is the scan target for the Secure Code Gate (PRJ_03).
Every flaw below is an intentional, documented test fixture, seeded to
exercise one detection layer of the gate. See README.md in this folder
for the full flaw register. DO NOT deploy this application anywhere.
"""
import hashlib
import os
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)
# [F1] hardcoded application secret (CWE-798) — caught by rule R2 + gitleaks
app.config["SECRET_KEY"] = "vbank-super-secret-key-2026"

DB_PATH = os.environ.get("VBANK_DB", "vbank.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/health")
def health():
    return jsonify(status="ok")


# [F2] SQL injection: f-string inside execute (CWE-89) — A05:2025 — rule R1
@app.route("/accounts/<account_id>")
def get_account(account_id):
    db = get_db()
    row = db.execute(
        f"SELECT id, owner, balance FROM accounts WHERE id = {account_id}"
    ).fetchone()
    return jsonify(dict(row)) if row else ("not found", 404)


# [F3] unsafe deserialization: yaml.load without SafeLoader (CWE-502) — A08:2025 — rule R4
@app.route("/import", methods=["POST"])
def import_profile():
    payload = yaml.load(request.data)  # no Loader = legacy unsafe load: can instantiate objects
    return jsonify(imported=payload)


# [F4] command injection: shell=True with request data (CWE-78) — A05:2025 — rule R3
@app.route("/export-statement")
def export_statement():
    fmt = request.args.get("format", "pdf")
    out = subprocess.run(
        f"vbank-render --format {fmt}", shell=True, capture_output=True
    )
    return jsonify(returncode=out.returncode)


# [F5] code evaluation of user input (CWE-95) — A05:2025 — rule R5
@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    return jsonify(result=eval(expr))


# [F6] weak hashing for password digest (CWE-327) — A04:2025 — rule R6
@app.route("/digest/<word>")
def digest(word):
    return jsonify(digest=hashlib.md5(word.encode()).hexdigest())


# [F7] TLS verification disabled for partner API call (CWE-295) — A04:2025 — rule R7
@app.route("/partner-balance")
def partner_balance():
    r = requests.get("https://partner.vbank.example/api/balance", verify=False)
    return jsonify(partner=r.json())


# [F14] path traversal: file path built from request args (CWE-22) — A01:2025 — rule R9
@app.route("/statement")
def statement():
    name = request.args.get("name", "latest.txt")
    with open(f"statements/{name}") as fh:
        return jsonify(content=fh.read())


# [F8] Flask debug mode enabled in production entrypoint (CWE-489) — A02:2025 — rule R8
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
