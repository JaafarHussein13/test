"""Regression tests for the nine custom Semgrep rules.

Run with:  semgrep --test src/rules/semgrep/tests
(CI refreshes the rules copy in this directory first, so the suite always
tests the current vulnerablebank-rules.yaml — single source of truth.)

Convention: an annotation comment naming a rule on the line ABOVE a statement
marks that line as one where the rule MUST fire; safe lines carry no
annotation — if the rule fires there, the test fails. Every unsafe line is a
minimal reproduction of one flaw-register entry; every safe line is the
corresponding safe equivalent from the negative control.
"""
import hashlib
import os
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


# --- R1 SQL injection (F2) ------------------------------------------------
def sql_unsafe_fstring(db, uid):
    # ruleid: vulnerablebank-flask-sql-injection
    return db.execute(f"SELECT * FROM accounts WHERE id = {uid}")

def sql_unsafe_concat(db, uid):
    # ruleid: vulnerablebank-flask-sql-injection
    return db.execute("SELECT * FROM accounts WHERE id = " + uid)

def sql_unsafe_format(db, uid):
    # ruleid: vulnerablebank-flask-sql-injection
    return db.execute("SELECT * FROM accounts WHERE id = {}".format(uid))

def sql_safe_parameterized(db, uid):
    return db.execute("SELECT * FROM accounts WHERE id = ?", (uid,))


# --- R2 hardcoded secret (F1) ----------------------------------------------
# ruleid: vulnerablebank-hardcoded-secret
app.config["SECRET_KEY"] = "vbank-super-secret-key-2026"

def secret_safe():
    return os.environ["VBANK_SECRET"]

def secret_safe_env_config(app):
    app.config["SECRET_KEY"] = os.environ["VBANK_SECRET"]  # env lookup is the fix — must NOT fire


# --- R3 shell=True (F4) -----------------------------------------------------
def cmd_unsafe():
    # ruleid: vulnerablebank-subprocess-shell-true
    subprocess.run("render " + request.args.get("f"), shell=True)

def cmd_safe():
    subprocess.run(["render", request.args.get("f")], shell=False)


# --- R4 unsafe yaml.load (F3) -----------------------------------------------
# bare no-Loader form: the legacy unsafe load — unambiguous CWE-502 ground truth
def yml_unsafe_legacy(data):
    # ruleid: vulnerablebank-yaml-unsafe-load
    return yaml.load(data)

# FullLoader: not SafeLoader, guarantees version-dependent (CVE-2020-14343)
def yml_unsafe_fullloader(data):
    # ruleid: vulnerablebank-yaml-unsafe-load
    return yaml.load(data, Loader=yaml.FullLoader)

def yml_safe(data):
    return yaml.safe_load(data)

def yml_safe_explicit(data):
    return yaml.load(data, Loader=yaml.SafeLoader)


# --- R5 eval on user input (F5) ---------------------------------------------
def eval_unsafe():
    # ruleid: vulnerablebank-eval-user-input
    return eval(request.args.get("expr"))

def eval_safe_literal():
    return eval("1+1")


# --- R6 weak hash (F6) -------------------------------------------------------
def md5_unsafe(word):
    # ruleid: vulnerablebank-weak-hash
    return hashlib.md5(word.encode()).hexdigest()

def sha256_safe(word):
    return hashlib.sha256(word.encode()).hexdigest()


# --- R7 TLS verification off (F7) --------------------------------------------
def tls_unsafe():
    # ruleid: vulnerablebank-requests-verify-off
    return requests.get("https://x.example", verify=False)

def tls_safe():
    return requests.get("https://x.example")


# --- R8 Flask debug on (F8) ---------------------------------------------------
def run_unsafe(flask_app):
    # ruleid: vulnerablebank-flask-debug-on
    flask_app.run(host="0.0.0.0", port=5000, debug=True)

def run_safe(flask_app):
    flask_app.run(host="0.0.0.0", port=5000, debug=False)


# --- R9 path traversal via taint (F14) ----------------------------------------
def traversal_unsafe():
    name = request.args.get("name", "latest.txt")
    # ruleid: vulnerablebank-request-path-traversal
    return open(f"statements/{name}").read()

def traversal_safe_constant():
    return open("statements/latest.txt").read()

def traversal_safe_basename():
    import posixpath
    name = posixpath.basename(request.args.get("name", "latest.txt"))
    return open(f"statements/{name}").read()
