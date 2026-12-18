"""Negative control for the Gauntlet: safe equivalents of every flagged pattern.

The gate must report ZERO findings from our rules on this file. If any rule
fires here, the rule's exclusion (pattern-not) is wrong — fix the rule, not
this file.
"""
import hashlib
import os
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["VBANK_SECRET"]          # secret from env


def get_account(db, account_id):
    return db.execute(                                          # parameterized
        "SELECT id, owner, balance FROM accounts WHERE id = ?", (account_id,)
    ).fetchone()


def import_profile(data):
    return yaml.safe_load(data)                                 # safe loader


def export_statement(fmt):
    return subprocess.run(["vbank-render", "--format", fmt],    # shell=False list
                          shell=False, capture_output=True)


def digest(word):
    return hashlib.sha256(word.encode()).hexdigest()            # modern hash


def partner_balance():
    return requests.get("https://partner.vbank.example/api/balance")  # TLS default
