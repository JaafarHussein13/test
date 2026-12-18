"""Test fixtures for the secrets layer — NOT real credentials.

Formats chosen to exercise the detectors — verified against gitleaks 8.28.0:
the AWS-format value must be AKIA + 16 chars from [A-Z2-7] (base32 — digits
0, 1, 8, 9 are excluded by the default rule) with entropy >= 3; DBT- is our
own custom rule.
"""
AWS_ACCESS_KEY_ID = "AKIAQW3RTY7HJK2MZVXA"        # S1 — format valid, value fake
INTERNAL_SERVICE_TOKEN = "DBT-Zx9Pq2Rt7Yv4Km1L"   # S2 — custom rule target
