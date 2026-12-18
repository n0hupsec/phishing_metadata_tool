# -*- coding: utf-8 -*-
"""SMTP header parsing."""

import re
from email import policy
from email.parser import BytesParser

EMAIL_RE = re.compile(r"[\w.\-+]+@([\w.\-]+)")

HEADER_FIELDS = (
    "From", "To", "Subject", "Date",
    "Received-SPF", "Reply-To", "Return-Path",
)


def extract_email_headers(path):
    if not path:
        return {}
    try:
        with open(path, "rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
    except Exception as exc:
        return {"error": str(exc)}

    headers = {}
    for field in HEADER_FIELDS:
        value = message.get(field)
        if value:
            headers[field] = str(value)
    headers["DKIM-Signature"] = "Present" if message.get("DKIM-Signature") else "Missing"
    return headers


def extract_domain(value):
    if not value:
        return ""
    match = EMAIL_RE.search(value)
    return match.group(1).lower() if match else ""
