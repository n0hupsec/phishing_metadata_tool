# -*- coding: utf-8 -*-
"""SMTP header parsing."""

import re
from email import policy
from email.parser import BytesParser

EMAIL_RE = re.compile(r"[\w.\-+]+@([\w.\-]+)")

HEADER_FIELDS = (
    "From", "To", "Subject", "Date",
    "Reply-To", "Return-Path", "Authentication-Results",
    "List-Id", "List-Unsubscribe", "List-Post", "List-Subscribe", "List-Help",
    "Precedence",
    "Resent-From", "Resent-Date",
    "ARC-Authentication-Results", "ARC-Seal",
    "X-Gm-Original-From",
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
        values = message.get_all(field) or []
        if values:
            headers[field] = "; ".join(str(v) for v in values)

    spf_values = message.get_all("Received-SPF") or []
    if spf_values:
        headers["Received-SPF"] = "; ".join(str(v) for v in spf_values)

    sigs = message.get_all("DKIM-Signature") or []
    if sigs:
        headers["DKIM-Signature"] = "Present"
        for sig in sigs:
            match = re.search(r"\bd=([\w.\-]+)", str(sig), re.IGNORECASE)
            if match:
                headers["DKIM-Domain"] = match.group(1).lower()
                break
    else:
        headers["DKIM-Signature"] = "Missing"
    return headers


def extract_domain(value):
    if not value:
        return ""
    match = EMAIL_RE.search(value)
    return match.group(1).lower() if match else ""
