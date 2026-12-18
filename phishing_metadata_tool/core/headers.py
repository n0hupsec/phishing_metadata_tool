# -*- coding: utf-8 -*-
"""SMTP header parsing."""

import re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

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


DKIM_REQUIRED_TAGS = ("v", "a", "b", "bh", "d", "h", "s")
ARC_REQUIRED_TAGS = ("i", "cv", "a", "b")


def _parse_signature_tags(value):
    tags = {}
    for part in str(value).split(";"):
        if "=" in part:
            key, _, val = part.partition("=")
            key = key.strip().lower()
            if key:
                tags[key] = val.strip()
    return tags


def _dkim_wellformed(signature):
    tags = _parse_signature_tags(signature)
    return all(tags.get(tag) for tag in DKIM_REQUIRED_TAGS)


def _arc_seal_wellformed(signature):
    tags = _parse_signature_tags(signature)
    if not all(tags.get(tag) for tag in ARC_REQUIRED_TAGS):
        return False
    return tags.get("cv") != "fail"


def _date_parses(value):
    if not value:
        return False
    try:
        parsedate_to_datetime(str(value))
        return True
    except (TypeError, ValueError, IndexError):
        return False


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
        headers["DKIM-Structurally-Valid"] = any(_dkim_wellformed(s) for s in sigs)
        for sig in sigs:
            match = re.search(r"\bd=([\w.\-]+)", str(sig), re.IGNORECASE)
            if match:
                headers["DKIM-Domain"] = match.group(1).lower()
                break
    else:
        headers["DKIM-Signature"] = "Missing"
        headers["DKIM-Structurally-Valid"] = False

    arc_seals = message.get_all("ARC-Seal") or []
    headers["ARC-Seal-Valid"] = any(_arc_seal_wellformed(s) for s in arc_seals)

    resent_dates = message.get_all("Resent-Date") or []
    headers["Resent-Date-Valid"] = any(_date_parses(s) for s in resent_dates)

    return headers


def extract_domain(value):
    if not value:
        return ""
    match = EMAIL_RE.search(value)
    return match.group(1).lower() if match else ""
