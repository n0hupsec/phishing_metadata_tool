# -*- coding: utf-8 -*-
"""Filename and header indicators outside the scoring weights."""

import os
import re

DOC_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".zip", ".html",
)

EXECUTABLE_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".ps1", ".lnk", ".msi", ".jar",
)

RTL_CHARS = (
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
)

AUTH_RE = re.compile(r"\b(dmarc|dkim|spf)\s*=\s*([a-z]+)", re.IGNORECASE)

RESULT_RANK = {
    "fail": 5, "permerror": 4, "softfail": 4, "temperror": 4,
    "policy": 3, "neutral": 3, "none": 2, "pass": 0,
}


def rtl_override(path):
    name = os.path.basename(path)
    return any(ch in name for ch in RTL_CHARS)


def double_extension(path):
    """Return the visible document extension when the real one is executable."""
    name = os.path.basename(path).lower()
    stem, last = os.path.splitext(name)
    if last not in EXECUTABLE_EXTENSIONS:
        return None
    inner = os.path.splitext(stem)[1]
    if inner in DOC_EXTENSIONS:
        return inner.lstrip(".")
    return None


def parse_authentication_results(value):
    results = {}
    if not value:
        return results
    for kind, result in AUTH_RE.findall(value):
        kind = kind.lower()
        result = result.lower()
        current = results.get(kind)
        if current is None or RESULT_RANK.get(result, 0) > RESULT_RANK.get(current, 0):
            results[kind] = result
    return results
