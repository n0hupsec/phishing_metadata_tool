# -*- coding: utf-8 -*-
"""Windows Internet Shortcut (.url) inspection."""

import os

SUSPICIOUS_SCHEMES = ("file:", "javascript:", "vbscript:", "data:")

SUSPICIOUS_KEYWORDS = (
    "cmd.exe", "powershell", ".exe", ".scr", ".bat", ".cmd",
    ".pif", ".vbs", ".js", ".lnk",
)


def _empty():
    return {
        "valid": False,
        "url": "",
        "icon": "",
        "suspicious": [],
        "error": None,
    }


def analyze(path):
    result = _empty()
    if os.path.splitext(path)[1].lower() != ".url":
        return result
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
    except OSError as exc:
        result["error"] = str(exc)
        return result

    fields = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            fields[key.strip().lower()] = value.strip()

    result["url"] = fields.get("url", "")
    result["icon"] = fields.get("iconfile", "")
    result["valid"] = bool(result["url"] or result["icon"])

    haystack = (result["url"] + " " + result["icon"]).lower()
    for scheme in SUSPICIOUS_SCHEMES:
        if scheme in haystack:
            result["suspicious"].append(scheme.rstrip(":"))
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in haystack and keyword not in result["suspicious"]:
            result["suspicious"].append(keyword)
    return result
