# -*- coding: utf-8 -*-
"""Read text scripts and flag dangerous commands."""

import os

SCRIPT_EXTENSIONS = (
    ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".psm1",
)

SUSPICIOUS_KEYWORDS = (
    "powershell", "pwsh", "certutil", "bitsadmin", "mshta",
    "wscript.shell", "scripting.filesystemobject", "shell.application",
    "activexobject", "xmlhttp", "msxml2", "urldownloadtofile",
    "downloadstring", "downloadfile", "frombase64string",
    "invoke-expression", "iex(", "-encodedcommand", "-enc ", "-en ",
    "vssadmin", "bcdedit", "schtasks", "reg add", "reg delete",
    "wmic", "rundll32", "regsvr32", "invoke-webrequest",
    "start-process", "cmd.exe /c", "cmd /c", "hidden",
)


def _decode(raw):
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="ignore")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _empty():
    return {"is_script": False, "suspicious": [], "error": None}


def analyze(path):
    result = _empty()
    extension = os.path.splitext(path)[1].lower()
    if extension not in SCRIPT_EXTENSIONS:
        return result
    try:
        with open(path, "rb") as handle:
            raw = handle.read(2 * 1024 * 1024)
    except OSError as exc:
        result["error"] = str(exc)
        return result
    result["is_script"] = True
    if not raw:
        return result
    text = _decode(raw).lower()
    # cmd.exe treats ^ as escape: c^e^r^t^u^t becomes certutil when normalised
    text = text.replace("^", "")
    found = []
    for needle in SUSPICIOUS_KEYWORDS:
        if needle in text and needle not in found:
            found.append(needle.strip())
    result["suspicious"] = found
    return result
