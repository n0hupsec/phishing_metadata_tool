# -*- coding: utf-8 -*-
"""Office VBA macro inspection."""

import os

try:
    from oletools.olevba import VBA_Parser
except ImportError:
    VBA_Parser = None

try:
    import msoffcrypto
except ImportError:
    msoffcrypto = None

MACRO_EXTENSIONS = (
    ".docm", ".dotm", ".xlsm", ".xltm", ".pptm", ".potm",
    ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
)

SUSPICIOUS_KEYWORDS = (
    "autoopen", "document_open", "workbook_open", "auto_open",
    "shell", "createobject", "wscript.shell", "urlmon",
    "urldownloadtofile", "powershell", "cmd.exe",
    "environ", "getobject", "chr(",
)


def _empty():
    return {
        "macro_present": False,
        "suspicious": [],
        "encrypted": False,
        "error": None,
    }


def scan_code(code):
    """Return suspicious keywords found in a VBA source string."""
    if not code:
        return []
    lowered = code.lower()
    found = []
    for needle in SUSPICIOUS_KEYWORDS:
        if needle in lowered and needle not in found:
            found.append(needle)
    return found


def _is_encrypted(path):
    """Return True for password-protected Office documents."""
    if msoffcrypto is not None:
        try:
            with open(path, "rb") as handle:
                office = msoffcrypto.OfficeFile(handle)
                return bool(office.is_encrypted())
        except Exception:
            pass
    try:
        with open(path, "rb") as handle:
            snapshot = handle.read(1024 * 1024)
    except Exception:
        return False
    return b"EncryptedPackage" in snapshot or b"EncryptionInfo" in snapshot


def analyze(path):
    """Return macro information for an Office file."""
    result = _empty()
    extension = os.path.splitext(path)[1].lower()
    if extension not in MACRO_EXTENSIONS:
        return result

    if _is_encrypted(path):
        result["encrypted"] = True
        return result

    if VBA_Parser is None:
        result["error"] = "oletools not installed"
        return result
    try:
        parser = VBA_Parser(path)
    except Exception as exc:
        result["error"] = str(exc)
        return result
    try:
        if not parser.detect_vba_macros():
            return result
        result["macro_present"] = True
        for _name, _stream, _vba, code in parser.extract_macros():
            for needle in scan_code(code):
                if needle not in result["suspicious"]:
                    result["suspicious"].append(needle)
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        try:
            parser.close()
        except Exception:
            pass
    return result
