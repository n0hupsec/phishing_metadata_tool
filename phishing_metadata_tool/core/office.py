# -*- coding: utf-8 -*-
"""Office VBA macro inspection."""

import io
import os
import zipfile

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
        "decrypted": False,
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


OOXML_EXTENSIONS = (
    ".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xltm",
    ".pptx", ".pptm", ".potm",
)


def _is_ooxml(path):
    return os.path.splitext(path)[1].lower() in OOXML_EXTENSIONS


def _zip_ok(path):
    """Try to read the central directory; rejects truncated or bogus files."""
    try:
        with zipfile.ZipFile(path) as archive:
            archive.namelist()
        return True
    except Exception:
        return False


def _is_encrypted(path):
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


def _decrypt(path, password):
    if msoffcrypto is None:
        return None
    try:
        with open(path, "rb") as handle:
            office = msoffcrypto.OfficeFile(handle)
            office.load_key(password=password)
            buffer = io.BytesIO()
            office.decrypt(buffer)
        return buffer.getvalue()
    except Exception:
        return None


def _scan(result, path, data):
    if VBA_Parser is None:
        result["error"] = "oletools not installed"
        return result
    if data is None and _is_ooxml(path) and not _zip_ok(path):
        result["error"] = "not a valid OOXML package"
        return result
    try:
        if data is None:
            parser = VBA_Parser(path)
        else:
            parser = VBA_Parser(path, data=data)
    except Exception as exc:
        result["error"] = str(exc)
        return result
    try:
        if parser.detect_vba_macros():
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


def analyze(path, password=None):
    """Return macro information for an Office file.

    If the document is encrypted and a password is given, the content is
    decrypted in memory and inspected for macros.
    """
    result = _empty()
    if os.path.splitext(path)[1].lower() not in MACRO_EXTENSIONS:
        return result

    if _is_encrypted(path):
        result["encrypted"] = True
        if not password:
            return result
        data = _decrypt(path, password)
        if data is None:
            result["error"] = "unable to decrypt"
            return result
        result["decrypted"] = True
        return _scan(result, path, data)

    return _scan(result, path, None)
