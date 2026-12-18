# -*- coding: utf-8 -*-
"""Email structure: nested messages and archive contents."""

import io
import zipfile
from email import policy
from email.parser import BytesParser


def _analyze_zip(data):
    """Return (names, encrypted) for a zip payload."""
    if not data:
        return [], False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            encrypted = any(
                bool(info.flag_bits & 0x1) for info in archive.infolist()
            )
    except Exception:
        return [], False
    return names, encrypted


def analyze(path):
    """Return attachment list, flagging nested messages and archives."""
    result = {"attachments": [], "error": None}
    if not path:
        return result
    try:
        with open(path, "rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
    except Exception as exc:
        result["error"] = str(exc)
        return result

    for part in message.walk():
        content_type = part.get_content_type()
        filename = part.get_filename()
        if content_type == "message/rfc822":
            result["attachments"].append({
                "name": filename or "(nested message)",
                "size": 0,
                "content_type": content_type,
                "nested_message": True,
                "zip_entries": [],
                "zip_encrypted": False,
            })
            continue
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        info = {
            "name": filename,
            "size": len(payload),
            "content_type": content_type,
            "nested_message": False,
            "zip_entries": [],
            "zip_encrypted": False,
        }
        if content_type in ("application/zip", "application/x-zip-compressed"):
            names, encrypted = _analyze_zip(payload)
            info["zip_entries"] = names
            info["zip_encrypted"] = encrypted
        result["attachments"].append(info)
    return result
