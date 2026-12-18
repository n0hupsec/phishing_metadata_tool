# -*- coding: utf-8 -*-
"""Email structure: nested messages and archive contents."""

import io
import os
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

def save_attachments(path, directory):
    """Write attachments from a message to directory; returns written paths."""
    written = []
    if not path:
        return written
    try:
        with open(path, "rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
    except Exception:
        return written
    os.makedirs(directory, exist_ok=True)
    for index, part in enumerate(message.walk()):
        content_type = part.get_content_type()
        filename = part.get_filename()
        if content_type == "message/rfc822":
            payload = part.as_bytes()
            filename = filename or "nested-{}.eml".format(index)
        else:
            payload = part.get_payload(decode=True)
        if payload is None or not filename:
            continue
        safe = os.path.basename(filename)
        if not safe or safe in (".", ".."):
            continue
        target = os.path.join(directory, safe)
        if os.path.exists(target):
            target = os.path.join(directory, "{}-{}".format(index, safe))
        with open(target, "wb") as out:
            out.write(payload)
        written.append(target)
    return written
