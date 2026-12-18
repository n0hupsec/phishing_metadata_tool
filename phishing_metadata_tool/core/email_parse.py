# -*- coding: utf-8 -*-
"""Email structure: nested messages and archive contents."""

import io
import zipfile
from email import policy
from email.parser import BytesParser


def _list_zip_names(data):
    if not data:
        return []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.namelist()
    except Exception:
        return []


def analyze(path):
    """Return a list of attachments, flagging nested messages and archives."""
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
        }
        if content_type in ("application/zip", "application/x-zip-compressed"):
            info["zip_entries"] = _list_zip_names(payload)
        result["attachments"].append(info)
    return result
