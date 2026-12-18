# -*- coding: utf-8 -*-
"""Windows Shell Link (.lnk) inspection."""

import os
import struct

HEADER_SIZE = 0x4C
CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

FLAG_HAS_IDLIST = 0x0001
FLAG_HAS_LINKINFO = 0x0002
FLAG_HAS_NAME = 0x0004
FLAG_HAS_RELATIVE_PATH = 0x0008
FLAG_HAS_WORKING_DIR = 0x0010
FLAG_HAS_ARGUMENTS = 0x0020
FLAG_HAS_ICON_LOCATION = 0x0040

SUSPICIOUS_KEYWORDS = (
    "cmd.exe", "powershell", "pwsh", "wscript", "cscript", "mshta",
    "rundll32", "regsvr32", "wmic", "schtasks", "bitsadmin", "certutil",
    "http://", "https://", "-encodedcommand", "-enc ", "downloadstring",
    "frombase64string", "invoke-expression", "iex",
)


def _empty():
    return {
        "valid": False,
        "target": "",
        "name": "",
        "relative_path": "",
        "arguments": "",
        "working_dir": "",
        "icon": "",
        "suspicious": [],
        "error": None,
    }


def _decode_ansi(raw):
    for encoding in ("cp1252", "latin-1"):
        try:
            return raw.decode(encoding)
        except Exception:
            continue
    return raw.decode("latin-1", errors="ignore")


def _read_c_string(data, offset):
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return _decode_ansi(data[offset:end])


def _read_counted_string(data, offset):
    if offset + 2 > len(data):
        return "", len(data)
    count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    length = count * 2
    if offset + length > len(data):
        return "", len(data)
    raw = data[offset:offset + length]
    offset += length
    return raw.decode("utf-16-le", errors="ignore").rstrip("\x00"), offset


def parse(path):
    result = _empty()
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        result["error"] = str(exc)
        return result

    if len(data) < HEADER_SIZE:
        result["error"] = "file too short"
        return result
    if struct.unpack_from("<I", data, 0)[0] != HEADER_SIZE:
        result["error"] = "invalid header size"
        return result
    if data[4:20] != CLSID:
        result["error"] = "invalid shell link CLSID"
        return result

    flags = struct.unpack_from("<I", data, 0x14)[0]
    offset = HEADER_SIZE

    if flags & FLAG_HAS_IDLIST:
        if offset + 2 > len(data):
            result["error"] = "truncated IDList"
            return result
        idlist_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + idlist_size

    if flags & FLAG_HAS_LINKINFO:
        base = offset
        if base + 28 > len(data):
            result["error"] = "truncated LinkInfo"
            return result
        linkinfo_size = struct.unpack_from("<I", data, base)[0]
        header_size = struct.unpack_from("<I", data, base + 4)[0]
        linkinfo_flags = struct.unpack_from("<I", data, base + 8)[0]
        local_base_offset = struct.unpack_from("<I", data, base + 16)[0]
        suffix_offset = struct.unpack_from("<I", data, base + 24)[0]

        if linkinfo_flags & 0x01 and local_base_offset:
            target = _read_c_string(data, base + local_base_offset)
            if suffix_offset:
                suffix = _read_c_string(data, base + suffix_offset)
                if suffix:
                    target = target.rstrip("\\") + suffix
            result["target"] = target

        if header_size >= 0x24 and linkinfo_flags & 0x01:
            unicode_base = struct.unpack_from("<I", data, base + 28)[0]
            if unicode_base:
                start = base + unicode_base
                end = data.find(b"\x00\x00", start)
                if end != -1 and (end - start) % 2 == 0:
                    result["target"] = data[start:end].decode(
                        "utf-16-le", errors="ignore"
                    )

        offset = base + linkinfo_size

    if flags & FLAG_HAS_NAME:
        value, offset = _read_counted_string(data, offset)
        result["name"] = value
    if flags & FLAG_HAS_RELATIVE_PATH:
        value, offset = _read_counted_string(data, offset)
        result["relative_path"] = value
    if flags & FLAG_HAS_WORKING_DIR:
        value, offset = _read_counted_string(data, offset)
        result["working_dir"] = value
    if flags & FLAG_HAS_ARGUMENTS:
        value, offset = _read_counted_string(data, offset)
        result["arguments"] = value
    if flags & FLAG_HAS_ICON_LOCATION:
        value, offset = _read_counted_string(data, offset)
        result["icon"] = value

    haystack = " ".join(
        [result["target"], result["arguments"], result["working_dir"], result["icon"]]
    ).lower()
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in haystack and keyword not in result["suspicious"]:
            result["suspicious"].append(keyword)

    result["valid"] = True
    return result


def analyze(path):
    if os.path.splitext(path)[1].lower() != ".lnk":
        return _empty()
    try:
        return parse(path)
    except Exception as exc:
        result = _empty()
        result["error"] = str(exc)
        return result
