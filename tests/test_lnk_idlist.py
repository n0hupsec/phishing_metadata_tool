# -*- coding: utf-8 -*-
"""LinkTargetIDList parsing tests."""

import struct

from phishing_metadata_tool.core import lnk

HEADER_SIZE = 0x4C
CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def build_shell_item(name):
    body = bytes([0x1F]) + b"\x00"
    body += struct.pack("<I", 0x1000)
    body += struct.pack("<I", 0)
    body += struct.pack("<H", 0x20)
    body += name.encode("cp1252") + b"\x00"
    item_size = 2 + len(body)
    return struct.pack("<H", item_size) + body


def build_idlist(items):
    body = b"".join(items)
    return struct.pack("<H", len(body) + 2) + body + b"\x00\x00"


def build_lnk_idlist_only(names):
    header = struct.pack("<I", HEADER_SIZE) + CLSID
    header += struct.pack("<I", 0x0001)
    header += struct.pack("<I", 0) + b"\x00" * 24
    header += struct.pack("<I", 0) + struct.pack("<i", 0)
    header += struct.pack("<I", 0) + struct.pack("<H", 0) + struct.pack("<H", 0)
    header += struct.pack("<I", 0) + struct.pack("<I", 0)
    assert len(header) == HEADER_SIZE
    items = [build_shell_item(n) for n in names]
    return header + build_idlist(items)


def test_idlist_extracts_shell_names(tmp_path):
    sample = tmp_path / "t.lnk"
    sample.write_bytes(build_lnk_idlist_only(["Users", "victim", "evil.exe"]))
    result = lnk.analyze(str(sample))
    assert result["valid"]
    assert result["shell_names"] == ["Users", "victim", "evil.exe"]


def test_idlist_reconstructs_target_when_linkinfo_missing(tmp_path):
    sample = tmp_path / "t.lnk"
    sample.write_bytes(build_lnk_idlist_only(["Users", "victim", "evil.exe"]))
    result = lnk.analyze(str(sample))
    assert result["target"] == "Users\\victim\\evil.exe"


def test_idlist_suspicious_name_scanned(tmp_path):
    sample = tmp_path / "t.lnk"
    sample.write_bytes(build_lnk_idlist_only(["evil_downloadstring.exe"]))
    result = lnk.analyze(str(sample))
    assert "downloadstring" in result["suspicious"]
