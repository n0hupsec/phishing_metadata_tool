# -*- coding: utf-8 -*-
"""Shell Link parser tests."""

import struct

from phishing_metadata_tool.core import lnk

HEADER_SIZE = 0x4C
CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def _counted(text):
    raw = text.encode("utf-16-le")
    return struct.pack("<H", len(raw) // 2 + 1) + raw + b"\x00\x00"


def build_lnk(target, arguments="", working_dir=""):
    flags = 0x0002
    if working_dir:
        flags |= 0x0010
    if arguments:
        flags |= 0x0020

    header = struct.pack("<I", HEADER_SIZE) + CLSID + struct.pack("<I", flags)
    header += struct.pack("<I", 0) + b"\x00" * 24
    header += struct.pack("<I", 0) + struct.pack("<i", 0)
    header += struct.pack("<I", 0) + struct.pack("<H", 0) + struct.pack("<H", 0)
    header += struct.pack("<I", 0) + struct.pack("<I", 0)
    assert len(header) == HEADER_SIZE

    volume = struct.pack("<IIII", 0x10, 3, 0, 0x10)
    local = target.encode("cp1252") + b"\x00"
    suffix = b"\x00"
    volume_offset = 0x1C
    local_offset = volume_offset + len(volume)
    suffix_offset = local_offset + len(local)
    linkinfo_size = suffix_offset + len(suffix)
    linkinfo = struct.pack(
        "<IIIIIII",
        linkinfo_size, 0x1C, 0x01,
        volume_offset, local_offset, 0, suffix_offset,
    ) + volume + local + suffix

    data = header + linkinfo
    if working_dir:
        data += _counted(working_dir)
    if arguments:
        data += _counted(arguments)
    return data


def test_lnk_detects_cmd(tmp_path):
    sample = tmp_path / "evil.lnk"
    sample.write_bytes(build_lnk(
        r"C:\Windows\System32\cmd.exe",
        "/c powershell -nop -w hidden -enc AAAA",
    ))
    result = lnk.analyze(str(sample))
    assert result["valid"]
    assert "cmd.exe" in result["suspicious"]
    assert "powershell" in result["suspicious"]


def test_lnk_clean(tmp_path):
    sample = tmp_path / "notepad.lnk"
    sample.write_bytes(build_lnk(r"C:\Windows\System32\notepad.exe"))
    result = lnk.analyze(str(sample))
    assert result["valid"]
    assert result["suspicious"] == []


def test_lnk_wrong_extension():
    assert lnk.analyze("notes.txt")["valid"] is False


def test_lnk_corrupt(tmp_path):
    sample = tmp_path / "broken.lnk"
    sample.write_bytes(b"not a real lnk")
    result = lnk.analyze(str(sample))
    assert result["valid"] is False
    assert result["error"]
