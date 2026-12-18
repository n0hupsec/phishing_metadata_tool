# -*- coding: utf-8 -*-
"""PE inspection tests."""

import pytest

from phishing_metadata_tool.core import pe


def test_entropy_low():
    assert pe.entropy(b"\x00" * 512) == 0.0


def test_entropy_uniform():
    data = bytes(range(256)) * 4
    assert pe.entropy(data) == pytest.approx(8.0, abs=0.01)


def test_non_pe_extension():
    assert pe.analyze("notes.txt")["is_pe"] is False


def test_without_pefile(monkeypatch, tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(pe, "pefile", None)
    result = pe.analyze(str(sample))
    assert result["is_pe"] is False
    assert "pefile" in (result["error"] or "")


def _fake_pefile(section_data):
    class FakeSection:
        Name = b".text\x00\x00\x00"
        def get_data(self):
            return section_data

    class FakeDirectory:
        VirtualAddress = 0
        Size = 0

    class FakeOptional:
        DATA_DIRECTORY = [FakeDirectory() for _ in range(6)]

    class FakePE:
        def __init__(self, path, fast_load=False):
            self.OPTIONAL_HEADER = FakeOptional()
            self.sections = [FakeSection()]
        def parse_data_directories(self, directories=None):
            pass
        def close(self):
            pass

    class FakeModule:
        PE = FakePE
        DIRECTORY_ENTRY = {"IMAGE_DIRECTORY_ENTRY_SECURITY": 4}

    return FakeModule


def test_unsigned_not_packed(monkeypatch, tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    monkeypatch.setattr(pe, "pefile", _fake_pefile(b"\x00" * 2048))
    result = pe.analyze(str(sample))
    assert result["is_pe"] is True
    assert result["signed"] is False
    assert result["packed"] is False


def test_packed_section(monkeypatch, tmp_path):
    sample = tmp_path / "packed.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    monkeypatch.setattr(pe, "pefile", _fake_pefile(bytes(range(256)) * 8))
    result = pe.analyze(str(sample))
    assert result["packed"] is True
