# -*- coding: utf-8 -*-
"""Encrypted Office decryption tests."""

from phishing_metadata_tool.core import office


class FakeOfficeFile:
    def __init__(self, handle):
        pass
    def is_encrypted(self):
        return True
    def load_key(self, password=None):
        self.password = password
    def decrypt(self, buffer):
        buffer.write(b"PK\x03\x04decrypted")


class FakeModule:
    OfficeFile = FakeOfficeFile


def test_encrypted_without_password(monkeypatch, tmp_path):
    sample = tmp_path / "locked.docm"
    sample.write_bytes(b"blob")
    monkeypatch.setattr(office, "msoffcrypto", FakeModule)
    result = office.analyze(str(sample))
    assert result["encrypted"] is True
    assert result["decrypted"] is False
    assert result["macro_present"] is False


def test_encrypted_with_password(monkeypatch, tmp_path):
    sample = tmp_path / "locked.docm"
    sample.write_bytes(b"blob")
    monkeypatch.setattr(office, "msoffcrypto", FakeModule)

    class FakeParser:
        def __init__(self, path, data=None):
            self.data = data
        def detect_vba_macros(self):
            return True
        def extract_macros(self):
            yield ("", "", "", 'Sub AutoOpen()\nShell "cmd.exe"\nEnd Sub')
        def close(self):
            pass

    monkeypatch.setattr(office, "VBA_Parser", FakeParser)
    result = office.analyze(str(sample), password="hunter2")
    assert result["encrypted"] is True
    assert result["decrypted"] is True
    assert result["macro_present"] is True
    assert "autoopen" in result["suspicious"]
