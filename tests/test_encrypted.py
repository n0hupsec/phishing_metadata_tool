# -*- coding: utf-8 -*-
"""Encrypted Office and ZIP detection tests."""

from phishing_metadata_tool.core import email_parse, office, scoring


def test_office_encrypted(monkeypatch, tmp_path):
    sample = tmp_path / "locked.docm"
    sample.write_bytes(b"fake content")

    class FakeOffice:
        def __init__(self, handle):
            pass
        def is_encrypted(self):
            return True

    class FakeModule:
        OfficeFile = FakeOffice

    monkeypatch.setattr(office, "msoffcrypto", FakeModule)
    result = office.analyze(str(sample))
    assert result["encrypted"] is True
    assert result["macro_present"] is False


def test_office_not_encrypted_real_docx():
    import os
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "malicious", "informe.docx",
    )
    result = office.analyze(path)
    assert result["encrypted"] is False


def test_email_zip_encrypted(monkeypatch):
    import zipfile

    class FakeZipInfo:
        def __init__(self, name):
            self.filename = name
            self.flag_bits = 0x1

    class FakeZipFile:
        def __init__(self, *args, **kwargs):
            self._infos = [FakeZipInfo("secret.txt")]
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def namelist(self):
            return [i.filename for i in self._infos]
        def infolist(self):
            return self._infos

    monkeypatch.setattr(zipfile, "ZipFile", FakeZipFile)
    names, encrypted = email_parse._analyze_zip(b"fake")
    assert encrypted is True
    assert names == ["secret.txt"]


def test_scoring_encrypted_office():
    extras = {"office": {"encrypted": True, "macro_present": False, "suspicious": []}}
    score, findings = scoring.calculate_risk_score({}, {}, "document.docx", extras=extras)
    codes = {item["code"] for item in findings}
    assert "encrypted_office" in codes
    assert "no_metadata" in codes
    assert score == 25


def test_scoring_encrypted_zip():
    extras = {
        "email": {
            "attachments": [{
                "name": "locked.zip",
                "size": 100,
                "content_type": "application/zip",
                "nested_message": False,
                "zip_entries": [],
                "zip_encrypted": True,
            }],
            "error": None,
        },
    }
    score, findings = scoring.calculate_risk_score({}, {}, "document.docx", extras=extras)
    codes = {item["code"] for item in findings}
    assert "encrypted_zip" in codes
    assert score == 25
