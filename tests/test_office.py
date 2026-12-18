# -*- coding: utf-8 -*-
"""Office macro inspection tests."""

import zipfile

from phishing_metadata_tool.core import office


def test_scan_code():
    code = 'Sub AutoOpen()\nShell "cmd.exe"\nEnd Sub'
    found = office.scan_code(code)
    assert "autoopen" in found
    assert "shell" in found
    assert "cmd.exe" in found


def test_scan_code_clean():
    code = 'Sub Hello()\nMsgBox "hola"\nEnd Sub'
    assert office.scan_code(code) == []


def test_analyze_with_mock(monkeypatch, tmp_path):
    sample = tmp_path / "fake.docm"
    with zipfile.ZipFile(sample, "w") as z:
        z.writestr("dummy.txt", "x")

    class FakeParser:
        def __init__(self, path):
            self.path = path
        def detect_vba_macros(self):
            return True
        def extract_macros(self):
            yield ("", "", "", 'Sub AutoOpen()\nShell "cmd.exe"\nEnd Sub')
        def close(self):
            pass

    monkeypatch.setattr(office, "VBA_Parser", FakeParser)
    result = office.analyze(str(sample))
    assert result["macro_present"] is True
    assert "autoopen" in result["suspicious"]
    assert "shell" in result["suspicious"]


def test_analyze_without_macros(monkeypatch, tmp_path):
    sample = tmp_path / "fake.docm"
    with zipfile.ZipFile(sample, "w") as z:
        z.writestr("dummy.txt", "x")

    class FakeParser:
        def __init__(self, path):
            pass
        def detect_vba_macros(self):
            return False
        def close(self):
            pass

    monkeypatch.setattr(office, "VBA_Parser", FakeParser)
    result = office.analyze(str(sample))
    assert result["macro_present"] is False
    assert result["suspicious"] == []


def test_analyze_wrong_extension():
    result = office.analyze("notes.txt")
    assert result["macro_present"] is False


def test_analyze_without_oletools(monkeypatch):
    monkeypatch.setattr(office, "VBA_Parser", None)
    result = office.analyze("fake.docm")
    assert "oletools" in (result["error"] or "").lower()
