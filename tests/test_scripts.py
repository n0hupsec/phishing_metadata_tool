# -*- coding: utf-8 -*-
"""Text script inspection tests."""

import os

from phishing_metadata_tool.core import scripts

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def test_benign_batch_is_not_suspicious():
    result = scripts.analyze(os.path.join(FIXTURES, "test_malicious.bat"))
    assert result["is_script"] is True
    assert result["suspicious"] == []


def test_dropper_cmd_is_suspicious():
    result = scripts.analyze(os.path.join(FIXTURES, "test_dropper.cmd"))
    assert result["is_script"] is True
    assert "powershell" in result["suspicious"]
    assert "certutil" in result["suspicious"]


def test_utf16_script(tmp_path):
    sample = tmp_path / "utf16.bat"
    sample.write_bytes("@echo off\npowershell -w hidden -enc AAA\n".encode("utf-16"))
    result = scripts.analyze(str(sample))
    assert result["is_script"] is True
    assert "powershell" in result["suspicious"]


def test_wrong_extension():
    assert scripts.analyze("notes.txt")["is_script"] is False
