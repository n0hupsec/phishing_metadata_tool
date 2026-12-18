# -*- coding: utf-8 -*-
"""Internet Shortcut (.url) tests."""

from phishing_metadata_tool.core import urlfile


def test_url_clean(tmp_path):
    sample = tmp_path / "home.url"
    sample.write_text("[InternetShortcut]\nURL=https://www.example.com/\n", encoding="utf-8")
    result = urlfile.analyze(str(sample))
    assert result["valid"]
    assert result["suspicious"] == []


def test_url_file_scheme(tmp_path):
    sample = tmp_path / "evil.url"
    sample.write_text(
        "[InternetShortcut]\nURL=file:///C:/Windows/System32/cmd.exe\n",
        encoding="utf-8",
    )
    result = urlfile.analyze(str(sample))
    assert result["valid"]
    assert "file" in result["suspicious"]
    assert "cmd.exe" in result["suspicious"]


def test_url_javascript(tmp_path):
    sample = tmp_path / "js.url"
    sample.write_text(
        "[InternetShortcut]\nURL=javascript:alert(1)\n",
        encoding="utf-8",
    )
    result = urlfile.analyze(str(sample))
    assert "javascript" in result["suspicious"]


def test_url_wrong_extension():
    assert urlfile.analyze("notes.txt")["valid"] is False
