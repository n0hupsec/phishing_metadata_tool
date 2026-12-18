# -*- coding: utf-8 -*-
"""YARA integration tests."""

from phishing_metadata_tool.core import yara


def test_no_rules_directory():
    result = yara.analyze("file.bin", None)
    assert result["matched"] == []
    assert result["error"] is None


def test_missing_module(monkeypatch, tmp_path):
    monkeypatch.setattr(yara, "yara", None)
    result = yara.analyze(str(tmp_path / "x.bin"), str(tmp_path))
    assert "yara-python" in (result["error"] or "")


def test_match(monkeypatch, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "demo.yar").write_text("rule demo { condition: true }", encoding="utf-8")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"data")

    class FakeMatch:
        rule = "demo"
        meta = {"description": "demo rule"}

    class FakeYara:
        @staticmethod
        def compile(filepaths):
            class Compiled:
                @staticmethod
                def match(path):
                    return [FakeMatch()]
            return Compiled()

    monkeypatch.setattr(yara, "yara", FakeYara)
    result = yara.analyze(str(sample), str(rules))
    assert result["matched"][0]["rule"] == "demo"


def test_no_rules_found(monkeypatch, tmp_path):
    monkeypatch.setattr(yara, "yara", object())
    result = yara.analyze(str(tmp_path / "x.bin"), str(tmp_path))
    assert result["error"] == "no rules found"
