# -*- coding: utf-8 -*-
"""Sandbox isolation tests."""

import os
import subprocess

from phishing_metadata_tool.core import sandbox

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def test_sandbox_score_matches_inline():
    from phishing_metadata_tool.main import scan
    path = os.path.join(FIXTURES, "prueba_maliciosa.docx")
    eml = os.path.join(FIXTURES, "prueba_correo.eml")
    inline = scan([path], eml, sandbox=False)[0]
    sandboxed = scan([path], eml, sandbox=True)[0]
    assert inline["score"] == sandboxed["score"]
    assert inline["severity"] == sandboxed["severity"]


def test_sandbox_missing_file_reports_error():
    result = sandbox.run_file("does_not_exist.docx")
    assert "error" in result


def test_sandbox_timeout_reported(monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="x", timeout=1)
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = sandbox.run_file("x.docx", timeout=1)
    assert "error" in result
    assert "timed out" in result["error"]
