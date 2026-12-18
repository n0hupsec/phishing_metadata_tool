# -*- coding: utf-8 -*-
"""Email structure tests."""

import os

from phishing_metadata_tool.core import email_parse

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def test_plain_email():
    result = email_parse.analyze(os.path.join(FIXTURES, "prueba_correo.eml"))
    assert result["attachments"] == []


def test_nested_zip():
    result = email_parse.analyze(os.path.join(FIXTURES, "correo_nested.eml"))
    assert len(result["attachments"]) == 1
    entry = result["attachments"][0]
    assert entry["name"] == "archivo.zip"
    assert any(name.endswith(".exe") for name in entry["zip_entries"])


def test_nested_message():
    result = email_parse.analyze(os.path.join(FIXTURES, "correo_rfc822.eml"))
    nested = [entry for entry in result["attachments"] if entry["nested_message"]]
    assert len(nested) >= 1


def test_no_path():
    assert email_parse.analyze(None)["attachments"] == []
