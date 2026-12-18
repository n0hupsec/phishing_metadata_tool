# -*- coding: utf-8 -*-
"""Attachment extraction from .eml files."""

import os

from phishing_metadata_tool.core import email_parse

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def test_save_nested_zip(tmp_path):
    written = email_parse.save_attachments(
        os.path.join(FIXTURES, "correo_nested.eml"), str(tmp_path)
    )
    names = [os.path.basename(p) for p in written]
    assert "archivo.zip" in names


def test_save_nested_message(tmp_path):
    written = email_parse.save_attachments(
        os.path.join(FIXTURES, "correo_rfc822.eml"), str(tmp_path)
    )
    names = [os.path.basename(p) for p in written]
    assert any(name.endswith(".eml") for name in names)


def test_no_path(tmp_path):
    assert email_parse.save_attachments(None, str(tmp_path)) == []
