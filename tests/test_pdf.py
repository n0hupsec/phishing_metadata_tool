# -*- coding: utf-8 -*-
"""PDF active content tests."""

import os

from phishing_metadata_tool.core import pdf

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def test_pdf_with_javascript():
    result = pdf.analyze(os.path.join(FIXTURES, "test_javascript.pdf"))
    assert result["has_javascript"] is True


def test_pdf_clean():
    result = pdf.analyze(os.path.join(FIXTURES, "prueba_maliciosa.pdf"))
    assert result["has_javascript"] is False
    assert result["has_open_action"] is False
    assert result["has_launch"] is False


def test_pdf_wrong_extension():
    result = pdf.analyze("notes.txt")
    assert result["has_javascript"] is False


def test_pdf_corrupt():
    result = pdf.analyze(os.path.join(FIXTURES, "phishing_test.pdf"))
    assert result["has_javascript"] is False
