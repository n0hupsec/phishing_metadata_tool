# -*- coding: utf-8 -*-
"""Scoring regression tests."""

import os

import pytest

from phishing_metadata_tool.core import scoring
from phishing_metadata_tool.core import scripts
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def score_for(name, eml=None):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(os.path.join(FIXTURES, eml)) if eml else {}
    extras = {"script": scripts.analyze(path)}
    return scoring.calculate_risk_score(
        extract_metadata(path), headers, path, extras=extras
    )


@pytest.mark.parametrize("name,eml,expected", [
    ("test_malicious.bat", None, 0),
    ("test_malicious.vbs", None, 0),
    ("test_malicious.js", None, 0),
    ("test_dropper.cmd", None, 60),
    ("phishing_test.docx", "prueba_correo.eml", 100),
    ("prueba_maliciosa.docx", "prueba_correo.eml", 90),
    ("prueba_maliciosa.pdf", "prueba_correo.eml", 90),
    ("prueba_urgencia.docx", "prueba_correo.eml", 85),
    ("informe.docx", "correo_limpio.eml", 0),
    ("informe.docx", "correo_replyto.eml", 25),
    ("informe.docx", "correo_dmarc.eml", 80),
])
def test_score(name, eml, expected):
    score, _ = score_for(name, eml)
    assert score == expected


def test_double_extension_scores():
    score, findings = scoring.calculate_risk_score({}, {}, "factura.pdf.exe")
    assert score == 95
    assert any("double extension" in item["label"] for item in findings)


def test_rtl_override_scores():
    score, findings = scoring.calculate_risk_score({}, {}, "factura\u202efdp.exe")
    assert score == 95
    assert any("right-to-left" in item["label"] for item in findings)


def test_no_metadata_only_for_document_formats():
    score, findings = scoring.calculate_risk_score({}, {}, "test.bat")
    assert score == 50
    assert all(item["code"] != "no_metadata" for item in findings)
