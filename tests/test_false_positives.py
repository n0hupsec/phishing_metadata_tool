# -*- coding: utf-8 -*-
"""False positive regression tests."""

import os

import pytest

from phishing_metadata_tool.core import scripts, scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def score_for(name, eml):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(os.path.join(FIXTURES, eml))
    extras = {"script": scripts.analyze(path)}
    return scoring.calculate_risk_score(extract_metadata(path), headers, path, extras=extras)


@pytest.mark.parametrize("name,eml,expected", [
    ("clean_word.docx", "correo_limpio.eml", 0),
    ("informe_eu.docx", "correo_subdominio.eml", 0),
    ("informe.docx", "correo_interno.eml", 0),
])
def test_clean_cases_safe(name, eml, expected):
    score, _ = score_for(name, eml)
    assert score == expected


def test_word_default_author_is_a_note():
    score, findings = score_for("clean_word.docx", "correo_limpio.eml")
    codes = {f["code"] for f in findings}
    assert "generic_author" in codes
    assert score == 0
    assert all(f["points"] == 0 for f in findings if f["code"] == "generic_author")


def test_dkim_missing_is_a_note_when_spf_passes():
    score, findings = score_for("informe.docx", "correo_interno.eml")
    dkim = [f for f in findings if f["code"] == "dkim_missing"]
    assert dkim and dkim[0]["points"] == 0


def test_dkim_missing_still_counts_without_spf():
    score, findings = scoring.calculate_risk_score(
        {}, {"From": "rrhh@empresa-real.com", "DKIM-Signature": "Missing"},
        "informe.docx", extras={},
    )
    dkim = [f for f in findings if f["code"] == "dkim_missing"]
    assert dkim and dkim[0]["points"] == 20
