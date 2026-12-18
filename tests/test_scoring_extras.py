# -*- coding: utf-8 -*-
"""Scoring with extras (office, pdf, email) tests."""

from phishing_metadata_tool.core import scoring


def _score(metadata, headers, path, extras):
    score, findings = scoring.calculate_risk_score(
        metadata, headers, path, extras=extras
    )
    return score, {item["code"] for item in findings}


def test_macro_present_and_suspicious():
    extras = {
        "office": {
            "macro_present": True,
            "suspicious": ["autoopen", "shell", "urldownloadtofile"],
        },
    }
    score, codes = _score(
        {"author": "someone@empresa.com"},
        {"From": "someone@empresa.com", "DKIM-Signature": "Present",
         "Received-SPF": "pass"},
        "documento.docm",
        extras,
    )
    assert "macro_present" in codes
    assert "macro_suspicious" in codes
    assert score == 70


def test_macro_present_but_clean():
    extras = {
        "office": {"macro_present": True, "suspicious": []},
    }
    score, codes = _score(
        {"author": "someone@empresa.com"},
        {"From": "someone@empresa.com", "DKIM-Signature": "Present",
         "Received-SPF": "pass"},
        "documento.docm",
        extras,
    )
    assert "macro_present" in codes
    assert "macro_suspicious" not in codes
    assert score == 25


def test_pdf_with_javascript():
    extras = {"pdf": {"has_javascript": True, "has_open_action": True}}
    score, codes = _score({}, {}, "malware.pdf", extras)
    assert "pdf_javascript" in codes
    assert "pdf_open_action" in codes
    assert score == 30 + 25 + 5


def test_nested_archive_executable():
    extras = {
        "email": {
            "attachments": [
                {
                    "name": "archivo.zip",
                    "size": 120,
                    "content_type": "application/zip",
                    "nested_message": False,
                    "zip_entries": ["informe.pdf.exe"],
                }
            ],
            "error": None,
        },
    }
    score, codes = _score({}, {}, "documento.docx", extras)
    assert "nested_archive_executable" in codes
    assert score == 30


def test_nested_message():
    extras = {
        "email": {
            "attachments": [
                {
                    "name": "forwarded.eml",
                    "size": 0,
                    "content_type": "message/rfc822",
                    "nested_message": True,
                    "zip_entries": [],
                }
            ],
            "error": None,
        },
    }
    score, codes = _score({}, {}, "documento.docx", extras)
    assert "nested_message" in codes
    assert score == 15 + 5
