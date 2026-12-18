# -*- coding: utf-8 -*-
"""Report construction tests."""

import os

from phishing_metadata_tool.core import report, scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def build_sample(name, eml=None):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(os.path.join(FIXTURES, eml)) if eml else {}
    metadata = extract_metadata(path)
    score, findings = scoring.calculate_risk_score(metadata, headers, path)
    return report.build(path, headers, metadata, score, findings)


def test_report_fields():
    result = build_sample("prueba_maliciosa.docx", "prueba_correo.eml")
    assert result["schema_version"] == 3
    assert result["file"] == "prueba_maliciosa.docx"
    assert len(result["sha256"]) == 64
    assert result["size"] > 0
    assert result["score"] == 90
    assert result["severity"] == "dangerous"
    assert "T" in result["generated_at"]
    assert any(item["code"] == "domain_mismatch" for item in result["findings"])


def test_render_text():
    result = build_sample("prueba_maliciosa.docx", "prueba_correo.eml")
    text = report.render_text(result)
    assert "ATTACHMENT" in text
    assert "EMAIL" in text
    assert "ASSESSMENT" in text
    assert "DANGEROUS" in text
    assert result["sha256"] in text
    assert "date" in text
    assert "time" in text


def test_findings_sorted_by_points():
    result = build_sample("prueba_maliciosa.docx", "prueba_correo.eml")
    text = report.render_text(result)
    assert text.index("+40") < text.index("+30") < text.index("+20")

def test_verdict_present():
    result = build_sample("prueba_maliciosa.docx", "prueba_correo.eml")
    assert result["verdict"]["headline"]
    assert result["verdict"]["advice"]
    assert "VERDICT" in report.render_text(result)
