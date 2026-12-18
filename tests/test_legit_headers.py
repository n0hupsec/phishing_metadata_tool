# -*- coding: utf-8 -*-
"""Legitimate email patterns that must not be flagged."""

import os

import pytest

from phishing_metadata_tool.core import scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def score_for(name, eml):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(os.path.join(FIXTURES, eml))
    return scoring.calculate_risk_score(extract_metadata(path), headers, path, extras={})


@pytest.mark.parametrize("name", [
    "correo_lista.eml",
    "correo_reenviado.eml",
])
def test_legit_patterns_score_zero(name):
    score, _ = score_for(name, name)
    assert score == 0


def test_mailing_list_downgrades_reply_to_and_return_path():
    score, findings = score_for("correo_lista.eml", "correo_lista.eml")
    codes = {f["code"]: f for f in findings}
    assert codes["reply_to_mismatch"]["points"] == 0
    assert codes["return_path_mismatch"]["points"] == 0
    assert "mailing list" in codes["reply_to_mismatch"]["label"]


def test_forwarded_downgrades_spf_fail():
    score, findings = score_for("correo_reenviado.eml", "correo_reenviado.eml")
    spf = [f for f in findings if f["code"] == "spf_fail"]
    assert spf and spf[0]["points"] == 0
    assert "forwarded" in spf[0]["label"]


def test_reply_to_still_counts_without_list_headers():
    score, findings = score_for("informe.docx", "correo_replyto.eml")
    codes = {f["code"]: f for f in findings}
    assert codes["reply_to_mismatch"]["points"] == 25
