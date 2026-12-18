# -*- coding: utf-8 -*-
"""Header forgery hardening tests."""

import os

from phishing_metadata_tool.core import scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def score_for(name):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(path)
    return scoring.calculate_risk_score(extract_metadata(path), headers, path, extras={})


def test_list_id_without_companion_is_not_exempt():
    score, _ = score_for("correo_falso_lista.eml")
    assert score == 35


def test_list_id_unrelated_domain_is_not_exempt():
    score, _ = score_for("correo_lista_ajena.eml")
    assert score == 35


def test_precedence_alone_is_not_exempt():
    score, _ = score_for("correo_precedence_solo.eml")
    assert score == 35


def test_forward_without_resent_date_is_not_exempt():
    score, _ = score_for("correo_forward_sin_resent_date.eml")
    assert score == 30


def test_arc_chain_is_exempt():
    score, _ = score_for("correo_arc_forward.eml")
    assert score == 0
