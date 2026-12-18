# -*- coding: utf-8 -*-
"""Header exemption hardening tests."""

import os

from phishing_metadata_tool.core import scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malicious")


def score_for(name):
    path = os.path.join(FIXTURES, name)
    headers = extract_email_headers(path)
    return scoring.calculate_risk_score(extract_metadata(path), headers, path, extras={})


def test_list_exemption_requires_wellformed_dkim():
    score, _ = score_for("correo_lista_dkim_roto.eml")
    assert score == 35


def test_resent_date_must_parse():
    score, _ = score_for("correo_forward_fecha_mala.eml")
    assert score == 30


def test_arc_seal_with_cv_fail_is_not_exempt():
    score, _ = score_for("correo_arc_cv_fail.eml")
    assert score == 30
