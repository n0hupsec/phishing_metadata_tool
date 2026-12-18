# -*- coding: utf-8 -*-
"""Scoring with lnk/url extras."""

from phishing_metadata_tool.core import scoring


def test_lnk_suspicious_scores():
    extras = {"lnk": {"valid": True, "suspicious": ["cmd.exe", "powershell"]}}
    score, findings = scoring.calculate_risk_score({}, {}, "evil.lnk", extras=extras)
    codes = {item["code"] for item in findings}
    assert "lnk_suspicious" in codes
    assert "risky_extension" in codes
    assert score == 95


def test_url_suspicious_scores():
    extras = {"url": {"valid": True, "suspicious": ["file", "cmd.exe"]}}
    score, findings = scoring.calculate_risk_score({}, {}, "evil.url", extras=extras)
    codes = {item["code"] for item in findings}
    assert "url_suspicious" in codes
    assert "risky_extension" in codes
    assert score == 95
