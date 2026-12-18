# -*- coding: utf-8 -*-
"""Scoring for PE and YARA extras."""

from phishing_metadata_tool.core import scoring


def test_unsigned_pe():
    extras = {"pe": {"is_pe": True, "signed": False, "packed": False}}
    score, findings = scoring.calculate_risk_score({}, {}, "tool.exe", extras=extras)
    codes = {item["code"] for item in findings}
    assert "risky_extension" in codes
    assert "pe_unsigned" in codes
    assert score == 50


def test_signed_pe():
    extras = {"pe": {"is_pe": True, "signed": True, "signers": ["Microsoft Windows"], "packed": False}}
    score, findings = scoring.calculate_risk_score({}, {}, "notepad.exe", extras=extras)
    codes = {item["code"] for item in findings}
    assert "pe_unsigned" not in codes
    assert "pe_signed" in codes
    assert score == 50


def test_packed_pe():
    extras = {"pe": {"is_pe": True, "signed": True, "signers": [], "packed": True}}
    score, findings = scoring.calculate_risk_score({}, {}, "notepad.exe", extras=extras)
    codes = {item["code"] for item in findings}
    assert "pe_packed" in codes
    assert score == 70


def test_yara_match():
    extras = {"yara": {
        "available": True,
        "matched": [{"rule": "script_launcher", "description": "dropper strings"}],
        "error": None,
    }}
    score, findings = scoring.calculate_risk_score({}, {}, "payload.txt", extras=extras)
    codes = {item["code"] for item in findings}
    assert "yara_match" in codes
    assert score == 45
