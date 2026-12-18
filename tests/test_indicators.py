# -*- coding: utf-8 -*-
"""Indicator unit tests."""

from phishing_metadata_tool.core import indicators


def test_double_extension():
    assert indicators.double_extension("factura.pdf.exe") == "pdf"
    assert indicators.double_extension("documento.docx.scr") == "docx"
    assert indicators.double_extension("FACTURA.PDF.EXE") == "pdf"
    assert indicators.double_extension("factura.pdf") is None
    assert indicators.double_extension("notas.txt") is None
    assert indicators.double_extension("informe.docx") is None


def test_rtl_override():
    assert indicators.rtl_override("factura\u202efdp.exe")
    assert indicators.rtl_override("a\u202eb.txt")
    assert not indicators.rtl_override("factura.pdf")


def test_parse_authentication_results():
    value = "mx.example.com; spf=fail; dkim=pass; dmarc=fail"
    assert indicators.parse_authentication_results(value) == {
        "spf": "fail", "dkim": "pass", "dmarc": "fail",
    }


def test_parse_authentication_results_worst_wins():
    value = "spf=pass; spf=fail"
    assert indicators.parse_authentication_results(value)["spf"] == "fail"


def test_parse_authentication_results_empty():
    assert indicators.parse_authentication_results("") == {}
    assert indicators.parse_authentication_results(None) == {}
