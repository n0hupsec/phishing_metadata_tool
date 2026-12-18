# -*- coding: utf-8 -*-
"""Corrupted and edge-case inputs must not crash the analyzer."""

import pytest

from phishing_metadata_tool.core import lnk, office, pdf, pe, scripts
from phishing_metadata_tool.main import scan

CASES = [
    ("empty.pdf", b""),
    ("short.pdf", b"%PDF"),
    ("truncated.pdf", b"%PDF-1.4\n1 0 obj\n"),
    ("empty.exe", b""),
    ("short.exe", b"MZ"),
    ("short.lnk", b"\x4c\x00\x00\x00"),
    ("empty.docx", b"PK\x03\x04"),
    ("random.bin", b"\x00" * 100 + b"\xff" * 100),
]


@pytest.fixture
def folder(tmp_path):
    for name, data in CASES:
        (tmp_path / name).write_bytes(data)
    return tmp_path


@pytest.mark.parametrize("name,dummy", CASES, ids=[c[0] for c in CASES])
def test_scan_does_not_crash(folder, name, dummy):
    results = scan([str(folder / name)])
    assert len(results) == 1


def test_pdf_truncated(folder):
    result = pdf.analyze(str(folder / "truncated.pdf"))
    assert result["has_javascript"] is False


def test_lnk_truncated(folder):
    result = lnk.analyze(str(folder / "short.lnk"))
    assert result["valid"] is False


def test_pe_truncated(folder):
    result = pe.analyze(str(folder / "short.exe"))
    assert result["is_pe"] is False


def test_office_truncated(folder):
    result = office.analyze(str(folder / "empty.docx"))
    assert result["macro_present"] is False


def test_script_wrong_extension(folder):
    result = scripts.analyze(str(folder / "empty.pdf"))
    assert result["is_script"] is False
