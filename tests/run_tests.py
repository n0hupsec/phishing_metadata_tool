# -*- coding: utf-8 -*-
"""Smoke tests for the scoring engine."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import main as analyzer  # noqa: E402

CASES = [
    ("test_malicious.bat", None, 50),
    ("test_malicious.vbs", None, 50),
    ("test_malicious.js", None, 50),
    ("phishing_test.docx", "prueba_correo.eml", 50),
    ("prueba_maliciosa.docx", "prueba_correo.eml", 40),
    ("prueba_maliciosa.pdf", "prueba_correo.eml", 40),
    ("prueba_urgencia.docx", "prueba_correo.eml", 40),
]


def main():
    folder = os.path.join(ROOT, "tests", "malicious")
    failures = 0

    for name, eml, minimum in CASES:
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            print("[SKIP] {} no existe".format(name))
            continue
        eml_path = os.path.join(folder, eml) if eml else None
        headers = analyzer.extract_email_headers(eml_path)
        metadata = analyzer.extract_metadata(path)
        score, reasons = analyzer.calculate_risk_score(metadata, headers, path)
        ok = score >= minimum
        failures += 0 if ok else 1
        print("[{}] {} -> {}/100 (min {})".format("OK" if ok else "FAIL", name, score, minimum))

    print("")
    print("{} fallos".format(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
