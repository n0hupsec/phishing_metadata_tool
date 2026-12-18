# -*- coding: utf-8 -*-
"""Regression tests for the scoring engine and GUI startup."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import main as analyzer  # noqa: E402

CASES = [
    ("test_malicious.bat", None, 55),
    ("test_malicious.vbs", None, 55),
    ("test_malicious.js", None, 55),
    ("phishing_test.docx", "prueba_correo.eml", 100),
    ("prueba_maliciosa.docx", "prueba_correo.eml", 90),
    ("prueba_maliciosa.pdf", "prueba_correo.eml", 90),
    ("prueba_urgencia.docx", "prueba_correo.eml", 85),
    ("informe.docx", "correo_limpio.eml", 0),
]


def run_scoring_cases():
    folder = os.path.join(ROOT, "tests", "malicious")
    failures = 0

    for name, eml, expected in CASES:
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            print("[SKIP] {} no existe".format(name))
            continue
        eml_path = os.path.join(folder, eml) if eml else None
        headers = analyzer.extract_email_headers(eml_path)
        metadata = analyzer.extract_metadata(path)
        score, reasons = analyzer.calculate_risk_score(metadata, headers, path)
        ok = score == expected
        failures += 0 if ok else 1
        print("[{}] {} -> {}/100 (esperado {})".format(
            "OK" if ok else "FAIL", name, score, expected))
        if not ok:
            for reason in reasons:
                print("         {}".format(reason))

    return failures


def run_gui_smoke():
    try:
        import tkinter as tk
        import gui as gui_module
    except Exception as exc:
        print("[SKIP] GUI no importable: {}".format(exc))
        return 0

    if not os.path.exists(gui_module.MAIN_SCRIPT):
        print("[FAIL] gui.MAIN_SCRIPT no existe: {}".format(gui_module.MAIN_SCRIPT))
        return 1

    try:
        root = tk.Tk()
    except Exception as exc:
        print("[SKIP] sin display: {}".format(exc))
        return 0

    try:
        root.withdraw()
        app = gui_module.PhishingScannerGUI(root)
        root.update_idletasks()
        assert app.selected_files == []
        assert app.eml_path == ""
        root.destroy()
        print("[OK] GUI construye sin errores, MAIN_SCRIPT resuelve")
        return 0
    except Exception as exc:
        print("[FAIL] GUI: {}".format(exc))
        try:
            root.destroy()
        except Exception:
            pass
        return 1


def main():
    failures = run_scoring_cases()
    failures += run_gui_smoke()
    print("")
    print("{} fallos".format(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
