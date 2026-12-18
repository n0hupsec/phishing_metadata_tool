# -*- coding: utf-8 -*-
"""GUI smoke test."""

import pytest


def test_gui_constructs():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except Exception as exc:
        pytest.skip("no display: {}".format(exc))

    root.withdraw()
    from phishing_metadata_tool.gui import PhishingScannerGUI

    window = PhishingScannerGUI(root)
    root.update_idletasks()
    assert window.selected_files == []
    assert window.eml_path == ""
    root.destroy()
