# -*- coding: utf-8 -*-
"""Optional YARA rule matching."""

import os

try:
    import yara
except ImportError:
    yara = None


def analyze(path, rules_path=None):
    """Run the rules in rules_path against path.

    Returns a dict with:
      available  bool
      matched    list of {rule, description}
      error      str or None
    """
    result = {"available": yara is not None, "matched": [], "error": None}
    if not rules_path:
        return result
    if yara is None:
        result["error"] = "yara-python not installed"
        return result
    if not os.path.isdir(rules_path):
        result["error"] = "rules directory not found"
        return result

    files = {}
    for entry in sorted(os.listdir(rules_path)):
        if entry.endswith((".yar", ".yara")):
            files[entry.rsplit(".", 1)[0]] = os.path.join(rules_path, entry)
    if not files:
        result["error"] = "no rules found"
        return result

    try:
        compiled = yara.compile(filepaths=files)
        matches = compiled.match(path)
    except Exception as exc:
        result["error"] = str(exc)
        return result

    for match in matches:
        meta = getattr(match, "meta", {}) or {}
        result["matched"].append({
            "rule": str(getattr(match, "rule", "")),
            "description": str(meta.get("description", "")),
        })
    return result
