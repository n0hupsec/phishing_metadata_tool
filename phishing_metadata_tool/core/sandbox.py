# -*- coding: utf-8 -*-
"""Subprocess isolation for attacker-controlled files."""

import json
import subprocess
import sys


def run_file(path, eml=None, api_key=None, password=None, yara_rules=None, timeout=30):
    """Analyse path in a child interpreter with a wall-clock timeout.

    If the parser crashes or hangs, the parent process is unaffected.
    """
    if getattr(sys, "frozen", False):
        from ..main import scan
        return scan([path], eml, api_key, password, yara_rules)[0]

    request = {
        "path": path,
        "eml": eml,
        "api_key": api_key,
        "password": password,
        "yara_rules": yara_rules,
    }
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "phishing_metadata_tool.core.sandbox_worker"],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"file": path, "error": "analysis timed out after {}s".format(timeout)}
    except Exception as exc:
        return {"file": path, "error": "sandbox invocation failed: {}".format(exc)}

    if completed.returncode != 0:
        stderr_lines = (completed.stderr or "").strip().splitlines()
        message = stderr_lines[-1] if stderr_lines else "worker exited with {}".format(completed.returncode)
        return {"file": path, "error": "worker error: {}".format(message[:200])}

    try:
        return json.loads(completed.stdout)
    except Exception as exc:
        return {"file": path, "error": "invalid worker output: {}".format(exc)}
