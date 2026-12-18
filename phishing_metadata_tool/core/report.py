# -*- coding: utf-8 -*-
"""Report building and text rendering."""

import os

from .extract import get_mime_type
from .scoring import severity

SCHEMA_VERSION = 1
WIDTH = 70


def build(path, headers, metadata, score, reasons, vt_result=None):
    return {
        "schema_version": SCHEMA_VERSION,
        "file": os.path.basename(path),
        "mime": get_mime_type(path),
        "score": score,
        "severity": severity(score),
        "reasons": list(reasons),
        "metadata": dict(metadata),
        "headers": dict(headers),
        "virustotal": vt_result,
    }


def render_text(result):
    lines = ["", "=" * WIDTH, "PHISHING METADATA TOOL", "=" * WIDTH]

    headers = result.get("headers") or {}
    if headers:
        lines.append("")
        lines.append("[EMAIL HEADERS]")
        for field in ("From", "To", "Subject", "DKIM-Signature", "Received-SPF"):
            if headers.get(field):
                lines.append("  {}: {}".format(field, headers[field]))

    lines.append("")
    lines.append("[FILE]")
    lines.append("  name: {}".format(result.get("file")))
    lines.append("  mime: {}".format(result.get("mime")))

    metadata = {k: v for k, v in (result.get("metadata") or {}).items() if v}
    if metadata:
        lines.append("")
        lines.append("[METADATA]")
        for key, value in metadata.items():
            lines.append("  {}: {}".format(key, value))

    lines.append("")
    lines.append("[RESULT]")
    lines.append("  score: {}/100".format(result.get("score")))
    lines.append("  severity: {}".format(result.get("severity")))

    reasons = result.get("reasons") or []
    if reasons:
        lines.append("")
        lines.append("  findings:")
        for reason in reasons:
            lines.append("    - {}".format(reason))

    lines.append("")
    lines.append("=" * WIDTH)
    return "\n".join(lines)
