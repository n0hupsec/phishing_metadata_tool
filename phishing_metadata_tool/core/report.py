# -*- coding: utf-8 -*-
"""Report building and text rendering."""

import os
from datetime import datetime, timezone

from .. import __version__
from .extract import get_mime_type
from .hashing import file_sha256
from .scoring import severity

SCHEMA_VERSION = 2
WIDTH = 70

ACTION = {
    "dangerous": "do not open the attachment",
    "suspicious": "verify with the sender before opening",
    "low": "open with caution",
    "safe": "no action required",
}

METADATA_FIELDS = ("author", "modified_by", "creator", "producer", "title", "comments")
HEADER_FIELDS = ("From", "Reply-To", "Return-Path", "To", "Subject")


def build(path, headers, metadata, score, findings, vt_result=None):
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": __version__,
        "file": os.path.basename(path),
        "size": os.path.getsize(path),
        "sha256": file_sha256(path),
        "mime": get_mime_type(path),
        "score": score,
        "severity": severity(score),
        "findings": [dict(item) for item in findings],
        "metadata": dict(metadata),
        "headers": dict(headers),
        "virustotal": vt_result,
    }


def _field(label, value):
    return "  {:<12}  {}".format(label, value)


def render_text(result):
    seal = "=" * WIDTH
    lines = [seal, "PHISHING METADATA TOOL {}".format(result.get("tool_version") or "")]
    if result.get("generated_at"):
        lines.append(result["generated_at"])
    lines.append(seal)

    lines.append("")
    lines.append("ATTACHMENT")
    lines.append(_field("name", result.get("file")))
    lines.append(_field("type", result.get("mime")))
    if result.get("size") is not None:
        lines.append(_field("size", "{} bytes".format(result["size"])))
    if result.get("sha256"):
        lines.append(_field("sha256", result["sha256"]))
    metadata = result.get("metadata") or {}
    for key in METADATA_FIELDS:
        value = metadata.get(key)
        if value:
            lines.append(_field(key.replace("_", " "), value))

    headers = result.get("headers") or {}
    if headers:
        lines.append("")
        lines.append("EMAIL")
        for key in HEADER_FIELDS:
            if headers.get(key):
                lines.append(_field(key.lower(), headers[key]))
        if headers.get("Received-SPF"):
            lines.append(_field("spf", headers["Received-SPF"].lower()))
        if headers.get("DKIM-Signature"):
            lines.append(_field("dkim", headers["DKIM-Signature"].lower()))

    vt = result.get("virustotal")
    if vt:
        lines.append("")
        lines.append("VIRUSTOTAL")
        lines.append(_field("status", vt.get("status", "unknown")))
        if vt.get("status") == "known":
            lines.append(_field(
                "detected",
                "{} malicious / {} suspicious".format(
                    vt.get("malicious", 0), vt.get("suspicious", 0)
                ),
            ))

    lines.append("")
    lines.append("ASSESSMENT")
    lines.append(_field("score", "{}/100".format(result.get("score"))))
    lines.append(_field("severity", (result.get("severity") or "").upper()))
    lines.append(_field("action", ACTION.get(result.get("severity"), "")))

    findings = sorted(
        result.get("findings") or [],
        key=lambda item: item.get("points", 0),
        reverse=True,
    )
    active = [item for item in findings if item.get("points", 0) > 0]
    notes = [item for item in findings if item.get("points", 0) == 0]
    if active:
        lines.append("")
        lines.append("  findings")
        for item in active:
            lines.append("    {:+d}  {}".format(item["points"], item["label"]))
    if notes:
        lines.append("")
        lines.append("  notes")
        for item in notes:
            lines.append("    -  {}".format(item["label"]))

    lines.append("")
    lines.append(seal)
    return "\n".join(lines)
