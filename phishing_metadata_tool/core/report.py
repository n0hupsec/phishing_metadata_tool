# -*- coding: utf-8 -*-
"""Report building and text rendering."""

import os
from datetime import datetime

from .. import __version__
from .extract import get_mime_type
from .hashing import file_sha256
from .scoring import severity

SCHEMA_VERSION = 3
WIDTH = 70

ACTION = {
    "dangerous": "do not open the attachment",
    "suspicious": "verify with the sender before opening",
    "low": "open with caution",
    "safe": "no action required",
}

VERDICTS = {
    "dangerous": (
        "This attachment is very likely malicious.",
        "Do not open it. Delete the email and report it to your security team.",
    ),
    "suspicious": (
        "This attachment is suspicious.",
        "Confirm with the sender through a different channel before opening it.",
    ),
    "low": (
        "No strong indicators, but the file is not fully trusted.",
        "Open it only if you were expecting it.",
    ),
    "safe": (
        "No phishing indicators were found in this attachment.",
        "No action required. Stay alert if you were not expecting the email.",
    ),
}

METADATA_FIELDS = ("author", "modified_by", "creator", "producer", "title", "comments")
HEADER_FIELDS = ("From", "Reply-To", "Return-Path", "To", "Subject")


def build(path, headers, metadata, score, findings, vt_result=None, extras=None):
    extras = extras or {}
    document = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "tool_version": __version__,
        "file": os.path.basename(path),
        "size": os.path.getsize(path),
        "sha256": file_sha256(path),
        "mime": get_mime_type(path),
        "score": score,
        "severity": severity(score),
        "verdict": {
            "headline": VERDICTS.get(severity(score), VERDICTS["safe"])[0],
            "advice": VERDICTS.get(severity(score), VERDICTS["safe"])[1],
        },
        "findings": [dict(item) for item in findings],
        "metadata": dict(metadata),
        "headers": dict(headers),
        "virustotal": vt_result,
    }
    email_info = extras.get("email") or {}
    if email_info.get("attachments"):
        document["email_attachments"] = email_info["attachments"]
    analysis = {}
    if extras.get("office"):
        analysis["office"] = extras["office"]
    if extras.get("pdf"):
        analysis["pdf"] = extras["pdf"]
    if extras.get("lnk") and (extras["lnk"].get("valid") or extras["lnk"].get("error")):
        analysis["lnk"] = extras["lnk"]
    if extras.get("url") and (extras["url"].get("valid") or extras["url"].get("error")):
        analysis["url"] = extras["url"]
    script_info = extras.get("script") or {}
    if script_info.get("is_script"):
        analysis["script"] = script_info
    if extras.get("pe") and extras["pe"].get("is_pe"):
        analysis["pe"] = extras["pe"]
    yara_info = extras.get("yara") or {}
    if yara_info.get("matched") or yara_info.get("error"):
        analysis["yara"] = yara_info
    if analysis:
        document["analysis"] = analysis
    return document


def _field(label, value):
    return "  {:<12}  {}".format(label, value)


def _split_timestamp(value):
    """Return (YY-MM-DD, HH:MM:SS) from an ISO 8601 timestamp."""
    if not value:
        return "", ""
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return value, ""
    return stamp.strftime("%y-%m-%d"), stamp.strftime("%H:%M:%S")


def render_text(result):
    if "error" in result:
        return "ERROR: {}: {}".format(result.get("file", "(unknown)"), result["error"])
    seal = "=" * WIDTH
    lines = [seal, "PHISHING METADATA TOOL {}".format(result.get("tool_version") or "")]
    date_part, time_part = _split_timestamp(result.get("generated_at"))
    if date_part:
        lines.append(_field("date", date_part))
    if time_part:
        lines.append(_field("time", time_part))
    lines.append(seal)

    lines.append("")
    lines.append("ATTACHMENT")
    lines.append(_field("name", result.get("file")))
    lines.append(_field("type", result.get("mime")))
    if result.get("size") is not None:
        lines.append(_field("size", "{} bytes".format(result["size"])))
    if result.get("sha256"):
        lines.append(_field("sha256", result["sha256"]))

    analysis = result.get("analysis") or {}
    lnk = analysis.get("lnk") or {}
    if lnk.get("target"):
        lines.append(_field("target", lnk["target"]))
    if lnk.get("arguments"):
        lines.append(_field("arguments", lnk["arguments"]))
    if lnk.get("working_dir"):
        lines.append(_field("workdir", lnk["working_dir"]))
    if lnk.get("shell_names"):
        lines.append(_field("idlist", "\\".join(lnk["shell_names"])))
    url_info = analysis.get("url") or {}
    if url_info.get("url"):
        lines.append(_field("url", url_info["url"]))
    if url_info.get("icon"):
        lines.append(_field("icon", url_info["icon"]))

    script_info = analysis.get("script") or {}
    if script_info.get("suspicious"):
        lines.append(_field("script", ", ".join(script_info["suspicious"][:5])))

    pe_info = analysis.get("pe") or {}
    if pe_info.get("is_pe"):
        lines.append(_field("signed", "yes" if pe_info.get("signed") else "no"))
        for signer in (pe_info.get("signers") or [])[:1]:
            lines.append(_field("signer", signer))
        for issuer in (pe_info.get("issuers") or [])[:1]:
            lines.append(_field("issuer", issuer))
        if pe_info.get("packed"):
            lines.append(_field("packed", "yes"))

    yara_info = analysis.get("yara") or {}
    matches = yara_info.get("matched") or []
    if matches:
        names = ", ".join(m.get("rule", "?") for m in matches[:3])
        lines.append(_field("yara", names))
    elif yara_info.get("error"):
        lines.append(_field("yara", "unavailable: " + yara_info["error"]))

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
        if headers.get("DKIM-Domain"):
            lines.append(_field("dkim-d", headers["DKIM-Domain"]))
        if headers.get("List-Id"):
            lines.append(_field("list-id", headers["List-Id"]))
        if headers.get("Resent-From"):
            lines.append(_field("resent", headers["Resent-From"]))
        if headers.get("Resent-Date"):
            lines.append(_field("resent-date", headers["Resent-Date"]))

    attachments = result.get("email_attachments") or []
    if attachments:
        lines.append("")
        lines.append("EMAIL ATTACHMENTS")
        for entry in attachments:
            size = entry.get("size", 0)
            line = "  {} ({} bytes)".format(entry.get("name", "?"), size)
            flags = []
            if entry.get("nested_message"):
                flags.append("nested message")
            for inner in entry.get("zip_entries") or []:
                flags.append("zip: {}".format(inner))
            if flags:
                line += "  -> " + "; ".join(flags[:5])
            lines.append(line)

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

    verdict = result.get("verdict") or {}
    if verdict:
        lines.append("")
        lines.append("VERDICT")
        if verdict.get("headline"):
            lines.append("  " + verdict["headline"])
        if verdict.get("advice"):
            lines.append("  " + verdict["advice"])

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
