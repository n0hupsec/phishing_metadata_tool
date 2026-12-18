# -*- coding: utf-8 -*-
"""Risk scoring."""

import os

from .headers import extract_domain
from .indicators import (
    double_extension,
    parse_authentication_results,
    rtl_override,
)

RISKY_EXTENSIONS = frozenset({
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".msi",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".ps1", ".psm1", ".lnk", ".jar", ".reg", ".chm", ".iso",
})

GENERIC_AUTHORS = (
    "microsoft word", "microsoft office", "pdfcreator", "acrobat",
    "system", "administrator", "unknown", "python-docx",
)

URGENCY_WORDS = (
    "urgent", "urgente", "actuar", "inmediato", "bloqueado",
    "suspendido", "reclamacion", "verificar cuenta", "plazo",
)

WEIGHTS = {
    "risky_extension": 50,
    "double_extension": 45,
    "rtl_override": 45,
    "domain_mismatch": 40,
    "spf_fail": 30,
    "dmarc_fail": 30,
    "dkim_invalid": 25,
    "reply_to_mismatch": 25,
    "dkim_missing": 20,
    "generic_author": 20,
    "urgency": 15,
    "spf_softfail": 15,
    "return_path_mismatch": 10,
    "vt_detection": 10,
    "no_metadata": 5,
}

BANDS = (
    (70, "dangerous"),
    (30, "suspicious"),
    (1, "low"),
    (0, "safe"),
)


def severity(score):
    for threshold, label in BANDS:
        if score >= threshold:
            return label
    return "safe"


def calculate_risk_score(metadata, headers, path, vt_result=None):
    score = 0
    reasons = []
    headers = headers or {}
    auth = parse_authentication_results(headers.get("Authentication-Results", ""))

    sender_domain = extract_domain(headers.get("From", ""))

    if headers:
        if headers.get("DKIM-Signature") == "Missing":
            score += WEIGHTS["dkim_missing"]
            reasons.append("DKIM header absent")
        elif auth.get("dkim") == "fail":
            score += WEIGHTS["dkim_invalid"]
            reasons.append("DKIM signature invalid")

        spf_raw = (headers.get("Received-SPF") or "").lower()
        if not spf_raw:
            spf_raw = auth.get("spf", "")
        if "softfail" in spf_raw:
            score += WEIGHTS["spf_softfail"]
            reasons.append("SPF softfail")
        elif "fail" in spf_raw:
            score += WEIGHTS["spf_fail"]
            reasons.append("SPF failed")
        elif "pass" in spf_raw:
            reasons.append("SPF valid")

        if auth.get("dmarc") == "fail":
            score += WEIGHTS["dmarc_fail"]
            reasons.append("DMARC failed")

        reply_domain = extract_domain(headers.get("Reply-To", ""))
        if sender_domain and reply_domain and reply_domain != sender_domain:
            score += WEIGHTS["reply_to_mismatch"]
            reasons.append("Reply-To mismatch: {} vs {}".format(reply_domain, sender_domain))

        return_domain = extract_domain(headers.get("Return-Path", ""))
        if sender_domain and return_domain and return_domain != sender_domain:
            score += WEIGHTS["return_path_mismatch"]
            reasons.append("Return-Path mismatch: {} vs {}".format(return_domain, sender_domain))

    author = (metadata.get("author") or "").lower()
    comments = (metadata.get("comments") or "").lower()

    author_domain = extract_domain(author)
    if author_domain and sender_domain and author_domain != sender_domain:
        score += WEIGHTS["domain_mismatch"]
        reasons.append("domain mismatch: {} vs {}".format(author_domain, sender_domain))

    if author and any(tag in author for tag in GENERIC_AUTHORS):
        score += WEIGHTS["generic_author"]
        reasons.append("generic author: {}".format(author))

    if any(word in comments for word in URGENCY_WORDS):
        score += WEIGHTS["urgency"]
        reasons.append("urgency language in metadata")

    extension = os.path.splitext(path)[1].lower()
    if extension in RISKY_EXTENSIONS:
        score += WEIGHTS["risky_extension"]
        reasons.append("risky extension: {}".format(extension))

    hidden = double_extension(path)
    if hidden:
        score += WEIGHTS["double_extension"]
        reasons.append("double extension: {} plus executable".format(hidden))

    if rtl_override(path):
        score += WEIGHTS["rtl_override"]
        reasons.append("right-to-left override in filename")

    if vt_result:
        malicious = int(vt_result.get("malicious") or 0)
        if malicious:
            score += min(50, malicious * WEIGHTS["vt_detection"])
            reasons.append("VirusTotal: {} engines flagged the file".format(malicious))

    if not author and not comments:
        score += WEIGHTS["no_metadata"]
        reasons.append("no usable metadata")

    return max(0, min(100, score)), reasons
