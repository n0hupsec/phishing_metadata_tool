# -*- coding: utf-8 -*-
"""Risk scoring."""

import os

from .headers import extract_domain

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
    "dkim_missing": 20,
    "spf_fail": 30,
    "domain_mismatch": 40,
    "generic_author": 20,
    "urgency": 15,
    "risky_extension": 50,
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

    sender_domain = extract_domain(headers.get("From", ""))

    if headers:
        if headers.get("DKIM-Signature") == "Missing":
            score += WEIGHTS["dkim_missing"]
            reasons.append("DKIM absent")
        spf = (headers.get("Received-SPF") or "").lower()
        if "fail" in spf:
            score += WEIGHTS["spf_fail"]
            reasons.append("SPF failed")
        elif "pass" in spf:
            reasons.append("SPF valid")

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

    if vt_result:
        malicious = int(vt_result.get("malicious") or 0)
        if malicious:
            score += min(50, malicious * WEIGHTS["vt_detection"])
            reasons.append("VirusTotal: {} engines flagged the file".format(malicious))

    if not author and not comments:
        score += WEIGHTS["no_metadata"]
        reasons.append("no usable metadata")

    return max(0, min(100, score)), reasons
