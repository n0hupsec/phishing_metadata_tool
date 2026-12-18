# -*- coding: utf-8 -*-
"""Risk scoring."""

import os
import re

from .headers import extract_domain
from .indicators import (
    double_extension,
    parse_authentication_results,
    rtl_override,
)

RISKY_EXTENSIONS = frozenset({
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".msi",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".ps1", ".psm1", ".lnk", ".jar", ".reg", ".chm", ".iso", ".url",
})

METADATA_EXTENSIONS = frozenset({
    ".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xltm",
    ".pptx", ".pptm", ".potm", ".doc", ".xls", ".ppt", ".pdf",
})

PROGRAMMATIC_AUTHORS = (
    "python-docx",
    "system",
)

NEUTRAL_AUTHORS = (
    "microsoft word", "microsoft office", "pdfcreator", "acrobat",
    "administrator", "unknown",
)

URGENCY_WORDS = (
    "urgent", "urgente", "actuar", "inmediato", "bloqueado",
    "suspendido", "reclamacion", "verificar cuenta",
)

WEIGHTS = {
    "risky_extension": 50,
    "script_suspicious": 60,
    "double_extension": 45,
    "rtl_override": 45,
    "macro_suspicious": 45,
    "pdf_launch": 45,
    "lnk_suspicious": 45,
    "url_suspicious": 45,
    "yara_match": 45,
    "domain_mismatch": 40,
    "spf_fail": 30,
    "dmarc_fail": 30,
    "pdf_javascript": 30,
    "dkim_invalid": 25,
    "reply_to_mismatch": 25,
    "macro_present": 25,
    "pdf_open_action": 25,
    "nested_archive_executable": 25,
    "dkim_missing": 20,
    "generic_author": 20,
    "pdf_embedded": 20,
    "encrypted_office": 20,
    "encrypted_zip": 20,
    "pe_packed": 20,
    "urgency": 15,
    "spf_softfail": 15,
    "nested_message": 15,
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


def _nested_findings(email_info):
    findings = []
    observed = set()
    for entry in (email_info or {}).get("attachments") or []:
        if entry.get("nested_message") and "message" not in observed:
            observed.add("message")
            findings.append((
                "nested_message",
                "nested message inside email",
                WEIGHTS["nested_message"],
            ))
        if entry.get("zip_encrypted") and "encrypted" not in observed:
            observed.add("encrypted")
            findings.append((
                "encrypted_zip",
                "encrypted archive: {}".format(entry.get("name", "archive")),
                WEIGHTS["encrypted_zip"],
            ))
        for inner in entry.get("zip_entries") or []:
            inner_ext = os.path.splitext(inner)[1].lower()
            if inner_ext in RISKY_EXTENSIONS and inner_ext not in observed:
                observed.add(inner_ext)
                findings.append((
                    "nested_archive_executable",
                    "nested {} inside {}".format(inner_ext, entry.get("name", "archive")),
                    WEIGHTS["nested_archive_executable"],
                ))
    return findings


def _domains_match(a, b):
    """True when one domain is equal to or a subdomain of the other."""
    if not a or not b:
        return False
    a = a.lower().rstrip(".")
    b = b.lower().rstrip(".")
    if a == b:
        return True
    return a.endswith("." + b) or b.endswith("." + a)



LIST_ID_RE = re.compile(r"<([^<>]+)>")
LIST_COMPANIONS = ("List-Unsubscribe", "List-Post", "List-Subscribe", "List-Help")


def _list_mail_proof(headers, sender_domain, return_domain):
    """List-Id with a related domain, companion header and well-formed DKIM."""
    if not headers.get("DKIM-Structurally-Valid"):
        return False
    match = LIST_ID_RE.search(headers.get("List-Id") or "")
    if not match:
        return False
    list_value = match.group(1).strip().lower()
    candidates = [sender_domain, return_domain, (headers.get("DKIM-Domain") or "").lower()]
    if not any(_domains_match(list_value, d) for d in candidates if d):
        return False
    return any(headers.get(f) for f in LIST_COMPANIONS)


def _forwarded_proof(headers):
    """Resent-From with a parseable Resent-Date, or a well-formed ARC chain."""
    if headers.get("Resent-From") and headers.get("Resent-Date-Valid"):
        return True
    return bool(headers.get("ARC-Authentication-Results")) and bool(headers.get("ARC-Seal-Valid"))


def calculate_risk_score(metadata, headers, path, vt_result=None, extras=None):
    findings = []

    def add(code, label, points):
        findings.append({"code": code, "label": label, "points": int(points)})

    extras = extras or {}
    headers = headers or {}
    auth = parse_authentication_results(headers.get("Authentication-Results", ""))
    sender_domain = extract_domain(headers.get("From", ""))

    if headers:
        spf_raw = (headers.get("Received-SPF") or "").lower()
        if not spf_raw:
            spf_raw = auth.get("spf", "")
        spf_pass = "pass" in spf_raw

        if headers.get("DKIM-Signature") == "Missing":
            if spf_pass:
                add("dkim_missing", "DKIM header absent (SPF valid)", 0)
            else:
                add("dkim_missing", "DKIM header absent", WEIGHTS["dkim_missing"])
        elif auth.get("dkim") == "fail":
            add("dkim_invalid", "DKIM signature invalid", WEIGHTS["dkim_invalid"])
        if "softfail" in spf_raw:
            add("spf_softfail", "SPF softfail", WEIGHTS["spf_softfail"])
        elif "fail" in spf_raw:
            add("spf_fail", "SPF failed", WEIGHTS["spf_fail"])
        elif "pass" in spf_raw:
            add("spf_valid", "SPF valid", 0)

        if auth.get("dmarc") == "fail":
            add("dmarc_fail", "DMARC failed", WEIGHTS["dmarc_fail"])

        reply_domain = extract_domain(headers.get("Reply-To", ""))
        if sender_domain and reply_domain and reply_domain != sender_domain:
            add(
                "reply_to_mismatch",
                "Reply-To mismatch: {} vs {}".format(reply_domain, sender_domain),
                WEIGHTS["reply_to_mismatch"],
            )

        return_domain = extract_domain(headers.get("Return-Path", ""))
        if sender_domain and return_domain and return_domain != sender_domain:
            add(
                "return_path_mismatch",
                "Return-Path mismatch: {} vs {}".format(return_domain, sender_domain),
                WEIGHTS["return_path_mismatch"],
            )

    author = (metadata.get("author") or "").lower()
    comments = (metadata.get("comments") or "").lower()

    author_domain = extract_domain(author)
    if author_domain and sender_domain and not _domains_match(author_domain, sender_domain):
        add(
            "domain_mismatch",
            "domain mismatch: {} vs {}".format(author_domain, sender_domain),
            WEIGHTS["domain_mismatch"],
        )

    if author and any(tag in author for tag in PROGRAMMATIC_AUTHORS):
        add("generic_author", "programmatic author: {}".format(author), WEIGHTS["generic_author"])
    elif author and any(tag in author for tag in NEUTRAL_AUTHORS):
        add("generic_author", "default author: {}".format(author), 0)

    if any(word in comments for word in URGENCY_WORDS):
        add("urgency", "urgency language in metadata", WEIGHTS["urgency"])

    extension = os.path.splitext(path)[1].lower()
    script_info = extras.get("script") or {}
    if script_info.get("is_script"):
        suspicious_script = script_info.get("suspicious") or []
        if suspicious_script:
            add(
                "script_suspicious",
                "script runs: {}".format(", ".join(suspicious_script[:3])),
                WEIGHTS["script_suspicious"],
            )
        else:
            add("script_benign", "script with no suspicious commands", 0)
    elif extension in RISKY_EXTENSIONS:
        add(
            "risky_extension",
            "risky extension: {}".format(extension),
            WEIGHTS["risky_extension"],
        )

    hidden = double_extension(path)
    if hidden:
        add(
            "double_extension",
            "double extension: {} plus executable".format(hidden),
            WEIGHTS["double_extension"],
        )

    if rtl_override(path):
        add("rtl_override", "right-to-left override in filename", WEIGHTS["rtl_override"])

    office_info = extras.get("office") or {}
    if office_info.get("encrypted"):
        add("encrypted_office", "encrypted Office document", WEIGHTS["encrypted_office"])
    if office_info.get("macro_present"):
        add("macro_present", "VBA macro present", WEIGHTS["macro_present"])
        suspicious_macros = office_info.get("suspicious") or []
        if suspicious_macros:
            add(
                "macro_suspicious",
                "suspicious VBA: {}".format(", ".join(suspicious_macros[:3])),
                WEIGHTS["macro_suspicious"],
            )

    pdf = extras.get("pdf") or {}
    if pdf.get("has_javascript"):
        add("pdf_javascript", "PDF contains JavaScript", WEIGHTS["pdf_javascript"])
    if pdf.get("has_open_action"):
        add("pdf_open_action", "PDF has automatic action", WEIGHTS["pdf_open_action"])
    if pdf.get("has_launch"):
        add("pdf_launch", "PDF contains /Launch action", WEIGHTS["pdf_launch"])
    if pdf.get("has_embedded"):
        add("pdf_embedded", "PDF contains embedded file", WEIGHTS["pdf_embedded"])

    lnk_info = extras.get("lnk") or {}
    lnk_keywords = lnk_info.get("suspicious") or []
    if lnk_keywords:
        add(
            "lnk_suspicious",
            "LNK invokes: {}".format(", ".join(lnk_keywords[:3])),
            WEIGHTS["lnk_suspicious"],
        )

    url_info = extras.get("url") or {}
    url_keywords = url_info.get("suspicious") or []
    if url_keywords:
        add(
            "url_suspicious",
            "URL shortcut points to: {}".format(", ".join(url_keywords[:3])),
            WEIGHTS["url_suspicious"],
        )

    pe_info = extras.get("pe") or {}
    if pe_info.get("is_pe"):
        if pe_info.get("signed"):
            signers = pe_info.get("signers") or []
            issuers = pe_info.get("issuers") or []
            parts = []
            if signers:
                parts.append(signers[0])
            if issuers:
                parts.append("issuer: " + issuers[0])
            label = "signed: " + " / ".join(parts) if parts else "signed executable"
            if signers and issuers and signers[0] == issuers[0]:
                label += " (self-signed)"
            add("pe_signed", label, 0)
        else:
            add("pe_unsigned", "no embedded signature (Windows catalog signing not checked)", 0)
        if pe_info.get("packed"):
            add("pe_packed", "packed executable: high entropy section", WEIGHTS["pe_packed"])

    yara_matches = (extras.get("yara") or {}).get("matched") or []
    if yara_matches:
        names = ", ".join(match.get("rule", "?") for match in yara_matches[:3])
        add("yara_match", "YARA rule matched: {}".format(names), WEIGHTS["yara_match"])

    for code, label, points in _nested_findings(extras.get("email")):
        add(code, label, points)

    if vt_result:
        malicious = int(vt_result.get("malicious") or 0)
        if malicious:
            add(
                "virustotal",
                "VirusTotal: {} engines flagged the file".format(malicious),
                min(50, malicious * WEIGHTS["vt_detection"]),
            )

    if extension in METADATA_EXTENSIONS and not author and not comments:
        add("no_metadata", "no usable metadata", WEIGHTS["no_metadata"])

    if headers:
        list_mail = _list_mail_proof(headers, sender_domain, return_domain)
        forwarded = _forwarded_proof(headers)
        if list_mail or forwarded:
            for item in findings:
                code = item["code"]
                if list_mail and code in ("reply_to_mismatch", "return_path_mismatch"):
                    item["label"] += " (mailing list)"
                    item["points"] = 0
                elif forwarded and code in ("spf_fail", "spf_softfail"):
                    item["label"] += " (forwarded message)"
                    item["points"] = 0

    score = max(0, min(100, sum(item["points"] for item in findings)))
    return score, findings
