# -*- coding: utf-8 -*-
"""Phishing Metadata Tool - forensic analysis of email attachments."""

import argparse
import os
import re
import sys
from email import policy
from email.parser import BytesParser

try:
    import magic
except ImportError:
    magic = None

try:
    import olefile
except ImportError:
    olefile = None

try:
    from docx import Document
except ImportError:
    Document = None

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None

try:
    import requests
except ImportError:
    requests = None


EMAIL_RE = re.compile(r"[\w.\-+]+@([\w.\-]+)")

RISKY_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".msi",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".ps1", ".psm1", ".lnk", ".jar", ".reg", ".chm", ".iso",
}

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
    "spf_pass": -10,
    "domain_mismatch": 40,
    "generic_author": 20,
    "urgency": 15,
    "risky_extension": 50,
    "vt_detection": 10,
    "no_metadata": 5,
}

SEVERITY = ((70, "PELIGROSO - NO ABRIR"), (30, "SOSPECHOSO"), (1, "BAJA PREOCUPACION"), (0, "SEGURO"))


def get_mime_type(path):
    if magic is None:
        return "Desconocido"
    try:
        return str(magic.from_file(path))
    except Exception:
        return "Desconocido"


def extract_docx_metadata(path):
    meta = {}
    if Document is None:
        meta["error"] = "python-docx no instalado"
        return meta
    try:
        props = Document(path).core_properties
        meta["author"] = props.author or ""
        meta["comments"] = props.comments or ""
        meta["modified_by"] = props.last_modified_by or ""
        meta["title"] = props.title or ""
    except Exception as exc:
        meta["error"] = str(exc)
    return meta


def extract_pdf_metadata(path):
    meta = {}
    if PdfReader is None:
        meta["error"] = "pypdf no instalado"
        return meta
    try:
        info = PdfReader(path).metadata or {}
        meta["author"] = str(info.get("/Author") or "")
        meta["producer"] = str(info.get("/Producer") or "")
        meta["creator"] = str(info.get("/Creator") or "")
        meta["title"] = str(info.get("/Title") or "")
        meta["comments"] = str(info.get("/Subject") or "")
    except Exception as exc:
        meta["error"] = str(exc)
    return meta


def extract_ole_metadata(path):
    meta = {}
    if olefile is None:
        return meta
    try:
        if not olefile.isOleFile(path):
            return meta
        ole = olefile.OleFileIO(path)
        try:
            if ole.exists("\x05SummaryInformation"):
                raw = ole.openstream("\x05SummaryInformation").read()
                meta["comments"] = raw.decode("utf-16-le", errors="ignore")
        finally:
            ole.close()
    except Exception as exc:
        meta["error"] = str(exc)
    return meta


def extract_metadata(path):
    extension = os.path.splitext(path)[1].lower()
    if extension == ".docx":
        return extract_docx_metadata(path)
    if extension == ".pdf":
        return extract_pdf_metadata(path)
    if extension in (".doc", ".xls", ".ppt"):
        return extract_ole_metadata(path)
    return {}


def extract_email_headers(path):
    headers = {}
    if not path:
        return headers
    try:
        with open(path, "rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
    except Exception as exc:
        headers["error"] = str(exc)
        return headers
    for field in ("From", "To", "Subject", "Date", "Received-SPF", "Reply-To", "Return-Path"):
        value = message.get(field)
        if value:
            headers[field] = str(value)
    headers["DKIM-Signature"] = "Present" if message.get("DKIM-Signature") else "Missing"
    return headers


def extract_domain(value):
    if not value:
        return ""
    match = EMAIL_RE.search(value)
    return match.group(1).lower() if match else ""


def calculate_risk_score(metadata, headers, path, vt_result=None):
    score = 0
    reasons = []
    headers = headers or {}

    sender_domain = extract_domain(headers.get("From", ""))

    if headers:
        if headers.get("DKIM-Signature") == "Missing":
            score += WEIGHTS["dkim_missing"]
            reasons.append("DKIM ausente")
        spf = (headers.get("Received-SPF") or "").lower()
        if "fail" in spf:
            score += WEIGHTS["spf_fail"]
            reasons.append("SPF fallido")
        elif "pass" in spf:
            score += WEIGHTS["spf_pass"]
            reasons.append("SPF valido")

    author = (metadata.get("author") or "").lower()
    comments = (metadata.get("comments") or "").lower()

    author_domain = extract_domain(author)
    if author_domain and sender_domain and author_domain != sender_domain:
        score += WEIGHTS["domain_mismatch"]
        reasons.append("Domain Mismatch: {} vs {}".format(author_domain, sender_domain))

    if author and any(tag in author for tag in GENERIC_AUTHORS):
        score += WEIGHTS["generic_author"]
        reasons.append("Autor generico: {}".format(author))

    if any(word in comments for word in URGENCY_WORDS):
        score += WEIGHTS["urgency"]
        reasons.append("Lenguaje de urgencia en metadatos")

    extension = os.path.splitext(path)[1].lower()
    if extension in RISKY_EXTENSIONS:
        score += WEIGHTS["risky_extension"]
        reasons.append("Extension peligrosa: {}".format(extension))

    if vt_result:
        malicious = int(vt_result.get("malicious") or 0)
        if malicious:
            score += min(50, malicious * WEIGHTS["vt_detection"])
            reasons.append("VirusTotal: {} motores detectan el archivo".format(malicious))
        else:
            reasons.append("VirusTotal: sin detecciones")

    if not author and not comments:
        score += WEIGHTS["no_metadata"]
        reasons.append("Sin metadatos utiles")

    return max(0, min(100, score)), reasons


def virustotal_lookup(path, api_key):
    if not api_key:
        return None
    if requests is None:
        print("VirusTotal: libreria requests no instalada")
        return None
    try:
        with open(path, "rb") as handle:
            response = requests.post(
                "https://www.virustotal.com/api/v3/files",
                headers={"x-apikey": api_key},
                files={"file": handle},
                timeout=60,
            )
    except Exception as exc:
        print("VirusTotal: error de conexion ({})".format(exc))
        return None
    if response.status_code != 200:
        print("VirusTotal: HTTP {}".format(response.status_code))
        return None
    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}


def severity(score):
    for threshold, label in SEVERITY:
        if score >= threshold:
            return label
    return "SEGURO"


def report(path, headers, metadata, score, reasons):
    print("\n" + "=" * 70)
    print("PHISHING METADATA TOOL v2.1")
    print("=" * 70)

    if headers:
        print("\n[HEADERS DEL CORREO]")
        for field in ("From", "To", "Subject", "DKIM-Signature", "Received-SPF"):
            if headers.get(field):
                print("  {}: {}".format(field, headers[field]))
        if headers.get("error"):
            print("  error: {}".format(headers["error"]))

    print("\n[ARCHIVO]")
    print("  Nombre: {}".format(os.path.basename(path)))
    print("  Tipo: {}".format(get_mime_type(path)))

    if metadata:
        print("\n[METADATOS]")
        for key in ("author", "modified_by", "creator", "producer", "title", "comments"):
            value = metadata.get(key)
            if value:
                print("  {}: {}".format(key, value))
        if metadata.get("error"):
            print("  error: {}".format(metadata["error"]))

    print("\n[RESULTADO]")
    print("  PUNTUACION: {}/100".format(score))
    print("  Estado: {}".format(severity(score)))
    if reasons:
        print("\n  DETALLES:")
        for reason in reasons:
            print("    - {}".format(reason))
    print("\n" + "=" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Phishing Metadata Tool v2.1")
    parser.add_argument("--files", nargs="+", required=True, help="archivos a analizar")
    parser.add_argument("--eml", help="correo .eml de origen (opcional)")
    parser.add_argument("--api_key", default=os.environ.get("VT_API_KEY"), help="API key de VirusTotal")
    args = parser.parse_args()

    headers = extract_email_headers(args.eml)

    for path in args.files:
        if not os.path.exists(path):
            print("No existe: {}".format(path))
            continue
        metadata = extract_metadata(path)
        vt_result = virustotal_lookup(path, args.api_key)
        score, reasons = calculate_risk_score(metadata, headers, path, vt_result)
        report(path, headers, metadata, score, reasons)


if __name__ == "__main__":
    main()
