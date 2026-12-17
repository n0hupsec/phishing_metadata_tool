
import olefile
import os
import sys
import argparse
import magic
from docx import Document
import email
from email import policy
from email.parser import BytesParser
import requests

def get_mime_type(file_path):
    try:
        return str(magic.from_file(file_path))
    except:
        return "Desconocido"

def extract_docx_metadata(file_path):
    metadata = {}
    try:
        doc = Document(file_path)
        core_props = doc.core_properties
        metadata["author"] = core_props.author
        metadata["comments"] = core_props.comments
        metadata["modified"] = str(core_props.last_modified_by)
    except Exception as e:
        metadata["error"] = str(e)
    return metadata

def extract_email_headers(eml_path):
    headers = {}
    try:
        with open(eml_path, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)
            headers["From"] = msg.get("From")
            headers["To"] = msg.get("To")
            headers["Subject"] = msg.get("Subject")
            headers["Date"] = msg.get("Date")
            headers["Received-SPF"] = msg.get("Received-SPF")
            headers["DKIM-Signature"] = "Present" if msg.get("DKIM-Signature") else "Missing"
    except:
        pass
    return headers

def extract_oledoc_comments(file_path):
    comments = ""
    try:
        if olefile.isOleFile(file_path):
            ole = olefile.OleFileIO(file_path)
            if ole.exists("\x05SummaryInformation"):
                si = ole.openstream("\x05SummaryInformation")
                try:
                    data = si.read().decode("utf-16-le", errors="ignore")
                    comments = data
                except:
                    pass
            ole.close()
    except:
        pass
    return comments

def calculate_risk_score(metadata, email_headers, file_path, vt_results=None):
    score = 0
    reasons = []
    from_header = ""
    dkim = ""
    spf = ""
    if email_headers:
        from_header = email_headers.get("From", "")
        dkim = email_headers.get("DKIM-Signature", "")
        spf = email_headers.get("Received-SPF", "")
        if "Missing" in dkim:
            score += 20
            reasons.append("DKIM ausente")
        if "fail" in (spf or "").lower():
            score += 30
            reasons.append("SPF fallido")
    domain_sender = ""
    if from_header and "@" in from_header:
        domain_sender = from_header.split("@")[1].lower()
    author = metadata.get("author", "").lower()
    comments = metadata.get("comments", "").lower()
    if author and "@" in author:
        author_domain = author.split("@")[1].lower()
        if author_domain != domain_sender:
            score += 40
            reasons.append("Domain Mismatch: " + author_domain + " vs " + domain_sender)
    if any(x in author for x in ["microsoft word", "microsoft office", "pdfcreator", "acrobat", "system"]):
        score += 20
        reasons.append("Autor Sistema: " + author)
    if any(x in comments for x in ["urgent", "actuar", "inmediato", "ya", "bloqueado"]):
        score += 15
        reasons.append("Urgencia detectada")
    risky_extensions = [".exe", ".bat", ".vbs", ".js", ".ps1", ".lnk"]
    ext = os.path.splitext(file_path)[1].lower()
    if ext in risky_extensions:
        score += 50
        reasons.append("Extension peligrosa: " + ext)
    return min(100, score), reasons

def analyze_file(file_path, email_headers=None, vt_results=None):
    print("\n" + "="*70)
    print("   PHISHING METADATA v2.1")
    print("="*70)
    if email_headers:
        print("\n[HEADERS DEL CORREO]")
        print("  From: " + email_headers.get("From", "N/A"))
        print("  DKIM: " + email_headers.get("DKIM-Signature", "N/A"))
        print("  SPF: " + email_headers.get("Received-SPF", "N/A"))
    print("\n[ARCHIVO]")
    print("  Nombre: " + os.path.basename(file_path))
    print("  Tipo: " + get_mime_type(file_path))
    metadata = {}
    if file_path.endswith(".docx"):
        metadata = extract_docx_metadata(file_path)
    if metadata:
        print("\n[METADATOS]")
        if "author" in metadata: print("  Autor: " + metadata["author"])
        if "comments" in metadata and metadata["comments"]: print("  Comentarios: " + metadata["comments"])
    score, reasons = calculate_risk_score(metadata, email_headers, file_path, vt_results)
    print("\n[RESULTADO]")
    print("  PUNTUACION: " + str(score) + "/100")
    if reasons:
        print("\n  DETALLES:")
        for r in reasons: print("    - " + r)
    if score == 0: print("  Estado: SEGURO")
    elif score < 30: print("  Estado: BAJA PREOCUPACION")
    elif score < 70: print("  Estado: SOSPECHOSO")
    else: print("  Estado: PELIGROSO - NO ABRIR")
    print("\n" + "="*70 + "\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", nargs="+", required=True)
    parser.add_argument("--eml")
    args = parser.parse_args()
    email_headers = extract_email_headers(args.eml) if args.eml else None
    for f in args.files:
        analyze_file(f, email_headers)
