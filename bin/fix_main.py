# -*- coding: utf-8 -*-
# Script para corregir main.py

with open("main.py", "r", encoding="utf-8") as f:
    content = f.read()

# Corregir la función calculate_risk_score
old_code = '''def calculate_risk_score(metadata, email_headers, file_path, vt_results=None):
    score = 0
    reasons = []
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
    if from_header and "@" in from_header:'''

new_code = '''def calculate_risk_score(metadata, email_headers, file_path, vt_results=None):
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
    if from_header and "@" in from_header:'''

content = content.replace(old_code, new_code)

with open("main.py", "w", encoding="utf-8") as f:
    f.write(content)

print("main.py corregido exitosamente")
