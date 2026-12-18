# -*- coding: utf-8 -*-
# Phishing Metadata Tool v2.1 - Instalador
import os

def create_main_py():
    main_code = r'''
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
'''
    with open("main.py", "w", encoding="utf-8") as f:
        f.write(main_code)
    print("main.py creado")

def create_gui_py():
    gui_code = r'''
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import subprocess
import sys

class PhishingScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Metadata Tool v2.1")
        self.root.geometry("800x600")
        self.bg_color = "#2b2b2b"
        self.fg_color = "#ffffff"
        self.root.configure(bg=self.bg_color)
        self.main_frame = tk.Frame(root, bg=self.bg_color)
        self.main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        tk.Label(self.main_frame, text="PHISHING METADATA ANALYZER", font=("Arial", 18, "bold"), bg=self.bg_color, fg="#00ff00").pack(pady=10)
        tk.Label(self.main_frame, text="API Key VirusTotal (Optional):", bg=self.bg_color, fg=self.fg_color).pack(anchor="w")
        self.api_key_entry = tk.Entry(self.main_frame, width=50, bg="#3b3b3b", fg="white", insertbackground="white")
        self.api_key_entry.pack(pady=5)
        tk.Label(self.main_frame, text="Sender Email:", bg=self.bg_color, fg=self.fg_color).pack(anchor="w")
        self.email_entry = tk.Entry(self.main_frame, width=50, bg="#3b3b3b", fg="white", insertbackground="white")
        self.email_entry.pack(pady=5)
        btn_frame = tk.Frame(self.main_frame, bg=self.bg_color)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text="Select Files", command=self.select_files, bg="#4CAF50", fg="white", width=20).pack(side=tk.LEFT, padx=5)
        self.file_label = tk.Label(btn_frame, text="No files selected", bg=self.bg_color, fg="#aaaaaa", width=40)
        self.file_label.pack(side=tk.LEFT, padx=5)
        tk.Button(self.main_frame, text="ANALYZE", command=self.run_analysis, bg="#00bcd4", fg="white", font=("Arial", 12, "bold"), height=2).pack(fill=tk.X, pady=20)
        self.output = scrolledtext.ScrolledText(self.main_frame, width=70, height=20, bg="#1a1a1a", fg="#00ff00", font=("Consolas", 10))
        self.output.pack(fill=tk.BOTH, expand=True)
        self.selected_files = []

    def select_files(self):
        files = filedialog.askopenfilenames()
        if files:
            self.selected_files = files
            self.file_label.config(text=str(len(files)) + " files selected", fg="white")

    def run_analysis(self):
        if not self.selected_files:
            messagebox.showwarning("Warning", "Select at least one file.")
            return
        api_key = self.api_key_entry.get()
        email = self.email_entry.get()
        self.output.delete(1.0, tk.END)
        self.output.insert(tk.END, "STARTING ANALYSIS...\n")
        cmd = [sys.executable, "main.py", "--files"] + self.selected_files
        if email:
            cmd.extend(["--eml", "prueba_correo.eml"])
        if api_key:
            cmd.extend(["--api_key", api_key])
        try:
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
            while True:
                output = process.stdout.readline()
                if output == "" and process.poll() is not None:
                    break
                if output:
                    self.output.insert(tk.END, output)
            rc = process.poll()
            if rc != 0:
                self.output.insert(tk.END, "Error: Exit code " + str(rc) + "\n")
        except Exception as e:
            self.output.insert(tk.END, "Error: " + str(e) + "\n")

if __name__ == "__main__":
    root = tk.Tk()
    app = PhishingScannerGUI(root)
    root.mainloop()
'''
    with open("gui.py", "w", encoding="utf-8") as f:
        f.write(gui_code)
    print("gui.py creado")

def create_sample_eml():
    with open("prueba_correo.eml", "w", encoding="utf-8") as f:
        f.write("From: soporte@hackers.com\n")
        f.write("To: mario@empresa-real.com\n")
        f.write("Subject: Urgente: Reclamacion financiera\n")
        f.write("DKIM-Signature: Missing\n")
        f.write("Received-SPF: fail\n\n")
        f.write("Hola Mario, necesito que revises esto ya.\n")
    print("prueba_correo.eml creado")

print("="*50)
print("PHISHING METADATA TOOL v2.1 - Instalador")
print("="*50)
create_main_py()
create_gui_py()
create_sample_eml()
print("="*50)
print("Instalacion completada!")
print("Ejecuta: py gui.py")
print("="*50)
