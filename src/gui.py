# -*- coding: utf-8 -*-
"""Graphical interface for Phishing Metadata Tool."""

import os
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAIN_SCRIPT = os.path.join(BASE_DIR, "main.py")


class PhishingScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Metadata Tool v2.1")
        self.root.geometry("820x640")
        self.root.configure(bg="#2b2b2b")
        self.selected_files = []
        self.eml_path = ""
        self._build()

    def _build(self):
        bg = "#2b2b2b"
        fg = "#ffffff"
        frame = tk.Frame(self.root, bg=bg)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        tk.Label(frame, text="PHISHING METADATA ANALYZER", font=("Arial", 17, "bold"),
                 bg=bg, fg="#00ff00").pack(pady=8)

        tk.Label(frame, text="VirusTotal API key (opcional):", bg=bg, fg=fg).pack(anchor="w")
        self.api_entry = tk.Entry(frame, width=60, bg="#3b3b3b", fg="white", insertbackground="white")
        self.api_entry.pack(pady=4)

        row = tk.Frame(frame, bg=bg)
        row.pack(fill=tk.X, pady=6)
        tk.Button(row, text="Adjuntar correo .eml", command=self.pick_eml,
                  bg="#555555", fg="white").pack(side=tk.LEFT, padx=4)
        self.eml_label = tk.Label(row, text="sin correo", bg=bg, fg="#aaaaaa")
        self.eml_label.pack(side=tk.LEFT, padx=4)

        row2 = tk.Frame(frame, bg=bg)
        row2.pack(fill=tk.X, pady=6)
        tk.Button(row2, text="Seleccionar archivos", command=self.pick_files,
                  bg="#4CAF50", fg="white").pack(side=tk.LEFT, padx=4)
        self.files_label = tk.Label(row2, text="ningun archivo", bg=bg, fg="#aaaaaa")
        self.files_label.pack(side=tk.LEFT, padx=4)

        tk.Button(frame, text="ANALIZAR", command=self.run, bg="#00bcd4", fg="white",
                  font=("Arial", 12, "bold"), height=2).pack(fill=tk.X, pady=14)

        self.output = scrolledtext.ScrolledText(frame, height=20, bg="#1a1a1a", fg="#00ff00",
                                                font=("Consolas", 10))
        self.output.pack(fill=tk.BOTH, expand=True)

    def pick_files(self):
        files = filedialog.askopenfilenames(title="Seleccionar archivos")
        if files:
            self.selected_files = list(files)
            self.files_label.config(text="{} archivos".format(len(files)), fg="white")

    def pick_eml(self):
        path = filedialog.askopenfilename(title="Seleccionar correo .eml",
                                          filetypes=[("Correo", "*.eml"), ("Todos", "*.*")])
        if path:
            self.eml_path = path
            self.eml_label.config(text=os.path.basename(path), fg="white")

    def run(self):
        if not self.selected_files:
            messagebox.showwarning("Aviso", "Selecciona al menos un archivo.")
            return

        command = [sys.executable, MAIN_SCRIPT, "--files"] + list(self.selected_files)
        if self.eml_path:
            command.extend(["--eml", self.eml_path])
        api_key = self.api_entry.get().strip()
        if api_key:
            command.extend(["--api_key", api_key])

        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, "Ejecutando analisis...\n")

        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, encoding="utf-8")
            for line in process.stdout:
                self.output.insert(tk.END, line)
            code = process.wait()
            if code != 0:
                self.output.insert(tk.END, "El proceso termino con codigo {}\n".format(code))
        except Exception as exc:
            self.output.insert(tk.END, "Error: {}\n".format(exc))


if __name__ == "__main__":
    root = tk.Tk()
    PhishingScannerGUI(root)
    root.mainloop()
