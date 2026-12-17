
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
        cmd = [sys.executable, "main.py", "--files"] + list(self.selected_files)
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
