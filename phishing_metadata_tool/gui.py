# -*- coding: utf-8 -*-
"""Tkinter interface."""

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from .core import report
from .main import scan


BG = "#0b1220"
CARD = "#111827"
BORDER = "#1f2937"
FIELD = "#0f172a"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
ACCENT = "#0ea5e9"
DANGER = "#f87171"
WARN = "#fbbf24"
INFO = "#38bdf8"
SAFE = "#4ade80"


_ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
_ICON_ICO = os.path.join(_ASSETS_DIR, "feather.ico")
_ICON_PNG = os.path.join(_ASSETS_DIR, "feather.png")


def _set_app_id():
    """Give the process its own taskbar identity on Windows."""
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "n0hupsec.phishing_metadata_tool"
        )
    except Exception:
        pass


def _set_icon(root):
    if os.name == "nt" and os.path.exists(_ICON_ICO):
        try:
            root.iconbitmap(default=_ICON_ICO)
            return
        except Exception:
            pass
    if os.path.exists(_ICON_PNG):
        try:
            photo = tk.PhotoImage(file=_ICON_PNG)
            root.iconphoto(True, photo)
            root._feather_icon = photo
        except Exception:
            pass


class PhishingScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Metadata Tool")
        self.root.geometry("1000x800")
        self.root.minsize(900, 660)
        self.root.configure(bg=BG)
        self.selected_files = []
        self.eml_path = ""
        self._queue = queue.Queue()
        self._result_map = {}
        self._closed = False
        self._build_styles()
        self._build()
        self.root.after(100, self._poll_queue)

    def _build_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Accent.TButton", background=ACCENT, foreground="white",
                        borderwidth=0, padding=(12, 10), font=("Segoe UI", 11, "bold"))
        style.map("Accent.TButton",
                  background=[("active", "#0284c7"), ("disabled", "#334155")],
                  foreground=[("disabled", "#94a3b8")])
        style.configure("Secondary.TButton", background="#334155", foreground=TEXT,
                        borderwidth=0, padding=(10, 6), font=("Segoe UI", 9))
        style.map("Secondary.TButton", background=[("active", "#475569")])
        style.configure("Treeview", background=FIELD, fieldbackground=FIELD,
                        foreground=TEXT, rowheight=28, borderwidth=0,
                        font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background="#1e293b", foreground=TEXT,
                        relief="flat", font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#1d4ed8")],
                  foreground=[("selected", "white")])

    def _build(self):
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill=tk.BOTH, expand=True, padx=18, pady=16)

        tk.Label(outer, text="PHISHING METADATA ANALYZER", bg=BG, fg="#22c55e",
                 font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(outer, text="Forensic analysis of email attachments through metadata and SMTP headers.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 14))

        controls = tk.Frame(outer, bg=BG)
        controls.pack(fill=tk.X, pady=(0, 12))
        controls.columnconfigure(0, weight=1, uniform="card")
        controls.columnconfigure(1, weight=1, uniform="card")

        email_card = tk.Frame(controls, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        email_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        tk.Label(email_card, text="Email message", bg=CARD, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        email_row = tk.Frame(email_card, bg=CARD)
        email_row.pack(fill=tk.X, padx=12, pady=(0, 10))
        ttk.Button(email_row, text="Attach .eml", style="Secondary.TButton",
                   command=self.pick_eml).pack(side=tk.LEFT)
        self.eml_label = tk.Label(email_row, text="no message", bg=CARD, fg=MUTED,
                                  font=("Segoe UI", 9), anchor="w")
        self.eml_label.pack(side=tk.LEFT, padx=(10, 0), fill=tk.X, expand=True)

        attach_card = tk.Frame(controls, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        attach_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        tk.Label(attach_card, text="Attachments", bg=CARD, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        files_row = tk.Frame(attach_card, bg=CARD)
        files_row.pack(fill=tk.X, padx=12, pady=(0, 10))
        ttk.Button(files_row, text="Select files", style="Secondary.TButton",
                   command=self.pick_files).pack(side=tk.LEFT)
        self.files_label = tk.Label(files_row, text="no files", bg=CARD, fg=MUTED,
                                    font=("Segoe UI", 9), anchor="w")
        self.files_label.pack(side=tk.LEFT, padx=(10, 0), fill=tk.X, expand=True)

        vt_card = tk.Frame(outer, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        vt_card.pack(fill=tk.X, pady=(0, 12))
        tk.Label(vt_card, text="VirusTotal API key", bg=CARD, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT, padx=(12, 8), pady=10)
        self.api_entry = tk.Entry(vt_card, bg=FIELD, fg=TEXT, insertbackground=TEXT,
                                  relief=tk.FLAT, highlightbackground=BORDER,
                                  highlightcolor=ACCENT, highlightthickness=1,
                                  font=("Consolas", 10))
        self.api_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 12), pady=10)
        tk.Label(vt_card, text="hash-only", bg=CARD, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side=tk.RIGHT, padx=(0, 12))

        self.analyze_button = ttk.Button(outer, text="ANALYZE", style="Accent.TButton",
                                         command=self.run)
        self.analyze_button.pack(fill=tk.X, pady=(0, 12))

        results_card = tk.Frame(outer, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        results_card.pack(fill=tk.BOTH, expand=True)
        results_card.columnconfigure(0, weight=1)
        results_card.rowconfigure(0, weight=0)
        results_card.rowconfigure(1, weight=1)

        columns = ("file", "score", "severity", "findings")
        self.tree = ttk.Treeview(results_card, columns=columns, show="headings", height=2)
        self.tree.heading("file", text="File")
        self.tree.heading("score", text="Score")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("findings", text="Findings")
        self.tree.column("file", width=220, anchor="w")
        self.tree.column("score", width=70, anchor="center")
        self.tree.column("severity", width=110, anchor="center")
        self.tree.column("findings", width=420, anchor="w", stretch=True)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=(10, 4))
        self.tree_scroll = ttk.Scrollbar(results_card, orient="vertical", command=self.tree.yview)
        self.tree_scroll.grid(row=0, column=1, sticky="ns", pady=(10, 4), padx=(0, 6))
        self.tree_scroll.grid_remove()
        self.tree.configure(yscrollcommand=self.tree_scroll.set)
        self.tree.tag_configure("dangerous", foreground=DANGER)
        self.tree.tag_configure("suspicious", foreground=WARN)
        self.tree.tag_configure("low", foreground=INFO)
        self.tree.tag_configure("safe", foreground=SAFE)
        self.tree.tag_configure("error", foreground=DANGER)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        self.details = scrolledtext.ScrolledText(results_card, height=12, bg="#020617",
                                                 fg=TEXT, insertbackground=TEXT,
                                                 relief=tk.FLAT, wrap=tk.WORD,
                                                 font=("Consolas", 9))
        self.details.grid(row=1, column=0, columnspan=2, sticky="nsew",
                          padx=10, pady=(4, 10))

        self.status_var = tk.StringVar(value="Ready.")
        tk.Label(outer, textvariable=self.status_var, bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(anchor="w", pady=(8, 0))

    def pick_files(self):
        files = filedialog.askopenfilenames(title="Select files")
        if files:
            self.selected_files = list(files)
            count = len(self.selected_files)
            names = ", ".join(os.path.basename(f) for f in self.selected_files[:3])
            if count > 3:
                names += " +{} more".format(count - 3)
            self.files_label.config(text=names, fg=TEXT)

    def pick_eml(self):
        path = filedialog.askopenfilename(title="Select .eml",
                                          filetypes=[("Email", "*.eml"), ("All", "*.*")])
        if path:
            self.eml_path = path
            self.eml_label.config(text=os.path.basename(path), fg=TEXT)

    def run(self):
        if not self.selected_files:
            messagebox.showwarning("Warning", "Select at least one file.")
            return
        self.analyze_button.state(["disabled"])
        self.status_var.set("Analyzing...")
        self.details.delete("1.0", tk.END)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._result_map.clear()
        api_key = self.api_entry.get().strip() or None
        files = list(self.selected_files)
        eml = self.eml_path or None
        threading.Thread(target=self._worker, args=(files, eml, api_key),
                         daemon=True).start()

    def _worker(self, files, eml, api_key):
        try:
            results = scan(files, eml, api_key, sandbox=True)
        except Exception as exc:
            results = [{"file": name, "error": str(exc)} for name in files]
        self._queue.put(results)

    def _poll_queue(self):
        if self._closed:
            return
        try:
            while True:
                self._finish(self._queue.get_nowait())
        except queue.Empty:
            pass
        try:
            self.root.after(100, self._poll_queue)
        except tk.TclError:
            pass

    def _update_scrollbar(self):
        rows = len(self.tree.get_children())
        visible = int(self.tree.cget("height"))
        if rows > visible:
            self.tree_scroll.grid()
        else:
            self.tree_scroll.grid_remove()

    def _finish(self, results):
        self.analyze_button.state(["!disabled"])
        if not results:
            self.status_var.set("No results.")
            return
        for result in results:
            if "error" in result:
                item = self.tree.insert("", tk.END, values=(
                    os.path.basename(result.get("file", "")),
                    "-",
                    "error",
                    result.get("error", ""),
                ), tags=("error",))
            else:
                reasons = "; ".join(
                    entry.get("label", "")
                    for entry in (result.get("findings") or [])
                    if entry.get("points", 0) > 0
                )
                item = self.tree.insert("", tk.END, values=(
                    result.get("file", ""),
                    "{}/100".format(result.get("score", 0)),
                    result.get("severity", ""),
                    reasons,
                ), tags=(result.get("severity", "safe"),))
            self._result_map[item] = result
        self.status_var.set("{} file(s) analyzed.".format(len(results)))
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children[0])
            self.tree.focus(children[0])
            self._on_select()
        self._update_scrollbar()

    def _on_select(self, event=None):
        selection = self.tree.selection()
        if not selection:
            return
        result = self._result_map.get(selection[0])
        if not result:
            return
        self.details.delete("1.0", tk.END)
        if "error" in result:
            self.details.insert(tk.END, "Error: {}\n".format(result["error"]))
        else:
            self.details.insert(tk.END, report.render_text(result))
        self.details.yview_moveto(0.0)


def _launch():
    _set_app_id()
    root = tk.Tk()
    app = PhishingScannerGUI(root)

    def _close():
        app._closed = True
        try:
            root.quit()
            root.destroy()
        except tk.TclError:
            pass

    root.protocol("WM_DELETE_WINDOW", _close)
    try:
        root.mainloop()
    except KeyboardInterrupt:
        _close()
        raise SystemExit(130)


if __name__ == "__main__":
    _launch()
