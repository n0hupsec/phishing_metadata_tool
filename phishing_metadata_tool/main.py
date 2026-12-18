# -*- coding: utf-8 -*-
"""Command line interface."""

import argparse
import json
import os
import shutil
import sys
import tempfile

from .core import (
    email_parse, lnk, office, pdf, pe, report, scoring, scripts,
    urlfile, virustotal, yara,
)
from .core.extract import extract_metadata
from .core.headers import extract_email_headers

MAX_FILE_SIZE = 100 * 1024 * 1024


def scan(paths, eml=None, api_key=None, password=None, yara_rules=None, sandbox=False, timeout=30):
    if sandbox:
        from .core.sandbox import run_file
        return [
            run_file(p, eml, api_key, password, yara_rules, timeout=timeout)
            for p in paths
        ]
    headers = extract_email_headers(eml)
    email_info = email_parse.analyze(eml) if eml else {"attachments": [], "error": None}
    results = []
    for path in paths:
        if not os.path.exists(path):
            results.append({"file": path, "error": "not found"})
            continue
        if os.path.getsize(path) > MAX_FILE_SIZE:
            results.append({
                "file": path,
                "error": "exceeds {} byte limit".format(MAX_FILE_SIZE),
            })
            continue
        try:
            metadata = extract_metadata(path)
            vt_result = virustotal.lookup(path, api_key)
            extras = {
                "office": office.analyze(path, password=password),
                "pdf": pdf.analyze(path),
                "lnk": lnk.analyze(path),
                "url": urlfile.analyze(path),
                "pe": pe.analyze(path),
                "yara": yara.analyze(path, yara_rules),
                "script": scripts.analyze(path),
                "email": email_info,
            }
            score, findings = scoring.calculate_risk_score(
                metadata, headers, path, vt_result, extras
            )
            results.append(report.build(
                path, headers, metadata, score, findings, vt_result, extras
            ))
        except Exception as exc:
            results.append({"file": path, "error": str(exc)})
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="phishing-tool",
        description="Forensic analysis of email attachments via metadata and SMTP headers.",
    )
    parser.add_argument("--files", nargs="*", default=[], help="files to analyse")
    parser.add_argument("--eml", help="originating .eml message; its attachments are analysed when no --files are given")
    parser.add_argument(
        "--api-key", "--api_key", dest="api_key",
        default=os.environ.get("VT_API_KEY"),
        help="VirusTotal API key, hash-only lookup",
    )
    parser.add_argument("--password", help="password for encrypted Office documents")
    parser.add_argument(
        "--yara-rules", "--yara_rules", dest="yara_rules",
        help="directory with .yar rules (requires yara-python)",
    )
    parser.add_argument("--no-sandbox", dest="no_sandbox", action="store_true",
                        help="analyse in-process without subprocess isolation")
    parser.add_argument("--timeout", type=int, default=30,
                        help="per-file analysis timeout in seconds (sandbox)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", "-o", help="write the report to a file")
    args = parser.parse_args(argv)

    files = list(args.files)
    tempdir = None
    if not files and args.eml:
        tempdir = tempfile.mkdtemp(prefix="phishing-tool-")
        files = email_parse.save_attachments(args.eml, tempdir)
        if not files:
            print("no attachments found in {}".format(args.eml))
            shutil.rmtree(tempdir, ignore_errors=True)
            return 2
    if not files:
        parser.error("--files or --eml is required")

    try:
        results = scan(
            files, args.eml, args.api_key,
            password=args.password, yara_rules=args.yara_rules,
        )
    finally:
        if tempdir:
            shutil.rmtree(tempdir, ignore_errors=True)

    if args.format == "json":
        payload = json.dumps(results, indent=2, ensure_ascii=False)
    else:
        payload = "\n".join(report.render_text(r) for r in results)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(payload)
        print("written: {}".format(args.output))
    else:
        print(payload)

    return 1 if any("error" in item for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
