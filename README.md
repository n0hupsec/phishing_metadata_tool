Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Forensic analysis of email attachments. Correlates attachment metadata with SMTP headers and returns a 0-100 risk score, in text or JSON.

What it does
------------

Two sources are read and compared:

1. The attachment: author, comments, producer, title.
2. The email: From, Received-SPF, DKIM-Signature.

Suspicious combinations raise the score: sender domain differs from the attachment author domain, DKIM header missing, SPF failure, executable extension, urgency language hidden in metadata.

Features
--------

- Metadata extraction for DOCX, PDF and legacy OLE (.doc, .xls, .ppt)
- SMTP header parsing: From, To, Subject, Received-SPF, DKIM-Signature, Reply-To, Return-Path
- Domain mismatch detection between sender and attachment author
- Risky extension detection: .exe .bat .cmd .com .scr .pif .msi .vbs .vbe .js .jse .wsf .hta .ps1 .psm1 .lnk .jar .reg .chm .iso
- Double extension and right-to-left override detection in filenames
- DMARC, Reply-To and Return-Path alignment checks
- Risk score 0-100 with severity bands
- Optional VirusTotal lookup by SHA-256; the file is never uploaded
- Text and JSON reports, optional file output
- Tkinter GUI with results table

Requirements
------------

Python 3.10 or newer. On Windows the magic bindings come from python-magic-bin. On Linux and macOS they come from python-magic plus the libmagic system library.

Installation
------------

From a clone:

    py -m pip install .

Directly from the repository:

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Editable install with the test suite:

    py -m pip install -e ".[dev]"

Usage
-----

Command line:

    phishing-tool --files attachment.docx --eml message.eml

Several attachments, JSON report written to a file:

    phishing-tool --files a.docx b.pdf c.bat --eml message.eml --format json --output report.json

Options:

    --files         one or more files to analyse
    --eml           originating .eml message for header correlation
    --api-key       VirusTotal API key (or VT_API_KEY environment variable)
    --format        text (default) or json
    --output, -o    write the report to a file instead of stdout

Graphical interface:

    py -m phishing_metadata_tool.gui

Exit status is 1 when a file could not be analysed, 0 otherwise.

VirusTotal
----------

Lookups are hash-only. The SHA-256 of the file is requested from /api/v3/files/{hash} and the file content never leaves the host. Hashes unknown to VirusTotal are reported as unknown and are not uploaded.

Provide the key through the VT_API_KEY environment variable or pass --api-key.

Scoring
-------

| Signal | Points |
| --- | --- |
| Risky extension | +50 |
| Double extension | +45 |
| Right-to-left override in filename | +45 |
| Domain mismatch | +40 |
| SPF failure | +30 |
| DMARC failure | +30 |
| DKIM signature invalid | +25 |
| Reply-To domain mismatch | +25 |
| DKIM header absent | +20 |
| Generic author | +20 |
| Urgency language | +15 |
| SPF softfail | +15 |
| Return-Path domain mismatch | +10 |
| VirusTotal detection | +10 per engine, capped at 50 |
| No usable metadata | +5 |

Bands: 0 safe, 1-29 low, 30-69 suspicious, 70-100 dangerous.

Project layout
--------------

    phishing_metadata_tool/
      __init__.py
      main.py          command line entry point
      gui.py           Tkinter interface
      assets/          application icon
      core/
        extract.py     attachment metadata
        headers.py     SMTP header parsing
        scoring.py     risk model
        virustotal.py  hash-only lookup
        report.py      report construction and rendering
    tests/
      test_scoring.py
      test_gui_smoke.py
      malicious/       sample attachments and messages
    tools/
      make_icon.py     regenerate the application icon (needs Pillow)

Tests
-----

    py -m pip install -e ".[dev]"
    py -m pytest -q

Icon
----

    py -m pip install -e ".[icon]"
    py tools/make_icon.py

Author
------

n0hupsec - https://github.com/n0hupsec

License
-------

MIT
