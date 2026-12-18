Phishing Metadata Tool v2.1
============================

[English](README.md) | [Espanol](README.es.md)

Forensic analysis of email attachments. Correlates attachment metadata with SMTP headers and returns a risk score from 0 to 100.

What it does
------------

The tool reads two sources and compares them:

1. The attachment: author, comments, producer, title.
2. The email: From, Received-SPF, DKIM-Signature.

When the attachment author domain does not match the sender domain the score goes up. Same with a missing DKIM header, a failing SPF result, executable extensions and urgency language hidden in metadata.

Features
--------

- Metadata extraction for DOCX, PDF and OLE formats
- SMTP header analysis (SPF, DKIM)
- Domain mismatch detection between sender and file author
- Risky extension detection (.exe, .bat, .vbs, .js, .ps1, .lnk)
- Risk score 0-100 with severity bands
- Optional VirusTotal lookup
- Tkinter GUI

Requirements
------------

Python 3.10 or newer. On Windows the magic bindings come from python-magic-bin. On Linux and macOS they come from python-magic plus the libmagic system library.

Installation
------------

    py -m pip install -r requirements.txt

Or install the package with its console entry point:

    py -m pip install .

    phishing-tool --files archivo.docx --eml correo.eml

Usage
-----

GUI:

    py src\gui.py

Command line:

    py src\main.py --files archivo.docx --eml correo.eml

Several attachments and a VirusTotal lookup:

    py src\main.py --files a.docx b.pdf c.bat --eml correo.eml --api_key TU_CLAVE

The key can also come from the VT_API_KEY environment variable.

Scoring
-------

| Signal | Points |
| --- | --- |
| Domain mismatch | +40 |
| Risky extension | +50 |
| SPF fail | +30 |
| DKIM missing | +20 |
| Generic author | +20 |
| Urgency language | +15 |
| No usable metadata | +5 |

Bands: 0-29 safe, 30-69 suspicious, 70-100 dangerous.

Project layout
--------------

    Phishing/
      src/          main.py, gui.py
      tests/        run_tests.py, malicious/
      requirements.txt
      pyproject.toml
      LICENSE

Tests
-----

    py tests\run_tests.py

Author
------

n0hupsec - https://github.com/n0hupsec

License
-------

MIT
