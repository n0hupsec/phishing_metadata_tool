Phishing Metadata Tool
======================

[English](README.md) | [Español](README.es.md)

Analyses email attachments and message headers to score phishing risk from 0
to 100, in text or JSON.

Runs entirely on the local machine. The only network request is a hash to
VirusTotal when an API key is provided; the file itself is never uploaded.

<p align="center">
  <img src="docs/screenshot.png" alt="Phishing Metadata Tool interface">
</p>

What it does
------------

Reads two sources and compares them:

- The attachment: author, comments, producer, title.
- The email: From, Received-SPF, DKIM-Signature, Authentication-Results,
  Reply-To, Return-Path.

Technical notes
---------------

- Reads the message headers: SPF, DKIM, DMARC, Reply-To, Return-Path,
  Authentication-Results, List-Id, Resent-*.
- A valid SPF result, a default Word author or a mailing-list Reply-To with
  consistent proof are reported as notes worth zero points, not as findings.
- Before a header can downgrade a finding it must be structurally valid: DKIM
  with all RFC 6376 tags, ARC-Seal without cv=fail, Resent-Date parsing as an
  RFC 5322 date.
- Inspects inside the file: macros, active PDF content, real .lnk files (not by
  extension), .url, archives, executables, text scripts.
- Every score item is listed with its +N value; the report carries SHA-256,
  size, tool version and a local timestamp with offset.

Installation
------------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Usage
-----

    phishing-tool --files attachment.docx --eml message.eml

    phishing-tool --eml message.eml          # analyse every attachment

    phishing-tool --files attachment.docx --eml message.eml --format json

    py -m phishing_metadata_tool.gui         # graphical interface

A worked VBA example with the report it produces is in docs/vba-example.md.

License
-------

[MIT](LICENSE)
