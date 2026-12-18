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

The score comes from metadata, SMTP headers (SPF, DKIM, DMARC) and the attachment
structure (macros, active PDF content, shortcuts, archives, nested messages,
executables, text scripts).

Technical notes
---------------

- The score is the sum of weighted findings, clamped to 0-100. Attenuating
  signals (valid SPF, default Word author, mailing-list Reply-To) are notes worth
  zero, not findings.
- Same input, same score. No network access unless `--api-key` is passed, and
  then only the SHA-256 leaves the host.
- Each file is parsed in a child process with a 30-second budget; a parser crash
  or hang cannot take the parent down.
- DKIM, ARC and Resent headers must be structurally valid (RFC 6376 tags,
  ARC-Seal cv, RFC 5322 date) before they can downgrade a finding.
- JSON reports carry `schema_version`, SHA-256, size, tool version and a local
  timestamp with offset.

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

MIT
