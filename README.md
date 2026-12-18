Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analyses email attachments and message headers to score phishing risk from 0
to 100, in text or JSON.

<p align="center">
  <img src="docs/screenshot.png" alt="Phishing Metadata Tool interface">
</p>

What it does
------------

Reads two sources and compares them:

- The attachment: author, comments, producer, title.
- The email: From, Received-SPF, DKIM-Signature, Authentication-Results,
  Reply-To, Return-Path.

The score comes from metadata, SMTP headers (SPF, DKIM, DMARC), the attachment
structure (macros, active PDF content, shortcuts, archives, nested messages,
executables, text scripts) and, optionally, a VirusTotal lookup by SHA-256
(the file never leaves the host).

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
