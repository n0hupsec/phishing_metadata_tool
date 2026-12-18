Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analyses email attachments and message headers to score phishing risk from 0 to 100, in text or JSON.

![Phishing Metadata Tool interface](docs/screenshot.png)

What it does
------------

Reads two sources and compares them:

- The attachment: author, comments, producer, title.
- The email: From, Received-SPF, DKIM-Signature, Authentication-Results, Reply-To, Return-Path.

Suspicious combinations raise the score: sender domain differs from the attachment author, DKIM absent or invalid, SPF failure, DMARC failure, Reply-To or Return-Path misaligned with the sender, executable extension, double extension, right-to-left override in the filename, urgency language hidden in metadata.

The attachment itself is inspected too: VBA macros (a macro is reported, and suspicious APIs inside it raise the score), PDF active content (JavaScript, OpenAction, Launch, embedded files) and nested attachments (a zip inside the email carrying an executable, or a whole message attached to another message).

If a VirusTotal API key is provided, the file is looked up by SHA-256 and nothing is uploaded.

Installation
------------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Usage
-----

Command line:

    phishing-tool --files attachment.docx --eml message.eml

    phishing-tool --files a.docx b.pdf c.bat --eml message.eml --format json --output report.json

Graphical interface:

    py -m phishing_metadata_tool.gui

License
-------

MIT
