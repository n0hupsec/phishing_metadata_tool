Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analyses email attachments and message headers to score phishing risk from 0 to 100, in text or JSON.

<p align="center">
  <img src="docs/screenshot.png" alt="Phishing Metadata Tool interface">
</p>

What it does
------------

Reads two sources and compares them:

- The attachment: author, comments, producer, title.
- The email: From, Received-SPF, DKIM-Signature, Authentication-Results, Reply-To, Return-Path.

Suspicious combinations raise the score: sender domain differs from the attachment author, DKIM absent or invalid, SPF failure, DMARC failure, Reply-To or Return-Path misaligned with the sender, executable extension, double extension, right-to-left override in the filename, urgency language hidden in metadata.

The attachment itself is inspected too: VBA macros (a macro is reported, and suspicious APIs inside it raise the score), PDF active content (JavaScript, OpenAction, Launch, embedded files), Windows shortcuts (`.lnk` parsed with the MS-SHLLINK format to expose the real target, arguments and shell item names; `.url` checked for `file:`, `javascript:` and `data:` schemes), password-protected Office documents and encrypted archives, nested attachments (a zip inside the email carrying an executable, or a whole message attached to another message) and portable executables (embedded Authenticode signature with signer and issuer, and high-entropy sections that point to packing).

Text scripts (.bat, .cmd, .vbs, .js, .ps1, .hta, .wsf) are read and scanned for dangerous commands, so a benign script is not judged only by its extension.

Default authors that Word and Acrobat write on their own are reported as notes rather than findings, a missing DKIM header is a note when the sender domain passes SPF, and domain comparison accepts subdomains of the same organisation. Reply-To and Return-Path mismatches are notes on mailing-list mail only when List-Id points at a related domain and a companion list header is present. SPF failures are notes on forwarded mail when Resent-Date accompanies Resent-From or when the ARC chain (ARC-Authentication-Results and ARC-Seal) is intact. A lone Precedence or List-Id header does not suppress a finding.

Optional YARA rules can be run against every analysed file with ``--yara-rules``; two example rules ship in ``rules/``.

A worked VBA example with the report it produces is in [docs/vba-example.md](docs/vba-example.md).

If a VirusTotal API key is provided, the file is looked up by SHA-256 and nothing is uploaded.

Installation
------------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Usage
-----

Command line:

    phishing-tool --files attachment.docx --eml message.eml

    phishing-tool --files a.docx b.pdf c.bat --eml message.eml --format json --output report.json

Password-protected Office documents and optional YARA rules:

    phishing-tool --files locked.docm --password SECRET --yara-rules rules

Graphical interface:

    py -m phishing_metadata_tool.gui

License
-------

MIT
