# Changelog

All notable changes are documented here.

## 2.9.0

Validate DKIM signature structure (RFC 6376 required tags) before granting the
mailing-list exemption; require a parseable Resent-Date and a well-formed ARC
Seal (cv not fail) for the forwarded-mail exemption. Run file analysis in a
child process with a wall-clock timeout (`--timeout`, default 30 seconds) and
keep the parent unaffected by parser crashes or hangs; `--no-sandbox` restores
in-process analysis. The PyInstaller bundle falls back to in-process mode since
a frozen interpreter cannot spawn worker modules.

## 2.8.0

Read script content instead of judging by extension; default Word and Acrobat authors as notes; DKIM missing as a note when SPF passes; subdomain-aware domain comparison; list/forwarded exemptions require consistent proof (List-Id domain + companion header, Resent-Date, or ARC chain). 100 MB file size limit. Truncated OOXML is rejected before VBA parsing.

## 2.7.0

Authenticode signature extraction and packing detection for PE; `--password` for encrypted Office; optional YARA rules.
