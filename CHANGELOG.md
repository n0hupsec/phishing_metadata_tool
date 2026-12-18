# Changelog

All notable changes are documented here.

## 2.8.0

Read script content instead of judging by extension; default Word and Acrobat authors as notes; DKIM missing as a note when SPF passes; subdomain-aware domain comparison; list/forwarded exemptions require consistent proof (List-Id domain + companion header, Resent-Date, or ARC chain). 100 MB file size limit. Truncated OOXML is rejected before VBA parsing.

## 2.7.0

Authenticode signature extraction and packing detection for PE; `--password` for encrypted Office; optional YARA rules.
