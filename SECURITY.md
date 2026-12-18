# Security policy

## Reporting a vulnerability

Open a private security advisory on GitHub or email the maintainer at the
address on the profile page. Do not file public issues for security problems.

Include: affected version, a minimal reproduction, and the expected vs
observed behaviour.

## Scope

In scope: findings bypassed by crafted input (a file classified safe when it is
not), crashes on malformed input, code execution through attacker-controlled
files, disclosure of local paths or contents in the report.

Out of scope: behaviour of the underlying libraries (oletools, pypdf,
python-docx, pefile, yara-python). Report those upstream.

## Known limitations

- Signature and header proofs (List-Id, Resent-Date, ARC-Seal) are not verified
  cryptographically. An attacker who crafts consistent headers can lower the
  score of a message. Full DKIM/ARC verification is not implemented.
- The tool reads attacker-controlled files in-process. It imposes a 100 MB size
  limit and rejects truncated OOXML before parsing, but does not run the
  parsers in a sandbox. Analyse untrusted files on a disposable machine or
  inside a container.
- VirusTotal lookups are hash-only; the file is never uploaded. If the hash is
  not known to VirusTotal the result is unknown.
