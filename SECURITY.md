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
- The tool reads attacker-controlled files in a child process with a wall-clock
  timeout (default 30 seconds; override with --timeout). Parser crashes and hangs
  are isolated from the parent process, but this is not an OS-level security
  sandbox: a crafted file can still exhaust CPU or memory within the timeout.
  Analyse untrusted files inside a container or on a disposable machine.
- Signature and header proofs (List-Id, Resent-Date, ARC-Seal) are validated
  structurally only: the signature is not verified against a public key. The
  tool checks that the RFC 6376 fields are present and well formed, and that
  the List-Id domain matches the sender. A crafted well-formed header can still
  lower the score of a message. Full DKIM/ARC verification is not implemented.
- VirusTotal lookups are hash-only; the file is never uploaded. If the hash is
  not known to VirusTotal the result is unknown.
