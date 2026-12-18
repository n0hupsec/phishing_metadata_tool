# Phishing Metadata Tool v2.1

**[English](README.md)** \| **[Español](README.es.md)**

Automated forensic analysis tool for email designed to detect threats through deep inspection of metadata and SMTP headers.

## Description

This project implements an intelligent analysis pipeline that correlates metadata from email attachments with SMTP headers. Uses heuristic techniques and business rules to evaluate the security risk of each attachment before the end user opens it.

## What the tool does

The goal is to prevent downloading infected or forged files. The tool analyzes two different sources:
1. **The attachment**: Its metadata, type and author.
2. **The email**: Its SMTP headers (SPF, DKIM) and sender.

If there is an inconsistency, the system automatically alerts.

## Main Features

- **Metadata Extraction**: Reads hidden information in DOCX, PDF and other formats.
- **Header Analysis**: Verifies email authenticity (SPF and DKIM).
- **Domain Mismatch Detection**: Detects when the file author does not match the sender.
- **Execution Risk**: Identifies dangerous files (.exe, .bat, .vbs).
- **Graphical Interface (GUI)**: Modern interface for easy use.
- **VirusTotal**: (Optional) Cloud verification.

## Installation

`powershell
py -m pip install -r requirements.txt
Usage
Graphical Interface
powershell
py src\gui.py
Command Line
powershell
py src\main.py --files archivo.docx --eml correo.eml
Author
@n0hupsec - https://github.com/n0hupsec

License
MIT License
