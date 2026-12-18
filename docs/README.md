# Phishing Metadata Tool v2.1

Automated phishing analysis tool for email security.

## Description

This project implements an intelligent analysis pipeline that correlates metadata from email attachments with SMTP headers. Uses heuristic techniques and business rules to evaluate the security risk of each attachment before the end user opens it.

## Features

- Extensive metadata extraction for DOCX, PDF, and OLE formats
- SMTP header analysis (SPF and DKIM)
- Automatic domain mismatch detection between sender and file author
- Identification of dangerous file extensions (.exe, .bat, .vbs, .js, .ps1, .lnk)
- Risk scoring system (0-100) with automated classification
- Modern graphical interface for interactive use
- VirusTotal API integration for cloud verification

## Technology Stack

- Python 3.x: Main programming language
- olefile: Binary file reading for Microsoft Office
- python-magic: MIME type identification
- python-docx: Word document processing
- requests: HTTP requests to VirusTotal
- tkinter: Graphical user interface (GUI)

## Installation

Prerequisites:

`powershell
py -m pip install -r requirements.txt
Usage
Command Line Interface (CLI)
powershell
python src\main.py --files archivo.docx --eml prueba_correo.eml
Graphical User Interface (GUI)
powershell
python src\gui.py
Project Structure
Phishing/
├── src/           # Main source code
│   ├── main.py    # CLI analysis engine
│   ├── gui.py     # Graphical interface
│   └── install.py # Automatic installer
├── tests/         # Test file set
├── bin/          # Utility scripts and corrections
├── docs/         # Documentation
├── requirements.txt
└── .gitignore
Analysis Process Description
The system evaluates multiple security vectors in real-time:

Source Validation: Verifies consistency between sender domain and file author
Email Integrity: Analyzes authenticity of SPF and DKIM signatures
File Heuristics: Searches for typical phishing patterns in comments and attributes
Execution Risk: Identifies hidden executable extensions
Author
@n0hupsec - https://github.com/n0hupsec

License
MIT License
