# -*- coding: utf-8 -*-
"""Print the report the tool would emit for a macro-enabled attachment."""

import os
import sys

from phishing_metadata_tool.core import office, report, scoring
from phishing_metadata_tool.core.extract import extract_metadata
from phishing_metadata_tool.core.headers import extract_email_headers

SNIPPET = (
    "Sub AutoOpen()\n"
    '    Shell "cmd.exe /c powershell -nop -w hidden -enc SQBFAFgA"\n'
    "End Sub\n"
)


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sample = os.path.join(root, "tests", "malicious", "demo_macro.docm")
    eml = os.path.join(root, "tests", "malicious", "correo_limpio.eml")

    headers = extract_email_headers(eml)
    metadata = extract_metadata(sample)
    suspicious = office.scan_code(SNIPPET)
    extras = {"office": {"macro_present": True, "suspicious": suspicious}}
    score, findings = scoring.calculate_risk_score(
        metadata, headers, sample, extras=extras
    )
    result = report.build(sample, headers, metadata, score, findings, None, extras)
    print(report.render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
