VBA macro detection example
===========================

`phishing_metadata_tool/core/office.py` opens the OLE `vbaProject.bin`
stream of an Office file with oletools' `VBA_Parser`, extracts each
VBA module and reports whether a macro exists and which suspicious
APIs appear in its source.

Signals
-------

Auto-executing entry points:

    AutoOpen, Document_Open, Workbook_Open, Auto_Open

Process and COM:

    Shell, CreateObject, WScript.Shell

Network and decoding:

    URLDownloadToFile, urlmon, powershell, cmd.exe,
    FromBase64String, DownloadString, Invoke-Expression, -EncodedCommand

Sample
------

Macro source:

    Sub AutoOpen()
        Shell "cmd.exe /c powershell -nop -w hidden -enc SQBFAFgA"
    End Sub

The fixture in `tests/malicious/demo_macro.docm` is a placeholder (an
ordinary .docx renamed) so the repository does not carry a weaponised
document. The macro signal is produced by evaluating the source above
with the same keyword list the parser uses. Reproduce with:

    py tools/demo_vba.py

Report excerpt:

    ======================================================================
    PHISHING METADATA TOOL 2.7.0
      date          26-12-18
      time          12:30:44
    ======================================================================

    ATTACHMENT
      name          demo_macro.docm
      type          Microsoft OOXML
      size          36599 bytes
      sha256        ...
      author        mario@empresa-real.com

    EMAIL
      from          mario@empresa-real.com
      to            mario@empresa-real.com
      subject       informe mensual
      spf           pass
      dkim          present

    ASSESSMENT
      score         70/100
      severity      DANGEROUS
      action        do not open the attachment

      findings
        +45  suspicious VBA: autoopen, shell, powershell
        +25  VBA macro present

      notes
        -  SPF valid

    ======================================================================

Notes
-----

- `macro_present` fires with or without suspicious keywords: a document
  that carries a macro at all is worth a look.
- `macro_suspicious` adds the keywords that matched, in the order the
  parser found them. Only the first three are shown in the report; the
  full list is available in the JSON `analysis.office.suspicious`.
- The macro inspection only runs for Office extensions
  (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.pptm`, `.potm`, plus the
  legacy `.doc`, `.xls`, `.ppt` and macro-free `.docx`/`.xlsx`/`.pptx`
  in case they carry an unexpected `vbaProject.bin`).
