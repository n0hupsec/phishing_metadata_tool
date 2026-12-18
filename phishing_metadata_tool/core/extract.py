# -*- coding: utf-8 -*-
"""Attachment metadata extraction."""

import os

try:
    import magic
except ImportError:
    magic = None

try:
    import olefile
except ImportError:
    olefile = None

try:
    from docx import Document
except ImportError:
    Document = None

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None


def get_mime_type(path):
    if magic is None:
        return "unknown"
    try:
        description = str(magic.from_file(path))
    except Exception:
        return "unknown"
    return description.split(",")[0].strip()


def extract_docx(path):
    if Document is None:
        return {"error": "python-docx not installed"}
    try:
        props = Document(path).core_properties
    except Exception as exc:
        return {"error": str(exc)}
    return {
        "author": props.author or "",
        "comments": props.comments or "",
        "modified_by": props.last_modified_by or "",
        "title": props.title or "",
    }


def extract_pdf(path):
    if PdfReader is None:
        return {"error": "pypdf not installed"}
    try:
        info = PdfReader(path).metadata or {}
    except Exception as exc:
        return {"error": str(exc)}
    return {
        "author": str(info.get("/Author") or ""),
        "producer": str(info.get("/Producer") or ""),
        "creator": str(info.get("/Creator") or ""),
        "title": str(info.get("/Title") or ""),
        "comments": str(info.get("/Subject") or ""),
    }


def extract_ole(path):
    if olefile is None:
        return {}
    try:
        if not olefile.isOleFile(path):
            return {}
        ole = olefile.OleFileIO(path)
        try:
            if not ole.exists("\x05SummaryInformation"):
                return {}
            raw = ole.openstream("\x05SummaryInformation").read()
        finally:
            ole.close()
    except Exception as exc:
        return {"error": str(exc)}
    return {"comments": raw.decode("utf-16-le", errors="ignore")}


def extract_metadata(path):
    extension = os.path.splitext(path)[1].lower()
    if extension == ".docx":
        return extract_docx(path)
    if extension == ".pdf":
        return extract_pdf(path)
    if extension in (".doc", ".xls", ".ppt"):
        return extract_ole(path)
    return {}
