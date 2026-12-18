# -*- coding: utf-8 -*-
"""Attachment metadata extraction."""

import os
import zipfile
import xml.etree.ElementTree as ET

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

OOXML_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
}


def get_mime_type(path):
    if magic is None:
        return "unknown"
    try:
        description = str(magic.from_file(path))
    except Exception:
        return "unknown"
    return description.split(",")[0].strip()


def _extract_ooxml_properties(path):
    try:
        with zipfile.ZipFile(path) as archive:
            raw = archive.read("docProps/core.xml")
    except Exception as exc:
        return {"error": str(exc)}
    try:
        root = ET.fromstring(raw)
    except Exception as exc:
        return {"error": str(exc)}

    def get(tag):
        element = root.find(tag, OOXML_NS)
        return (element.text or "") if element is not None else ""

    return {
        "author": get("dc:creator"),
        "comments": get("dc:description"),
        "modified_by": get("cp:lastModifiedBy"),
        "title": get("dc:title"),
    }


def extract_docx(path):
    if Document is not None:
        try:
            props = Document(path).core_properties
            return {
                "author": props.author or "",
                "comments": props.comments or "",
                "modified_by": props.last_modified_by or "",
                "title": props.title or "",
            }
        except Exception:
            pass
    return _extract_ooxml_properties(path)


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
    if extension in (".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xltm", ".pptx", ".pptm", ".potm"):
        return extract_docx(path)
    if extension == ".pdf":
        return extract_pdf(path)
    if extension in (".doc", ".xls", ".ppt"):
        return extract_ole(path)
    return {}
