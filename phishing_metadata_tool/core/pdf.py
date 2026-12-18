# -*- coding: utf-8 -*-
"""PDF structure inspection for active content."""

import logging
import os

logging.getLogger("pypdf").setLevel(logging.ERROR)

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None


def _resolve(obj):
    if hasattr(obj, "get_object"):
        try:
            return obj.get_object()
        except Exception:
            return obj
    return obj


def _plain(value):
    if value is None:
        return ""
    text = str(value)
    if text:
        return text
    return str(getattr(value, "_value", ""))


def _get(obj, key, default=None):
    if obj is None:
        return default
    try:
        if hasattr(obj, "get"):
            value = obj.get(key)
            if value is not None:
                return value
    except Exception:
        pass
    try:
        for candidate, value in obj.items():
            if _plain(candidate) == key:
                return value
    except Exception:
        pass
    return default


def _has_js(obj):
    if obj is None:
        return False
    if _plain(_get(obj, "/S")) == "/JavaScript":
        return True
    js = _get(obj, "/JS")
    return js is not None and _plain(js) != ""


def _empty():
    return {
        "has_javascript": False,
        "has_open_action": False,
        "has_launch": False,
        "has_embedded": False,
        "error": None,
    }


def analyze(path):
    """Return PDF structure information."""
    result = _empty()
    extension = os.path.splitext(path)[1].lower()
    if extension != ".pdf":
        return result
    if PdfReader is None:
        result["error"] = "pypdf not installed"
        return result
    try:
        reader = PdfReader(path)
    except Exception as exc:
        result["error"] = str(exc)
        return result

    root = None
    try:
        trailer = getattr(reader, "trailer", None)
        if trailer is not None:
            root_ref = _get(trailer, "/Root")
            root = _resolve(root_ref) if root_ref is not None else None
    except Exception:
        root = None

    if root is not None:
        open_action = _get(root, "/OpenAction")
        if open_action is not None:
            result["has_open_action"] = True
            if _has_js(_resolve(open_action)):
                result["has_javascript"] = True
        aa = _get(root, "/AA")
        if aa is not None:
            result["has_open_action"] = True
            aa_obj = _resolve(aa)
            for key in ("/O", "/C", "/WC", "/WS", "/DS", "/WP", "/DP"):
                action = _get(aa_obj, key)
                if action is not None and _has_js(_resolve(action)):
                    result["has_javascript"] = True
        names = _get(root, "/Names")
        if names is not None:
            names_obj = _resolve(names)
            if _get(names_obj, "/JavaScript") is not None:
                result["has_javascript"] = True

    try:
        for page in reader.pages:
            page_obj = _resolve(page)
            if _get(page_obj, "/AA") is not None:
                result["has_open_action"] = True
            annots = _get(page_obj, "/Annots")
            if annots is not None:
                annots_obj = _resolve(annots)
                if annots_obj:
                    for ref in annots_obj:
                        obj = _resolve(ref)
                        if _has_js(obj):
                            result["has_javascript"] = True
                        if _get(obj, "/Launch") is not None:
                            result["has_launch"] = True
                        if _get(obj, "/FS") is not None or _get(obj, "/EF") is not None:
                            result["has_embedded"] = True
    except Exception:
        pass

    return result
