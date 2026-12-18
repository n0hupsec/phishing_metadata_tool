# -*- coding: utf-8 -*-
"""Portable Executable inspection: Authenticode and packing."""

import math
import os

try:
    import pefile
except ImportError:
    pefile = None

try:
    from cryptography.hazmat.primitives.serialization import pkcs7
except ImportError:
    pkcs7 = None

PE_EXTENSIONS = (".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".ocx", ".sys")


def _empty():
    return {
        "is_pe": False,
        "signed": False,
        "signers": [],
        "issuers": [],
        "packed": False,
        "sections": [],
        "error": None,
    }


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    value = 0.0
    for count in counts:
        if count:
            share = count / total
            value -= share * math.log2(share)
    return value


def _common_name(name):
    for attr in name:
        if attr.oid._name == "commonName":
            return str(attr.value)
    return ""


def _certificates(blob):
    if pkcs7 is None:
        return [], []
    for start in (0, 8):
        try:
            certs = pkcs7.load_der_pkcs7_certificates(blob[start:])
        except Exception:
            continue
        subjects, issuers = [], []
        for cert in certs:
            cn = _common_name(cert.subject)
            if cn:
                subjects.append(cn)
            issuer = _common_name(cert.issuer)
            if issuer:
                issuers.append(issuer)
        if subjects:
            return subjects, issuers
    return [], []


def analyze(path):
    """Return Authenticode and packing information for a PE file."""
    result = _empty()
    if os.path.splitext(path)[1].lower() not in PE_EXTENSIONS:
        return result
    if pefile is None:
        result["error"] = "pefile not installed"
        return result
    try:
        parsed = pefile.PE(path, fast_load=True)
    except Exception as exc:
        result["error"] = str(exc)
        return result

    result["is_pe"] = True
    try:
        directory = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        parsed.parse_data_directories(directories=[directory])
        security = parsed.OPTIONAL_HEADER.DATA_DIRECTORY[directory]
    except Exception:
        security = None

    if security is not None and getattr(security, "Size", 0):
        try:
            with open(path, "rb") as handle:
                handle.seek(security.VirtualAddress)
                blob = handle.read(security.Size)
            result["signed"] = True
            result["signers"], result["issuers"] = _certificates(blob)
        except Exception as exc:
            result["error"] = str(exc)

    try:
        for section in parsed.sections:
            name = section.Name.rstrip(b"\x00").decode("cp1252", errors="ignore")
            data = section.get_data()
            value = entropy(data)
            result["sections"].append({"name": name, "entropy": round(value, 2)})
            if value > 7.2 and len(data) > 1024:
                result["packed"] = True
    except Exception:
        pass

    try:
        parsed.close()
    except Exception:
        pass
    return result
