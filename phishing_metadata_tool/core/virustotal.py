# -*- coding: utf-8 -*-
"""VirusTotal lookups by SHA-256. The file is never uploaded."""

import hashlib

try:
    import requests
except ImportError:
    requests = None

API_URL = "https://www.virustotal.com/api/v3/files/{}"


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def lookup(path, api_key):
    if not api_key or requests is None:
        return None
    try:
        digest = file_sha256(path)
    except OSError as exc:
        return {"status": "error", "detail": str(exc)}

    try:
        response = requests.get(
            API_URL.format(digest),
            headers={"x-apikey": api_key},
            timeout=30,
        )
    except Exception as exc:
        return {"status": "error", "detail": str(exc), "sha256": digest}

    if response.status_code == 404:
        return {"status": "unknown", "sha256": digest}
    if response.status_code != 200:
        return {"status": "error", "code": response.status_code, "sha256": digest}

    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "status": "known",
        "sha256": digest,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
    }
