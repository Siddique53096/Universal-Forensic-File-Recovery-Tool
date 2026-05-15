"""MD5 + SHA-256 forensic integrity hashing."""
from __future__ import annotations
import hashlib
from pathlib import Path


def calculate_hashes(path: str | Path, chunk: int = 1024 * 1024) -> dict[str, str]:
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            data = f.read(chunk)
            if not data:
                break
            md5.update(data)
            sha256.update(data)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}
