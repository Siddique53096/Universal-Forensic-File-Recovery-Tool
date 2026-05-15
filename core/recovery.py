"""File writing and naming helpers shared by all scanners."""
from __future__ import annotations
import re
from pathlib import Path

INVALID = r'<>:"/\\|?*'


def safe_filename(name: str) -> str:
    cleaned = re.sub(f"[{re.escape(INVALID)}]", "_", name).strip().strip(".")
    return cleaned or "unnamed_file"


def unique_output_path(folder: str | Path, name: str, counter: int) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    candidate = folder / f"rec_{counter:05d}_{safe_filename(name)}"
    if not candidate.exists():
        return candidate
    stem, suffix, i = candidate.stem, candidate.suffix, 1
    while True:
        c = folder / f"{stem}_{i}{suffix}"
        if not c.exists():
            return c
        i += 1


def recover_file(tsk_file, out: str | Path, size: int, chunk: int = 1024 * 1024) -> bool:
    out = Path(out)
    done = 0
    with open(out, "wb") as f:
        while done < size:
            to_read = min(chunk, size - done)
            data = tsk_file.read_random(done, to_read)
            if not data:
                break
            f.write(data)
            done += len(data)
    return out.exists() and out.stat().st_size > 0
