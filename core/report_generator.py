"""CSV + JSON report generation."""
from __future__ import annotations
import csv, json
from datetime import datetime
from pathlib import Path
from typing import Any

FIELDS = [
    "file_name","original_path","file_size","deleted_status",
    "recovery_status","recovered_path","md5","sha256",
    "created_time","modified_time","accessed_time",
    "source_type","forensic_note",
]

def generate_reports(records: list[dict[str, Any]], output_dir: str | Path) -> dict[str, Path]:
    base = Path(output_dir)
    rdir = base / "reports"
    rdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_p  = rdir / f"report_{ts}.csv"
    json_p = rdir / f"report_{ts}.json"

    with open(csv_p, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in records:
            w.writerow({field: r.get(field, "") for field in FIELDS})

    with open(json_p, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=4, ensure_ascii=False)

    return {"csv": csv_p, "json": json_p}
