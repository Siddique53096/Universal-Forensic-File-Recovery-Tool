"""Professional HTML + JSON forensic report generation."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any

FIELDS = [
    "file_name", "original_path", "file_size", "deleted_status",
    "recovery_status", "recovered_path", "md5", "sha256",
    "created_time", "modified_time", "accessed_time",
    "source_type", "forensic_note",
]

DISPLAY_FIELDS = [
    ("file_name", "File Name"),
    ("source_type", "Source"),
    ("file_size", "Size"),
    ("deleted_status", "Deleted Status"),
    ("recovery_status", "Recovery Status"),
    ("md5", "MD5"),
    ("sha256", "SHA-256"),
    ("original_path", "Original Path"),
    ("recovered_path", "Recovered Path"),
    ("created_time", "Created"),
    ("modified_time", "Modified"),
    ("accessed_time", "Accessed"),
    ("forensic_note", "Forensic Note"),
]


def _safe(value: Any) -> str:
    if value is None:
        return ""
    return escape(str(value))


def _to_int(value: Any) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0


def _human_size(num: int) -> str:
    try:
        num = int(num)
    except Exception:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(num)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} {unit}"
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{num} B"


def _status_class(status: str) -> str:
    s = (status or "").lower()
    if "recover" in s or "pulled" in s or "copied" in s or "saved" in s:
        return "ok"
    if "fail" in s or "error" in s or "unread" in s:
        return "bad"
    if "skip" in s or "note" in s or "not" in s:
        return "warn"
    return "neutral"


def _build_html(records: list[dict[str, Any]], generated_at: str) -> str:
    total = len(records)
    recovered = sum(1 for r in records if _status_class(str(r.get("recovery_status", ""))) == "ok")
    failed = sum(1 for r in records if _status_class(str(r.get("recovery_status", ""))) == "bad")
    hashed = sum(1 for r in records if r.get("md5") or r.get("sha256"))
    total_size = sum(_to_int(r.get("file_size")) for r in records)

    source_counts = Counter(str(r.get("source_type") or "Unknown") for r in records)
    status_counts = Counter(str(r.get("recovery_status") or "Unknown") for r in records)

    source_rows = "".join(
        f"<tr><td>{_safe(name)}</td><td>{count}</td></tr>"
        for name, count in source_counts.most_common()
    ) or "<tr><td>No source data</td><td>0</td></tr>"

    status_rows = "".join(
        f"<tr><td>{_safe(name)}</td><td>{count}</td></tr>"
        for name, count in status_counts.most_common()
    ) or "<tr><td>No status data</td><td>0</td></tr>"

    table_rows = []
    for idx, r in enumerate(records, start=1):
        status = str(r.get("recovery_status", ""))
        status_cls = _status_class(status)
        cells = []
        for key, _label in DISPLAY_FIELDS:
            value = r.get(key, "")
            if key == "file_size":
                value = _human_size(_to_int(value))
            if key == "recovery_status":
                cells.append(f'<td><span class="pill {status_cls}">{_safe(value)}</span></td>')
            elif key in {"md5", "sha256", "original_path", "recovered_path", "forensic_note"}:
                cells.append(f'<td class="mono wrap">{_safe(value)}</td>')
            else:
                cells.append(f"<td>{_safe(value)}</td>")
        table_rows.append(f"<tr><td class='index'>{idx}</td>{''.join(cells)}</tr>")

    details_rows = "\n".join(table_rows) or f"<tr><td colspan='{len(DISPLAY_FIELDS) + 1}' class='empty'>No recovered records were generated in this scan.</td></tr>"

    headers = "".join(f"<th>{escape(label)}</th>" for _key, label in DISPLAY_FIELDS)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Universal Forensic File Recovery Tool Report</title>
<style>
    :root {{
        --bg: #f4f7fb;
        --card: #ffffff;
        --text: #172033;
        --muted: #637083;
        --border: #d9e2ec;
        --primary: #123c69;
        --accent: #0f7c90;
        --ok-bg: #e7f7ef;
        --ok-text: #136b3a;
        --warn-bg: #fff5d6;
        --warn-text: #8a6200;
        --bad-bg: #fde9e9;
        --bad-text: #9d1c1c;
        --neutral-bg: #edf2f7;
        --neutral-text: #334155;
    }}
    * {{ box-sizing: border-box; }}
    body {{
        margin: 0;
        background: var(--bg);
        color: var(--text);
        font-family: "Segoe UI", Arial, sans-serif;
        line-height: 1.45;
    }}
    .hero {{
        background: linear-gradient(135deg, #0d253f, #123c69 55%, #0f7c90);
        color: white;
        padding: 34px 42px;
    }}
    .hero h1 {{ margin: 0; font-size: 30px; letter-spacing: .2px; }}
    .hero p {{ margin: 8px 0 0; color: #dbeafe; font-size: 14px; }}
    .container {{ padding: 26px 42px 42px; max-width: 1400px; margin: 0 auto; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, minmax(170px, 1fr)); gap: 16px; margin-bottom: 18px; }}
    .card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 14px;
        box-shadow: 0 10px 25px rgba(15, 23, 42, .06);
        padding: 18px;
    }}
    .metric .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .7px; }}
    .metric .value {{ font-size: 28px; font-weight: 700; margin-top: 4px; color: var(--primary); }}
    .section-title {{ font-size: 18px; margin: 0 0 12px; color: var(--primary); }}
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 18px; }}
    .summary-table {{ width: 100%; border-collapse: collapse; }}
    .summary-table th, .summary-table td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }}
    .summary-table th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .6px; }}
    .toolbar {{ display:flex; align-items:center; justify-content:space-between; gap: 12px; margin-bottom: 12px; }}
    .search {{
        width: 340px;
        max-width: 100%;
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 10px 12px;
        font-size: 14px;
    }}
    .table-wrap {{ overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); }}
    table.details {{ width: 100%; border-collapse: collapse; min-width: 1250px; background: white; }}
    table.details th {{
        position: sticky;
        top: 0;
        background: #eaf1f8;
        color: #334155;
        text-align: left;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: .5px;
        padding: 11px 10px;
        border-bottom: 1px solid var(--border);
    }}
    table.details td {{ padding: 10px; border-bottom: 1px solid #edf2f7; vertical-align: top; font-size: 13px; }}
    table.details tr:hover {{ background: #f8fbff; }}
    .index {{ color: var(--muted); font-weight: 600; }}
    .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 12px; }}
    .wrap {{ max-width: 340px; overflow-wrap: anywhere; }}
    .pill {{ display:inline-block; padding: 4px 9px; border-radius: 999px; font-weight: 600; font-size: 12px; white-space: nowrap; }}
    .pill.ok {{ background: var(--ok-bg); color: var(--ok-text); }}
    .pill.warn {{ background: var(--warn-bg); color: var(--warn-text); }}
    .pill.bad {{ background: var(--bad-bg); color: var(--bad-text); }}
    .pill.neutral {{ background: var(--neutral-bg); color: var(--neutral-text); }}
    .note {{ color: var(--muted); font-size: 13px; margin-top: 12px; }}
    .empty {{ text-align: center; padding: 28px !important; color: var(--muted); }}
    @media print {{
        body {{ background: white; }}
        .hero {{ padding: 24px 30px; }}
        .container {{ padding: 20px 30px; max-width: none; }}
        .card {{ box-shadow: none; page-break-inside: avoid; }}
        .search {{ display: none; }}
        table.details th {{ position: static; }}
    }}
</style>
</head>
<body>
<header class="hero">
    <h1>Universal Forensic File Recovery Tool</h1>
    <p>Professional HTML forensic recovery report generated on {_safe(generated_at)}</p>
</header>
<main class="container">
    <section class="grid">
        <div class="card metric"><div class="label">Total Records</div><div class="value">{total}</div></div>
        <div class="card metric"><div class="label">Recovered / Pulled</div><div class="value">{recovered}</div></div>
        <div class="card metric"><div class="label">Failed</div><div class="value">{failed}</div></div>
        <div class="card metric"><div class="label">Hashed Files</div><div class="value">{hashed}</div></div>
    </section>

    <section class="grid">
        <div class="card metric"><div class="label">Total Data Size</div><div class="value">{_human_size(total_size)}</div></div>
        <div class="card metric"><div class="label">Report Type</div><div class="value" style="font-size:22px">HTML</div></div>
        <div class="card metric"><div class="label">Integrity</div><div class="value" style="font-size:22px">MD5 + SHA-256</div></div>
        <div class="card metric"><div class="label">Generated</div><div class="value" style="font-size:16px">{_safe(generated_at)}</div></div>
    </section>

    <section class="two-col">
        <div class="card">
            <h2 class="section-title">Source Summary</h2>
            <table class="summary-table"><thead><tr><th>Source</th><th>Count</th></tr></thead><tbody>{source_rows}</tbody></table>
        </div>
        <div class="card">
            <h2 class="section-title">Recovery Status Summary</h2>
            <table class="summary-table"><thead><tr><th>Status</th><th>Count</th></tr></thead><tbody>{status_rows}</tbody></table>
        </div>
    </section>

    <section class="card">
        <div class="toolbar">
            <h2 class="section-title" style="margin:0">Recovered File Details</h2>
            <input class="search" id="searchBox" type="search" placeholder="Search file name, path, hash, status..." onkeyup="filterTable()">
        </div>
        <div class="table-wrap">
            <table class="details" id="detailsTable">
                <thead><tr><th>#</th>{headers}</tr></thead>
                <tbody>{details_rows}</tbody>
            </table>
        </div>
        <p class="note">This report is generated from the recovery session records. Hash values help verify that recovered files were not modified after acquisition.</p>
    </section>
</main>
<script>
function filterTable() {{
    const input = document.getElementById('searchBox').value.toLowerCase();
    const rows = document.querySelectorAll('#detailsTable tbody tr');
    rows.forEach(row => {{
        const text = row.innerText.toLowerCase();
        row.style.display = text.includes(input) ? '' : 'none';
    }});
}}
</script>
</body>
</html>"""


def generate_reports(records: list[dict[str, Any]], output_dir: str | Path) -> dict[str, Path]:
    """Generate a professional HTML report and a JSON technical record file.

    CSV generation has been removed. The main human-readable report is now HTML.
    """
    base = Path(output_dir)
    rdir = base / "reports"
    rdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html_p = rdir / f"forensic_report_{ts}.html"
    json_p = rdir / f"forensic_records_{ts}.json"

    html_p.write_text(_build_html(records, generated_at), encoding="utf-8")

    with open(json_p, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=4, ensure_ascii=False, default=str)

    return {"html": html_p, "json": json_p}
