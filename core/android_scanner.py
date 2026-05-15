"""
Android ADB Scanner — v12 clean structured acquisition

Modes:
- complete: user-selected acquisition from accessible Android shared storage.
- whatsapp: comprehensive WhatsApp media acquisition from legacy and modern Android paths.

Important forensic note:
- Non-rooted Android acquisition can pull accessible/live files only.
- Chrome history and private app databases are stored in protected app sandboxes.
  The scanner saves a clear note when Android blocks access. If root is available,
  it attempts to copy the Chrome History database and export a small CSV summary.
"""
from __future__ import annotations

import os
import posixpath
import re
import shlex
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from core.hashing import calculate_hashes
from core.recovery import safe_filename

ProgressCallback = Callable[[str], None]
RecordCallback = Callable[[dict[str, Any]], None]
StopCallback = Callable[[], bool]

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".heif", ".dng", ".tif", ".tiff"}
VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".avi", ".3gp", ".m4v", ".webm", ".mpeg", ".mpg"}
AUDIO_EXTS = {".mp3", ".m4a", ".aac", ".opus", ".ogg", ".wav", ".amr", ".flac"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".zip", ".rar", ".7z"}
DB_EXTS = {".db", ".crypt12", ".crypt14", ".crypt15"}

SCREENSHOT_WORDS = ("screenshot", "screenshots", "screen_shot", "screen-shot")
SCREEN_RECORD_WORDS = ("screenrecord", "screen_record", "screen-record", "screen recording", "screen_recorder", "screenrecorder")

# User-selectable complete-phone categories. Each category is saved separately.
COMPLETE_CATEGORY_CONFIG: dict[str, dict[str, Any]] = {
    "screenshots": {
        "label": "Screenshots",
        "folder": "03_Screenshots",
        "roots": [
            "/sdcard/DCIM/Screenshots",
            "/sdcard/Pictures/Screenshots",
            "/sdcard/Screenshots",
            "/sdcard/MIUI/Gallery/cloud/.cache/Screenshots",
        ],
        "exts": IMAGE_EXTS,
        "keywords": SCREENSHOT_WORDS,
        "exclude_keywords": (),
        "fallback_sdcard_search": True,
    },
    "screen_recordings": {
        "label": "Screen Recordings",
        "folder": "04_Screen_Recordings",
        "roots": [
            "/sdcard/DCIM/ScreenRecorder",
            "/sdcard/DCIM/Screen Recorder",
            "/sdcard/DCIM/Screen recordings",
            "/sdcard/Movies/ScreenRecorder",
            "/sdcard/Movies/Screen Recorder",
            "/sdcard/Movies/Screen recordings",
            "/sdcard/Pictures/Screenrecords",
        ],
        "exts": VIDEO_EXTS,
        "keywords": SCREEN_RECORD_WORDS,
        "exclude_keywords": (),
        "fallback_sdcard_search": True,
    },
    "pictures": {
        "label": "Pictures",
        "folder": "01_Pictures",
        "roots": [
            "/sdcard/DCIM",
            "/sdcard/DCIM/Camera",
            "/sdcard/Pictures",
            "/sdcard/Download",
            "/sdcard/Downloads",
            "/sdcard/Android/media",
        ],
        "exts": IMAGE_EXTS,
        "keywords": (),
        "exclude_keywords": SCREENSHOT_WORDS,
        "fallback_sdcard_search": False,
    },
    "videos": {
        "label": "Videos",
        "folder": "02_Videos",
        "roots": [
            "/sdcard/DCIM",
            "/sdcard/DCIM/Camera",
            "/sdcard/Movies",
            "/sdcard/Download",
            "/sdcard/Downloads",
            "/sdcard/Android/media",
        ],
        "exts": VIDEO_EXTS,
        "keywords": (),
        "exclude_keywords": SCREEN_RECORD_WORDS,
        "fallback_sdcard_search": False,
    },
    "chrome_history": {
        "label": "Chrome History",
        "folder": "05_Chrome_History",
        "roots": [],
        "exts": set(),
        "keywords": (),
        "exclude_keywords": (),
        "fallback_sdcard_search": False,
    },
}

DEFAULT_COMPLETE_CATEGORIES = ["pictures", "videos", "screenshots", "screen_recordings"]

WHATSAPP_BASES = [
    "/sdcard/Android/media/com.whatsapp/WhatsApp",
    "/sdcard/Android/media/com.whatsapp.w4b/WhatsApp Business",
    "/sdcard/WhatsApp",
    "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp",
    "/storage/emulated/0/WhatsApp",
]

WHATSAPP_SUBFOLDERS = [
    "Media/WhatsApp Images",
    "Media/WhatsApp Images/Sent",
    "Media/WhatsApp Video",
    "Media/WhatsApp Video/Sent",
    "Media/WhatsApp Documents",
    "Media/WhatsApp Audio",
    "Media/WhatsApp Voice Notes",
    "Media/WhatsApp Animated Gifs",
    "Media/WhatsApp Stickers",
    "Media/WhatsApp Profile Photos",
    "Media/.Statuses",
    "Databases",
    "Backups",
]

CHROME_HISTORY_PATHS = [
    "/data/data/com.android.chrome/app_chrome/Default/History",
    "/data/user/0/com.android.chrome/app_chrome/Default/History",
    "/data/data/com.chrome.beta/app_chrome/Default/History",
    "/data/user/0/com.chrome.beta/app_chrome/Default/History",
]


def _adb_ok() -> bool:
    return shutil.which("adb") is not None


def _run(*args: str, timeout: int = 30) -> tuple[int, str, str]:
    try:
        r = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "Timeout"
    except FileNotFoundError:
        return -1, "", "adb not found"


def _quote_shell_path(path: str) -> str:
    return shlex.quote(path)


def _unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    parent = path.parent
    i = 2
    while True:
        candidate = parent / f"{stem}_{i}{suffix}"
        if not candidate.exists():
            return candidate
        i += 1


def _safe_relative_from_android(remote: str) -> Path:
    """Convert /sdcard/DCIM/a.jpg into SDCARD/DCIM/a.jpg safely."""
    remote = remote.replace("\\", "/").strip()
    aliases = [
        ("/storage/emulated/0/", "SDCARD/"),
        ("/sdcard/", "SDCARD/"),
        ("/mnt/sdcard/", "SDCARD/"),
    ]
    rel = remote.lstrip("/")
    for prefix, repl in aliases:
        if remote.startswith(prefix):
            rel = repl + remote[len(prefix):]
            break
    parts = [safe_filename(p) for p in rel.split("/") if p not in ("", ".", "..")]
    return Path(*parts) if parts else Path("android_file")


def _ext(remote: str) -> str:
    return posixpath.splitext(remote.lower())[1]


def _has_any(text: str, words: tuple[str, ...]) -> bool:
    lowered = text.lower().replace("_", " ").replace("-", " ")
    for word in words:
        w = word.lower().replace("_", " ").replace("-", " ")
        if w in lowered:
            return True
    return False


def _chrome_time_to_iso(value: Any) -> str:
    try:
        # Chrome stores microseconds since 1601-01-01 UTC.
        micros = int(value)
        unix_seconds = (micros / 1_000_000) - 11644473600
        if unix_seconds <= 0:
            return ""
        return datetime.fromtimestamp(unix_seconds, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def _whatsapp_roots() -> list[str]:
    roots: list[str] = []
    for base in WHATSAPP_BASES:
        roots.append(base)
        for sub in WHATSAPP_SUBFOLDERS:
            roots.append(f"{base}/{sub}")
    # De-duplicate while preserving order.
    seen: set[str] = set()
    result: list[str] = []
    for r in roots:
        if r not in seen:
            seen.add(r)
            result.append(r)
    return result


def _whatsapp_category(remote: str) -> str:
    p = remote.lower()
    ext = _ext(remote)
    if "/.statuses/" in p:
        return "07_Statuses"
    if "whatsapp images" in p or ext in IMAGE_EXTS:
        return "01_Images"
    if "whatsapp video" in p or ext in VIDEO_EXTS:
        return "02_Videos"
    if "whatsapp documents" in p or ext in DOC_EXTS:
        return "03_Documents"
    if "voice notes" in p:
        return "05_Voice_Notes"
    if "whatsapp audio" in p or ext in AUDIO_EXTS:
        return "04_Audio"
    if "stickers" in p:
        return "06_Stickers"
    if "animated gifs" in p:
        return "08_Animated_GIFs"
    if "database" in p or ext in DB_EXTS:
        return "09_Databases_Backups"
    return "10_Other_WhatsApp_Files"


class AndroidScanner:
    def __init__(
        self,
        output_dir: str | Path,
        logger,
        progress_callback: ProgressCallback | None = None,
        record_callback: RecordCallback | None = None,
        rooted: bool = False,
        serial: str = "",
        mode: str = "complete",
        stop_callback: StopCallback | None = None,
        selected_categories: list[str] | None = None,
    ) -> None:
        self.out_dir = Path(output_dir)
        self.structured_root = self.out_dir / "android_acquisition"
        self.structured_root.mkdir(parents=True, exist_ok=True)
        self.logger = logger
        self._prog_cb = progress_callback
        self._rec_cb = record_callback
        self._stop_cb = stop_callback
        self._stop_requested = False
        self.rooted = rooted
        self.serial = serial
        self.mode = mode
        self.selected_categories = selected_categories or DEFAULT_COMPLETE_CATEGORIES[:]
        self.records: list[dict[str, Any]] = []

    def request_stop(self) -> None:
        self._stop_requested = True
        self._log("Stop requested. Current ADB operation will finish, then acquisition will stop.")

    def _should_stop(self) -> bool:
        if self._stop_requested:
            return True
        if self._stop_cb:
            try:
                return bool(self._stop_cb())
            except Exception:
                return False
        return False

    def _log(self, msg: str) -> None:
        try:
            self.logger.info(msg)
        except Exception:
            pass
        if self._prog_cb:
            self._prog_cb(msg)

    def _adb(self, *args: str, timeout: int = 60) -> tuple[int, str, str]:
        prefix = ["-s", self.serial] if self.serial else []
        return _run(*prefix, *args, timeout=timeout)

    def _shell(self, cmd: str, timeout: int = 60) -> tuple[int, str]:
        rc, out, err = self._adb("shell", cmd, timeout=timeout)
        return rc, out + err

    # ── connection ────────────────────────────────────────

    def check_connection(self) -> bool:
        if not _adb_ok():
            self._log("ERROR: adb not found. Install Android SDK Platform Tools and add it to PATH.")
            return False

        rc, out, err = _run("devices")
        if rc != 0:
            self._log(f"ADB error: {err.strip()}")
            return False

        rows = [line.strip() for line in out.splitlines() if line.strip() and "List of" not in line]
        if not rows:
            self._log("No Android device detected. Enable USB Debugging and reconnect the phone.")
            return False

        authorized: list[str] = []
        unauthorized: list[str] = []
        for row in rows:
            parts = row.split()
            serial = parts[0] if parts else row
            state = parts[1] if len(parts) > 1 else "unknown"
            if state == "device":
                authorized.append(serial)
            elif state == "unauthorized":
                unauthorized.append(serial)

        if unauthorized:
            self._log("Device is unauthorized. Unlock the phone and tap Allow USB debugging.")
            return False

        if not authorized:
            self._log(f"No authorized device found. ADB output: {rows}")
            return False

        if self.serial and self.serial not in authorized:
            self._log(f"Selected serial {self.serial} is not in authorized devices: {authorized}")
            return False

        if not self.serial and len(authorized) > 1:
            self._log(f"Multiple devices found {authorized}. Enter one serial number in the GUI.")
            return False

        if not self.serial:
            self.serial = authorized[0]

        self._log(f"ADB device connected: {self.serial}")
        return True

    def check_root(self) -> bool:
        rc, out = self._shell("su -c id", timeout=15)
        ok = rc == 0 and "uid=0" in out
        self._log("Root: confirmed." if ok else "Root: not available.")
        return ok

    # ── main scan ─────────────────────────────────────────

    def scan(self) -> list[dict[str, Any]]:
        if not self.check_connection():
            raise RuntimeError(
                "No authorized Android device found through ADB.\n\n"
                "Fix steps:\n"
                "1. Enable Developer Options on the phone.\n"
                "2. Enable USB Debugging.\n"
                "3. Reconnect USB cable.\n"
                "4. Unlock the phone and tap Allow USB Debugging.\n"
                "5. Run: adb devices\n"
            )

        mode = (self.mode or "complete").lower().strip()
        if mode in {"complete_phone", "selected"}:
            mode = "complete"

        if mode == "whatsapp":
            self._log("WhatsApp mode: acquiring WhatsApp media, documents, statuses, stickers, and backups when accessible …")
            self._scan_whatsapp()
        else:
            self._log("Complete phone mode: acquiring selected accessible shared-storage categories …")
            self._scan_complete_selected()

        self._log(f"Android acquisition done — {len(self.records)} record(s).")
        return self.records

    # ── selected complete-phone acquisition ───────────────

    def _scan_complete_selected(self) -> None:
        selected = [c for c in self.selected_categories if c in COMPLETE_CATEGORY_CONFIG]
        if not selected:
            self._log("No complete-phone categories selected.")
            self._add_note_record(
                "no_categories_selected.txt",
                "android_complete_selection",
                "No complete-phone categories were selected, so no files were acquired.",
                folder="complete_phone_data/00_Notes",
            )
            return

        seen: set[str] = set()
        for category in selected:
            if self._should_stop():
                self._log("Stopped by user.")
                return
            if category == "chrome_history":
                self._scan_chrome_history()
                continue
            self._scan_complete_category(category, seen)

    def _scan_complete_category(self, category: str, seen: set[str]) -> None:
        cfg = COMPLETE_CATEGORY_CONFIG[category]
        label = cfg["label"]
        folder = cfg["folder"]
        roots: list[str] = cfg["roots"]
        exts: set[str] = cfg["exts"]
        total = 0

        self._log(f"Scanning selected category: {label}")
        for root in roots:
            if self._should_stop():
                self._log("Stopped by user.")
                return
            if not self._dir_exists(root):
                continue
            cmd = f"find {_quote_shell_path(root)} -type f 2>/dev/null"
            rc, out = self._shell(cmd, timeout=240)
            if rc != 0:
                continue
            for remote in self._clean_find_output(out):
                if self._should_stop():
                    self._log("Stopped by user.")
                    return
                if remote in seen:
                    continue
                if not self._matches_complete_category(remote, category):
                    continue
                seen.add(remote)
                total += 1
                self._pull(remote, mode_folder="complete_phone_data", destination_folder=folder)

        if cfg.get("fallback_sdcard_search"):
            # Useful for screenshots and screen recordings because manufacturers store them in different folders.
            rc, out = self._shell("find /sdcard -type f 2>/dev/null", timeout=300)
            if rc == 0:
                for remote in self._clean_find_output(out):
                    if self._should_stop():
                        self._log("Stopped by user.")
                        return
                    if remote in seen:
                        continue
                    if not self._matches_complete_category(remote, category):
                        continue
                    seen.add(remote)
                    total += 1
                    self._pull(remote, mode_folder="complete_phone_data", destination_folder=folder)

        self._log(f"{label}: {total} file(s) acquired.")

    def _matches_complete_category(self, remote: str, category: str) -> bool:
        cfg = COMPLETE_CATEGORY_CONFIG[category]
        e = _ext(remote)
        p = remote.lower()
        exts = cfg["exts"]
        keywords = cfg.get("keywords", ())
        exclude_keywords = cfg.get("exclude_keywords", ())

        if exts and e not in exts:
            return False
        if keywords and not _has_any(p, tuple(keywords)):
            return False
        if exclude_keywords and _has_any(p, tuple(exclude_keywords)):
            return False
        # Avoid tiny cache thumbnails in main categories.
        if "/.thumbnails/" in p or "/cache/" in p:
            return False
        return True

    # ── WhatsApp acquisition ──────────────────────────────

    def _scan_whatsapp(self) -> None:
        seen: set[str] = set()
        total = 0

        # Scan explicit WhatsApp folders first.
        for root in _whatsapp_roots():
            if self._should_stop():
                self._log("Stopped by user.")
                return
            if not self._dir_exists(root):
                continue
            self._log(f"Scanning WhatsApp folder: {root}")
            rc, out = self._shell(f"find {_quote_shell_path(root)} -type f 2>/dev/null", timeout=300)
            if rc != 0:
                continue
            for remote in self._clean_find_output(out, skip_cache=False):
                if self._should_stop():
                    self._log("Stopped by user.")
                    return
                if remote in seen:
                    continue
                seen.add(remote)
                total += 1
                self._pull(
                    remote,
                    mode_folder="whatsapp_data",
                    destination_folder=_whatsapp_category(remote),
                )

        # Fallback search for devices where WhatsApp is stored in a custom path.
        rc, out = self._shell("find /sdcard -type f 2>/dev/null | grep -i whatsapp", timeout=300)
        if rc == 0 and out.strip():
            for remote in self._clean_find_output(out, skip_cache=False):
                if self._should_stop():
                    self._log("Stopped by user.")
                    return
                if remote in seen:
                    continue
                seen.add(remote)
                total += 1
                self._pull(
                    remote,
                    mode_folder="whatsapp_data",
                    destination_folder=_whatsapp_category(remote),
                )

        if total == 0:
            note = (
                "No accessible WhatsApp files were found through ADB. On newer Android versions, "
                "WhatsApp stores media in /sdcard/Android/media/com.whatsapp/WhatsApp. "
                "If that folder is empty, the media may not be downloaded on the phone, or Android may block access. "
                "Private WhatsApp databases under /data/data/com.whatsapp require root or forensic acquisition."
            )
            self._add_note_record("whatsapp_no_accessible_files.txt", "android_whatsapp", note, folder="whatsapp_data/00_Notes")
        else:
            self._log(f"WhatsApp: {total} file(s) acquired.")

    # ── Chrome history ────────────────────────────────────

    def _scan_chrome_history(self) -> None:
        folder = self.structured_root / "complete_phone_data" / COMPLETE_CATEGORY_CONFIG["chrome_history"]["folder"]
        folder.mkdir(parents=True, exist_ok=True)

        if not self.check_root():
            note = (
                "Chrome history was selected, but Android stores Chrome history inside the protected app sandbox. "
                "A normal non-rooted ADB connection cannot access /data/data/com.android.chrome/. "
                "This tool created this note instead of falsely claiming recovery. Use a rooted device, forensic image, "
                "or Google account export when legally authorized."
            )
            self._add_note_record("chrome_history_requires_root.txt", "com.android.chrome History", note, folder="complete_phone_data/05_Chrome_History")
            return

        copied = False
        for remote in CHROME_HISTORY_PATHS:
            if self._should_stop():
                self._log("Stopped by user.")
                return
            rc, _ = self._shell(f"su -c 'test -f {_quote_shell_path(remote)}'", timeout=20)
            if rc != 0:
                continue
            local = _unique_path(folder / f"{safe_filename(remote.replace('/', '_'))}.db")
            self._log(f"Copying Chrome History database: {remote}")
            if self._exec_out_root_cat(remote, local):
                copied = True
                h = calculate_hashes(local)
                self._add(
                    local.name,
                    remote,
                    local.stat().st_size,
                    "Copied Chrome History database from rooted Android device",
                    str(local),
                    h["md5"],
                    h["sha256"],
                    "",
                    deleted=False,
                    category="chrome_history",
                )
                self._export_chrome_history_csv(local, folder)
                break

        if not copied:
            note = "Root was available, but no Chrome History database was found at the common Android Chrome paths."
            self._add_note_record("chrome_history_not_found.txt", "com.android.chrome History", note, folder="complete_phone_data/05_Chrome_History")

    def _exec_out_root_cat(self, remote: str, local: Path) -> bool:
        args = ["adb"]
        if self.serial:
            args += ["-s", self.serial]
        args += ["exec-out", f"su -c \"cat {shlex.quote(remote)}\""]
        try:
            with open(local, "wb") as f:
                proc = subprocess.run(args, stdout=f, stderr=subprocess.PIPE, timeout=120)
            return proc.returncode == 0 and local.exists() and local.stat().st_size > 0
        except Exception as e:
            self._log(f"Chrome History copy failed: {e}")
            return False

    def _export_chrome_history_csv(self, db_path: Path, folder: Path) -> None:
        csv_path = _unique_path(folder / "chrome_history_urls.csv")
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            cur = con.cursor()
            rows = cur.execute(
                "SELECT url, title, visit_count, typed_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 5000"
            ).fetchall()
            con.close()
            with open(csv_path, "w", encoding="utf-8", newline="") as f:
                f.write("url,title,visit_count,typed_count,last_visit_time_utc\n")
                for url, title, vc, tc, lvt in rows:
                    safe_url = str(url).replace('"', '""')
                    safe_title = str(title or "").replace('"', '""')
                    f.write(f'"{safe_url}","{safe_title}",{vc},{tc},"{_chrome_time_to_iso(lvt)}"\n')
            h = calculate_hashes(csv_path)
            self._add(
                csv_path.name,
                str(db_path),
                csv_path.stat().st_size,
                "Exported Chrome History URLs CSV from recovered database",
                str(csv_path),
                h["md5"],
                h["sha256"],
                "",
                deleted=False,
                category="chrome_history",
            )
        except Exception as e:
            note = f"Chrome History database was copied, but CSV export failed: {e}"
            self._add_note_record("chrome_history_csv_export_failed.txt", str(db_path), note, folder="complete_phone_data/05_Chrome_History")

    # ── helpers ───────────────────────────────────────────

    def _dir_exists(self, remote_dir: str) -> bool:
        rc, _ = self._shell(f"test -d {_quote_shell_path(remote_dir)}", timeout=15)
        return rc == 0

    def _clean_find_output(self, out: str, *, skip_cache: bool = True) -> list[str]:
        files: list[str] = []
        for line in out.splitlines():
            remote = line.strip().replace("\r", "")
            if not remote or not remote.startswith("/"):
                continue
            lowered = remote.lower()
            if skip_cache and ("/.thumbnails/" in lowered or "/cache/" in lowered):
                continue
            files.append(remote)
        return files

    def _pull(self, remote: str, *, mode_folder: str, destination_folder: str) -> None:
        if self._should_stop():
            return

        rel = _safe_relative_from_android(remote)
        out_path = self.structured_root / mode_folder / destination_folder / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path = _unique_path(out_path)

        self._log(f"Pulling {remote} → {out_path}")
        args = ["adb"]
        if self.serial:
            args += ["-s", self.serial]
        args += ["pull", remote, str(out_path)]

        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            start = time.time()
            while proc.poll() is None:
                if self._should_stop():
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    self._log("Stopped current ADB pull.")
                    return
                if time.time() - start > 300:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    self._add_failure(remote, out_path.name, "Pull timeout", mode_folder)
                    return
                time.sleep(0.2)
            _, err = proc.communicate(timeout=5)
            rc = proc.returncode
        except Exception as e:
            self._add_failure(remote, out_path.name, f"Pull failed: {e}", mode_folder)
            return

        if rc != 0 or not out_path.exists():
            self._add_failure(remote, out_path.name, f"Pull failed: {err.strip()[:160]}", mode_folder)
            return

        try:
            h = calculate_hashes(out_path)
            size = out_path.stat().st_size
            self._add(
                out_path.name,
                remote,
                size,
                "Pulled accessible Android file, categorized and folder structure preserved",
                str(out_path),
                h["md5"],
                h["sha256"],
                "",
                deleted=False,
                category=mode_folder,
            )
        except Exception as e:
            self._add(
                out_path.name,
                remote,
                out_path.stat().st_size if out_path.exists() else 0,
                f"Pulled but hashing failed: {e}",
                str(out_path) if out_path.exists() else "",
                "",
                "",
                "",
                deleted=False,
                category=mode_folder,
            )

    def _add_failure(self, remote: str, name: str, status: str, category: str) -> None:
        self._add(
            name or safe_filename(posixpath.basename(remote) or "android_file"),
            remote,
            0,
            status,
            "",
            "",
            "",
            "",
            deleted=False,
            category=category,
        )

    def _add_note_record(self, file_name: str, original_path: str, note: str, recovered_path: str = "", *, folder: str = "notes") -> None:
        if not recovered_path:
            out_folder = self.structured_root / folder
            out_folder.mkdir(parents=True, exist_ok=True)
            p = out_folder / safe_filename(file_name)
            p.write_text(note, encoding="utf-8")
            recovered_path = str(p)
        path = Path(recovered_path)
        md5 = sha256 = ""
        size = 0
        try:
            size = path.stat().st_size
            h = calculate_hashes(path)
            md5, sha256 = h["md5"], h["sha256"]
        except Exception:
            pass
        self._add(
            safe_filename(file_name),
            original_path,
            size,
            note,
            recovered_path,
            md5,
            sha256,
            "",
            deleted=False,
            category="note",
        )

    # ── record ────────────────────────────────────────────

    def _add(
        self,
        file_name: str,
        original_path: str,
        file_size: int,
        recovery_status: str,
        recovered_path: str,
        md5: str,
        sha256: str,
        mod_time: str,
        *,
        deleted: bool,
        category: str = "android",
    ) -> None:
        record = {
            "file_name": file_name,
            "original_path": original_path,
            "file_size": file_size,
            "deleted_status": "Accessible/Live",
            "recovery_status": recovery_status,
            "recovered_path": recovered_path,
            "md5": md5,
            "sha256": sha256,
            "created_time": "",
            "modified_time": mod_time,
            "accessed_time": "",
            "source_type": f"Android - {category}",
            "forensic_note": (
                "Android ADB acquisition. Non-rooted mode collects accessible/live shared-storage files only. "
                "Files are categorized into a clean folder structure and MD5/SHA-256 are calculated when recovered."
            ),
        }
        self.records.append(record)
        if self._rec_cb:
            self._rec_cb(record)
