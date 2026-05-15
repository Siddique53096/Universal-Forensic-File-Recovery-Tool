r"""
Universal Windows/USB/SD Scanner — v9

Supports:
  NTFS   — Windows XP / Vista / 7 / 8 / 8.1 / 10 / 11
  FAT12  — Floppy disks, old DOS devices
  FAT16  — Windows 95 / 98 / ME, compact flash
  FAT32  — USB drives, SD cards ≤32 GB, Windows XP/98/ME
  exFAT  — USB drives and SD cards >32 GB (modern)

Works on:
  • Disk image files  (.001 / .dd / .img / .raw / .E01)
  • Live physical drives  (\\.\PhysicalDrive1 on Windows, /dev/sdb on Linux)
  • Logical drive letters  (D:\  on Windows)
  • Partitions  (/dev/sdb1 on Linux)
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Callable
import platform
import re

from core.hashing import calculate_hashes
from core.recovery import recover_file, unique_output_path

try:
    import pytsk3
except ImportError:
    pytsk3 = None


ProgressCallback = Callable[[str], None]
RecordCallback   = Callable[[dict[str, Any]], None]

# Filesystem helpers.
# Different pytsk3/Sleuth Kit builds may expose slightly different integer
# values for filesystem types, so the scanner does not rely only on fixed
# hard-coded values. It also verifies NTFS by checking for the $MFT file.

def _pytsk_constant(name: str):
    try:
        return int(getattr(pytsk3, name)) if pytsk3 is not None and hasattr(pytsk3, name) else None
    except Exception:
        return None


def _filesystem_name_from_type(ftype: int) -> str:
    mapping: dict[int, str] = {}
    for const_name, label in [
        ("TSK_FS_TYPE_NTFS", "NTFS"),
        ("TSK_FS_TYPE_FAT12", "FAT12"),
        ("TSK_FS_TYPE_FAT16", "FAT16"),
        ("TSK_FS_TYPE_FAT32", "FAT32"),
        ("TSK_FS_TYPE_EXFAT", "exFAT"),
    ]:
        value = _pytsk_constant(const_name)
        if value is not None:
            mapping[value] = label

    # Fallback values used by common The Sleuth Kit builds.
    fallback = {
        0x01: "NTFS",
        0x02: "FAT12",
        0x04: "FAT16",
        0x08: "FAT32",
        0x0A: "exFAT",
        0x20: "NTFS",   # kept for compatibility with earlier project builds
    }
    fallback.update(mapping)
    return fallback.get(int(ftype), f"FS-0x{int(ftype):02X}")

def _ts(value) -> str:
    if not value:
        return ""
    try:
        return datetime.fromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def _name(raw) -> str:
    if raw is None:
        return ""
    return raw.decode("utf-8", errors="ignore") if isinstance(raw, bytes) else str(raw)




def _normalize_windows_source(path: str) -> str:
    r"""Convert a Windows drive root such as F:\ into a raw volume path like \\.\F:."""
    if platform.system() != "Windows":
        return path

    p = str(path).strip().strip('"')

    # Already a raw device path, for example \\.\PhysicalDrive1 or \\.\F:
    if p.startswith("\\\\.\\"):
        return p

    # Drive root or drive letter, for example F:\, F:/, or F:
    if re.fullmatch(r"[A-Za-z]:[\\/]?", p):
        return "\\\\.\\" + p[:2]

    return p

# ── NTFS name-recovery helpers ──────────────────────────────

def _read_attr(attr, max_size: int = 4096) -> bytes:
    try:
        size = min(int(getattr(attr.info, "size", 0) or 0), max_size)
        return attr.read_random(0, size) if size > 0 else b""
    except Exception:
        return b""


def _parse_fname_attr(data: bytes) -> str:
    try:
        if len(data) < 66:
            return ""
        n = data[64]
        if n <= 0:
            return ""
        s = data[66:66 + n * 2].decode("utf-16le", errors="ignore").strip("\x00").strip()
        return s if s and s not in (".", "..") else ""
    except Exception:
        return ""


def _parse_mft_names(record: bytes) -> list[str]:
    names: list[str] = []
    try:
        if len(record) < 64 or record[:4] != b"FILE":
            return names
        off = int.from_bytes(record[20:22], "little")
        while off + 16 <= len(record):
            atype = int.from_bytes(record[off:off+4], "little")
            if atype == 0xFFFFFFFF:
                break
            alen = int.from_bytes(record[off+4:off+8], "little")
            if alen <= 0 or off + alen > len(record):
                break
            if atype == 0x30 and record[off+8] == 0:
                vlen = int.from_bytes(record[off+16:off+20], "little")
                voff = int.from_bytes(record[off+20:off+22], "little")
                vs, ve = off + voff, off + voff + vlen
                if vs < len(record) and ve <= len(record):
                    n = _parse_fname_attr(record[vs:ve])
                    if n and n not in names:
                        names.append(n)
            off += alen
    except Exception:
        pass
    return names


def _best_ntfs_name(tsk_file, inode: int, fs_info, fallback: str) -> str:
    # Try pytsk3 attributes first
    if pytsk3:
        try:
            fname_type = int(getattr(pytsk3, "TSK_FS_ATTR_TYPE_NTFS_FNAME", 48))
            names = []
            for attr in tsk_file:
                try:
                    if int(getattr(attr.info, "type", 0) or 0) == fname_type:
                        n = _parse_fname_attr(_read_attr(attr))
                        if n and n not in names:
                            names.append(n)
                except Exception:
                    continue
            user = [n for n in names if not n.upper().startswith("$") and not ("~" in n and len(n) <= 12)]
            if user:
                return max(user, key=len)
            if names:
                return max(names, key=len)
        except Exception:
            pass

    # Raw MFT fallback
    try:
        try:
            mft = fs_info.open_meta(inode=0)
        except Exception:
            mft = fs_info.open(path="/$MFT")
        raw = mft.read_random(inode * 1024, 1024)
        raw_names = _parse_mft_names(raw)
        user = [n for n in raw_names if not n.upper().startswith("$") and not ("~" in n and len(n) <= 12)]
        if user:
            return max(user, key=len)
        if raw_names:
            return max(raw_names, key=len)
    except Exception:
        pass

    return fallback


# ── Main scanner ────────────────────────────────────────────

class UniversalScanner:
    """
    Scan any Windows / USB / SD storage for deleted files.

    source_path can be:
      - A disk image file        (.001, .dd, .img, .raw)
      - A Windows drive letter   (D:\\)
      - A physical device        (\\\\.\\PhysicalDrive1)
      - A Linux/macOS device     (/dev/sdb, /dev/sdb1)
    """

    def __init__(
        self,
        source_path: str | Path,
        output_dir:  str | Path,
        logger,
        progress_callback: ProgressCallback | None = None,
        record_callback:   RecordCallback   | None = None,
    ) -> None:
        if pytsk3 is None:
            raise RuntimeError(
                "pytsk3 is not installed.\n"
                "Run:  pip install pytsk3\n"
                "On Linux also:  sudo apt install libtsk-dev"
            )
        self.display_source_path = str(source_path)
        self.source_path = _normalize_windows_source(str(source_path))
        self.output_dir  = Path(output_dir)
        self.rec_dir     = self.output_dir / "recovered_files"
        self.rec_dir.mkdir(parents=True, exist_ok=True)
        self.logger   = logger
        self._prog_cb = progress_callback
        self._rec_cb  = record_callback
        self.records:  list[dict[str, Any]] = []
        self.fs_type:  str = "Unknown"
        self._counter: int = 1
        self._seen:    set[int] = set()

    def _log(self, msg: str) -> None:
        self.logger.info(msg)
        if self._prog_cb:
            self._prog_cb(msg)

    # ── open filesystem ────────────────────────────────────

    def _open_fs(self):
        self._log(f"Opening source (read-only): {self.source_path}")
        img = pytsk3.Img_Info(self.source_path)

        # Direct open
        try:
            fs = pytsk3.FS_Info(img)
            self._set_fstype(fs)
            self._log(f"Filesystem detected: {self.fs_type}")
            return fs
        except Exception as e:
            self._log(f"Direct open failed ({e}) — trying partition table …")

        # Walk partition table
        try:
            vol = pytsk3.Volume_Info(img)
        except Exception as e:
            raise RuntimeError(f"Cannot open source as filesystem or volume: {e}")

        for part in vol:
            desc = _name(getattr(part, "desc", b""))
            self._log(f"Partition: addr={part.addr} start={part.start} len={part.len} [{desc}]")
            if part.len < 63:
                continue
            try:
                fs = pytsk3.FS_Info(img, offset=part.start * 512)
                self._set_fstype(fs)
                self._log(f"Filesystem at offset {part.start*512}: {self.fs_type}")
                return fs
            except Exception as e:
                self._log(f"  Partition {part.addr} skipped: {e}")

        raise RuntimeError("No readable filesystem found in source.")

    def _set_fstype(self, fs) -> None:
        try:
            ft = int(getattr(fs.info, "ftype", 0) or 0)
            self.fs_type = _filesystem_name_from_type(ft)
        except Exception:
            self.fs_type = "Unknown"

        # Extra NTFS check: if the filesystem has an $MFT file, treat it as NTFS.
        # This fixes cases where pytsk3 reports a numeric type that does not
        # match the old hard-coded table.
        if "NTFS" not in self.fs_type:
            try:
                fs.open(path="/$MFT")
                self.fs_type = "NTFS"
            except Exception:
                pass

    def _is_ntfs_fs(self, fs) -> bool:
        if "NTFS" in self.fs_type.upper():
            return True
        try:
            fs.open(path="/$MFT")
            self.fs_type = "NTFS"
            return True
        except Exception:
            return False

    # ── scan ──────────────────────────────────────────────

    def scan(self) -> list[dict[str, Any]]:
        fs = self._open_fs()

        try:
            root = fs.open_dir(path="/")
            self._log("Directory scan started …")
            self._walk(root, "/", fs)
        except Exception as e:
            self._log(f"Directory walk failed: {e}")

        if self._is_ntfs_fs(fs):
            self._log("NTFS: MFT inode fallback scan ...")
            self._mft_scan(fs)

        self._log(f"Scan complete — {len(self.records)} deleted records found.")
        return self.records

    # ── directory walk ────────────────────────────────────

    def _walk(self, directory, path: str, fs) -> None:
        for entry in directory:
            try:
                if not hasattr(entry, "info") or not entry.info.name or not entry.info.name.name:
                    continue
                n = _name(entry.info.name.name)
                if n in (".", ".."):
                    continue
                meta = entry.info.meta
                if meta is None:
                    continue

                full = f"{path.rstrip('/')}/{n}"
                deleted = self._is_deleted(entry, meta)
                is_file = meta.type == pytsk3.TSK_FS_META_TYPE_REG
                is_dir  = meta.type == pytsk3.TSK_FS_META_TYPE_DIR

                if deleted and is_file:
                    self._handle(entry, full, n, meta)

                if is_dir and not deleted:
                    try:
                        self._walk(entry.as_directory(), full, fs)
                    except Exception as e:
                        self._log(f"Skipped dir {full}: {e}")
            except Exception as e:
                self._log(f"Entry error: {e}")

    def _is_deleted(self, entry, meta) -> bool:
        try:
            if int(entry.info.name.flags) & pytsk3.TSK_FS_NAME_FLAG_UNALLOC:
                return True
        except Exception:
            pass
        try:
            if int(meta.flags) & pytsk3.TSK_FS_META_FLAG_UNALLOC:
                return True
        except Exception:
            pass
        return False

    # ── NTFS MFT inode fallback ───────────────────────────

    def _mft_scan(self, fs) -> None:
        try:
            first = int(getattr(fs.info, "first_inum", 0) or 0)
            last  = int(getattr(fs.info, "last_inum",  0) or 0)
        except Exception as e:
            self._log(f"Cannot read inode range: {e}")
            return
        if last <= 0:
            return
        self._log(f"MFT scan: inodes {first} → {last}")
        for inode in range(first, last + 1):
            try:
                f = fs.open_meta(inode=inode)
                if not f or not f.info or not f.info.meta:
                    continue
                meta = f.info.meta
                addr = int(getattr(meta, "addr", inode) or inode)
                if addr in self._seen:
                    continue
                is_file   = meta.type == pytsk3.TSK_FS_META_TYPE_REG
                is_del    = bool(int(meta.flags) & pytsk3.TSK_FS_META_FLAG_UNALLOC)
                file_size = int(meta.size or 0)
                if is_file and is_del and file_size > 0:
                    fb = f"mft_{inode}.bin"
                    fn = _best_ntfs_name(f, inode, fs, fb)
                    op = f"/MFT_{inode}/{fn}" if fn != fb else f"/MFT_{inode}"
                    self._handle(f, op, fn, meta)
            except Exception:
                continue

    # ── record creation ───────────────────────────────────

    def _handle(self, tsk_file, original_path: str, file_name: str, meta) -> None:
        addr = int(getattr(meta, "addr", 0) or 0)
        if addr and addr in self._seen:
            return
        if addr:
            self._seen.add(addr)

        size = int(meta.size or 0)
        self._log(f"Deleted: {original_path}  ({size} bytes)")

        md5 = sha256 = rec_path = ""
        status = "Not recovered"

        try:
            if size <= 0:
                status = "Skipped (empty)"
            else:
                out = unique_output_path(self.rec_dir, file_name, self._counter)
                self._counter += 1
                if recover_file(tsk_file, out, size):
                    h = calculate_hashes(out)
                    md5, sha256 = h["md5"], h["sha256"]
                    rec_path = str(out)
                    status   = "Recovered"
                    self._log(f"  → {out.name}")
                else:
                    status = "Failed (no data)"
        except Exception as e:
            status = f"Failed: {e}"

        record = {
            "file_name":      file_name,
            "original_path":  original_path,
            "file_size":      size,
            "deleted_status": "Deleted/Unallocated",
            "recovery_status": status,
            "recovered_path": rec_path,
            "md5":   md5,
            "sha256": sha256,
            "created_time":  _ts(getattr(meta, "crtime", None)),
            "modified_time": _ts(getattr(meta, "mtime",  None)),
            "accessed_time": _ts(getattr(meta, "atime",  None)),
            "source_type":   self.fs_type,
            "forensic_note": (
                f"Deleted entry recovered from {self.fs_type} filesystem. "
                "Name from filesystem metadata. Hashes confirm integrity."
            ),
        }
        self.records.append(record)
        if self._rec_cb:
            self._rec_cb(record)
