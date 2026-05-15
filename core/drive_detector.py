"""
Drive / device detector — lists physical drives and removable media.

Works on Windows, Linux, and macOS without needing a disk image.
This is what makes the tool "universal" — plug in a USB or SD card
and it appears here automatically.
"""
from __future__ import annotations
import os
import platform
import subprocess
from dataclasses import dataclass, field


@dataclass
class DriveInfo:
    path: str            # e.g. r"\\.\PhysicalDrive1"  or  "/dev/sdb"
    label: str           # human-readable label
    size_bytes: int
    drive_type: str      # "HDD", "SSD", "USB", "SD Card", "Image File"
    filesystem: str      # "NTFS", "FAT32", "exFAT", "Unknown", …
    removable: bool
    model: str = ""

    @property
    def size_str(self) -> str:
        s = self.size_bytes
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if s < 1024:
                return f"{s:.1f} {unit}"
            s /= 1024
        return f"{s:.1f} PB"

    def __str__(self) -> str:
        rem = "  [REMOVABLE]" if self.removable else ""
        return f"{self.label}  ({self.size_str})  {self.filesystem}{rem}  →  {self.path}"


# ─────────────────────────────────────────────────────────────
# Windows
# ─────────────────────────────────────────────────────────────

def _list_windows() -> list[DriveInfo]:
    drives: list[DriveInfo] = []
    try:
        import ctypes
        import string

        # --- Logical drives (C:, D:, E: …) ---
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore
        for letter in string.ascii_uppercase:
            if not (bitmask & 1):
                bitmask >>= 1
                continue
            bitmask >>= 1
            root = f"{letter}:\\"
            dtype = ctypes.windll.kernel32.GetDriveTypeW(root)  # type: ignore
            # 2=removable 3=fixed 4=network 5=cdrom 6=ramdisk
            if dtype not in (2, 3):
                continue

            removable = dtype == 2
            drive_type = "USB/SD" if removable else "HDD/SSD"

            # Filesystem label
            vol_name = ctypes.create_unicode_buffer(261)
            fs_name  = ctypes.create_unicode_buffer(261)
            serial   = ctypes.c_ulong()
            ctypes.windll.kernel32.GetVolumeInformationW(  # type: ignore
                root, vol_name, 261, ctypes.byref(serial), None, None, fs_name, 261
            )

            # Free/total space
            total = ctypes.c_ulonglong(0)
            ctypes.windll.kernel32.GetDiskFreeSpaceExW(  # type: ignore
                root, None, ctypes.byref(total), None
            )

            label_text = vol_name.value or f"Drive {letter}:"
            fs = fs_name.value or "Unknown"

            drives.append(DriveInfo(
                path       = root,
                label      = f"{label_text} ({letter}:)",
                size_bytes = int(total.value),
                drive_type = drive_type,
                filesystem = fs,
                removable  = removable,
            ))

        # --- Physical drives (for image-based scanning) ---
        for i in range(16):
            phys = f"\\\\.\\PhysicalDrive{i}"
            try:
                import ctypes.wintypes
                GENERIC_READ    = 0x80000000
                FILE_SHARE_READ = 0x00000001
                OPEN_EXISTING   = 3
                h = ctypes.windll.kernel32.CreateFileW(  # type: ignore
                    phys, GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None
                )
                if h == ctypes.c_void_p(-1).value:
                    break
                ctypes.windll.kernel32.CloseHandle(h)  # type: ignore
                drives.append(DriveInfo(
                    path       = phys,
                    label      = f"Physical Drive {i}",
                    size_bytes = 0,
                    drive_type = "Physical",
                    filesystem = "Raw",
                    removable  = False,
                ))
            except Exception:
                break

    except Exception as e:
        drives.append(DriveInfo(
            path="", label=f"[Windows drive detection error: {e}]",
            size_bytes=0, drive_type="Error", filesystem="", removable=False
        ))
    return drives


# ─────────────────────────────────────────────────────────────
# Linux
# ─────────────────────────────────────────────────────────────

def _list_linux() -> list[DriveInfo]:
    drives: list[DriveInfo] = []
    try:
        result = subprocess.run(
            ["lsblk", "-J", "-o", "NAME,SIZE,TYPE,RM,LABEL,FSTYPE,MODEL,MOUNTPOINT"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr)

        import json
        data = json.loads(result.stdout)

        def _parse(dev: dict, parent_path: str = "") -> None:
            name  = dev.get("name", "")
            dtype = dev.get("type", "")
            if dtype not in ("disk", "part", "loop"):
                return

            path = f"/dev/{name}"
            removable = dev.get("rm", "0") in ("1", True, 1)
            size_str  = dev.get("size", "0")
            label     = dev.get("label", "") or name
            fs        = dev.get("fstype", "") or "Unknown"
            model     = dev.get("model", "") or ""
            mount     = dev.get("mountpoint", "") or ""

            # Convert size string like "16G" → bytes
            size_bytes = _parse_size(size_str)

            if removable:
                drive_type = "USB/SD Card"
            elif dtype == "disk":
                drive_type = "HDD/SSD"
            else:
                drive_type = "Partition"

            display = label
            if mount:
                display += f" [{mount}]"
            if model:
                display += f" — {model}"

            drives.append(DriveInfo(
                path=path, label=display, size_bytes=size_bytes,
                drive_type=drive_type, filesystem=fs,
                removable=removable, model=model,
            ))

            for child in dev.get("children", []):
                _parse(child, path)

        for dev in data.get("blockdevices", []):
            _parse(dev)

    except FileNotFoundError:
        # lsblk not available — fallback to /proc/partitions
        try:
            with open("/proc/partitions") as f:
                for line in f.readlines()[2:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        name = parts[3]
                        size_bytes = int(parts[2]) * 1024
                        drives.append(DriveInfo(
                            path=f"/dev/{name}", label=name,
                            size_bytes=size_bytes, drive_type="Disk",
                            filesystem="Unknown", removable=False,
                        ))
        except Exception:
            pass
    except Exception as e:
        drives.append(DriveInfo(
            path="", label=f"[Linux detection error: {e}]",
            size_bytes=0, drive_type="Error", filesystem="", removable=False
        ))
    return drives


def _parse_size(s: str) -> int:
    """Convert '16G', '500M', '2T' etc to bytes."""
    s = s.strip().upper()
    if not s or s == "0":
        return 0
    units = {"B": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
    for suffix, mult in units.items():
        if s.endswith(suffix):
            try:
                return int(float(s[:-1]) * mult)
            except ValueError:
                return 0
    try:
        return int(s)
    except ValueError:
        return 0


# ─────────────────────────────────────────────────────────────
# macOS
# ─────────────────────────────────────────────────────────────

def _list_macos() -> list[DriveInfo]:
    drives: list[DriveInfo] = []
    try:
        result = subprocess.run(
            ["diskutil", "list", "-plist"],
            capture_output=True, timeout=10
        )
        import plistlib
        data = plistlib.loads(result.stdout)
        for disk in data.get("AllDisksAndPartitions", []):
            dev_id   = disk.get("DeviceIdentifier", "")
            path     = f"/dev/{dev_id}"
            size     = disk.get("Size", 0)
            removable = disk.get("RemovableMedia", False)
            content  = disk.get("Content", "Unknown")
            drives.append(DriveInfo(
                path=path, label=dev_id, size_bytes=size,
                drive_type="USB/SD" if removable else "HDD/SSD",
                filesystem=content, removable=removable,
            ))
    except Exception as e:
        drives.append(DriveInfo(
            path="", label=f"[macOS detection error: {e}]",
            size_bytes=0, drive_type="Error", filesystem="", removable=False
        ))
    return drives


# ─────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────

def list_drives() -> list[DriveInfo]:
    """Return all detectable physical drives and partitions on this machine."""
    system = platform.system()
    if system == "Windows":
        return _list_windows()
    elif system == "Linux":
        return _list_linux()
    elif system == "Darwin":
        return _list_macos()
    return []


def add_image_file(path: str) -> DriveInfo:
    """Wrap a manually selected disk image as a DriveInfo entry."""
    import os
    size = 0
    try:
        size = os.path.getsize(path)
    except Exception:
        pass
    ext = os.path.splitext(path)[1].lower()
    return DriveInfo(
        path=path,
        label=os.path.basename(path),
        size_bytes=size,
        drive_type="Image File",
        filesystem="Unknown",
        removable=False,
    )
