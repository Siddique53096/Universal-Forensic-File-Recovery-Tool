# Universal Forensic Recovery Tool v9
## Complete Step-by-Step Implementation Guide

---

## PART 1 — WHAT YOU NEED (Prerequisites)

### Software to install first:

1. **Python 3.10 or newer**
   - Download: https://python.org/downloads
   - During install: ✅ CHECK "Add Python to PATH"
   - To verify: open Command Prompt and type:  python --version

2. **Git** (to manage your project)
   - Download: https://git-scm.com/downloads

3. **VS Code** (recommended code editor)
   - Download: https://code.visualstudio.com
   - Install the "Python" extension inside VS Code

4. **FTK Imager** (to create disk images for testing)
   - Download: https://www.exterro.com/ftk-imager (free)

5. **Android SDK Platform Tools** (for Android recovery)
   - Download: https://developer.android.com/tools/releases/platform-tools
   - Extract the zip, add the folder to your PATH

---

## PART 2 — PROJECT SETUP (Step by Step)

### Step 1 — Create your project folder

Open Command Prompt (Windows) or Terminal (Linux/Mac):

```
mkdir UniversalRecovery
cd UniversalRecovery
```

### Step 2 — Create the folder structure

Run these commands one by one:

```
mkdir core
mkdir gui
mkdir output
mkdir output\recovered_files
mkdir output\reports
mkdir output\logs
```

On Linux/Mac use forward slashes:
```
mkdir -p core gui output/recovered_files output/reports output/logs
```

### Step 3 — Create a virtual environment (recommended)

```
python -m venv venv
```

Activate it:
- Windows:   venv\Scripts\activate
- Linux/Mac: source venv/bin/activate

You should see (venv) at the start of your terminal prompt.

### Step 4 — Install dependencies

```
pip install pytsk3
pip install adb-shell[usb]
```

On Linux, also run:
```
sudo apt install libtsk-dev
pip install pytsk3
```

### Step 5 — Copy the project files

Place each file from the ZIP exactly here:

```
UniversalRecovery/
│
├── main.py                          ← copy here
├── requirements.txt                 ← copy here
│
├── core/
│   ├── __init__.py                  ← copy here
│   ├── scanner.py                   ← copy here  (Windows/USB/SD scanning)
│   ├── android_scanner.py           ← copy here  (Android ADB)
│   ├── drive_detector.py            ← copy here  (auto-detects drives)
│   ├── recovery.py                  ← copy here  (file writing)
│   ├── hashing.py                   ← copy here  (MD5/SHA-256)
│   ├── report_generator.py          ← copy here  (HTML/JSON reports)
│   └── logger.py                    ← copy here  (audit trail)
│
└── gui/
    ├── __init__.py                  ← copy here
    └── app_gui.py                   ← copy here  (the interface)
```

### Step 6 — Run the tool

```
python main.py
```

The GUI window should open. 

---

## PART 3 — HOW TO USE EACH FEATURE

### Feature A: Recover from a USB Drive or SD Card

1. Plug in your USB drive or SD card
2. Run the tool: python main.py
3. Click "Windows / USB" in the left sidebar
4. Click "🔄 Refresh Drives"
5. Your USB drive will appear in the list (look for [REMOVABLE])
6. Click on it to select it
7. Choose an output folder (where recovered files go)
8. Click "▶ Start Recovery"
9. Wait for the scan to finish
10. Click "Results" tab to see recovered files

### Feature B: Recover from a Disk Image (FTK Imager)

Create the image first:
1. Open FTK Imager
2. File → Create Disk Image
3. Source: Physical Drive → select your drive
4. Image type: Raw (dd)  ← must be this type
5. Save — you get a .001 file

Then in the tool:
1. Click "Windows / USB" tab
2. Click "📂 Load Image File"
3. Select your .001 file
4. Click Start Recovery

### Feature C: Recover from Android (Non-Rooted)

On the Android phone:
1. Settings → About Phone
2. Tap "Build Number" exactly 7 times
3. Go back → Developer Options → Enable USB Debugging

On PC:
1. Connect USB cable to phone
2. On phone: tap "Allow" in the USB Debugging dialog
3. In the tool: click "📱 Android" tab
4. Click "🔌 Check ADB Connection" — should show your device
5. Click "▶ Start Android Recovery"
6. Files from /sdcard will be pulled to your output folder

### Feature D: Recover from Android (Rooted — gets deleted files)

Same as Feature C, plus:
1. Check the "Rooted device" checkbox
2. Click Start Android Recovery
3. The tool scans the raw userdata partition
4. Carved files (deleted photos, videos, databases) appear in results

---

## PART 4 — UNDERSTANDING THE CODE (For Your DF Subject)

### How the filesystem scanner works:

```
scanner.py
│
├── UniversalScanner._open_fs()
│   ├── pytsk3.Img_Info(path)         ← opens any source (drive or image)
│   ├── pytsk3.FS_Info(img)           ← auto-detects NTFS/FAT/exFAT
│   └── pytsk3.Volume_Info(img)       ← walks partition table if needed
│
├── UniversalScanner._walk()
│   ├── For each directory entry:
│   │   ├── Check TSK_FS_NAME_FLAG_UNALLOC  ← directory says "deleted"
│   │   └── Check TSK_FS_META_FLAG_UNALLOC  ← metadata says "unallocated"
│   └── If both deleted + regular file → recover it
│
└── UniversalScanner._mft_scan()  [NTFS only]
    ├── Iterate every inode: first_inum → last_inum
    └── Catch deleted files missed by directory walk
```

### How file recovery works:

```
recovery.py
│
└── recover_file(tsk_file, output_path, size)
    ├── tsk_file.read_random(offset, length)  ← reads raw file bytes
    ├── Writes bytes to output_path
    └── Returns True if file written successfully
```

### How Android carving works:

```
android_scanner.py
│
└── _carve(raw_partition_bytes)
    ├── Read partition in 4MB chunks
    ├── For each position, compare bytes to FILE_SIGS dictionary
    │   JPEG: FF D8 FF
    │   PNG:  89 50 4E 47
    │   PDF:  25 50 44 46
    │   etc.
    ├── When signature found → extract until next signature
    └── Save carved file + compute hash
```

### What pytsk3 is:

pytsk3 = Python bindings for The Sleuth Kit (TSK)
The Sleuth Kit is a C library created by Brian Carrier for forensic analysis.
It understands NTFS, FAT, exFAT, ext, and many other filesystems.

pytsk3 wraps it so Python can use it:
- pytsk3.Img_Info  → opens a disk image or device
- pytsk3.FS_Info   → opens a filesystem inside the image
- pytsk3.Volume_Info → reads the partition table
- Treeview + directory walking → finds deleted entries

---

## PART 5 — TESTING THE TOOL

### Create a test image (no real drive needed):

On Windows (run as Administrator):
```
# Create a 50MB blank image
fsutil file createnew test.img 52428800

# Format it as FAT32 (using diskpart - careful!)
# Or use FTK Imager to image a small USB
```

On Linux:
```
# Create a 50MB FAT32 image
dd if=/dev/zero of=test.img bs=1M count=50
mkfs.vfat test.img

# Mount it, add some files, delete them, unmount
sudo mount -o loop test.img /mnt/test
sudo cp /etc/hosts /mnt/test/testfile.txt
sudo umount /mnt/test

# Now scan it with the tool
python main.py
# → Load test.img → Start Recovery → see testfile.txt recovered
```

---

## PART 6 — COMMON ERRORS AND FIXES

| Error | Cause | Fix |
|-------|-------|-----|
| ModuleNotFoundError: pytsk3 | Not installed | pip install pytsk3 |
| No drives detected | No admin rights | Run as Administrator |
| No readable filesystem | Wrong file type | Use .001 or .dd, not .ad1 |
| adb not found | Not in PATH | Add platform-tools folder to PATH |
| Permission denied (Linux) | No sudo | sudo python main.py |
| ImportError on GUI | Old Python | Upgrade to Python 3.10+ |

---

## PART 7 — FOR YOUR DF ASSIGNMENT / REPORT

### Key terms to use:

- **File carving**: Recovering files from raw storage by scanning for known magic bytes (file signatures) without relying on filesystem metadata
- **MFT (Master File Table)**: NTFS data structure that tracks every file; deleted entries marked with UNALLOC flag
- **FAT Directory Entry**: 32-byte structure; first byte set to 0xE5 when file is deleted
- **Forensic integrity**: Ensuring recovered files are bit-identical to originals; proven using MD5/SHA-256 hashes
- **Chain of custody**: Documentation (audit log + hashes) proving evidence was not tampered with
- **Read-only acquisition**: The golden rule of forensics — never write to the evidence source
- **ADB (Android Debug Bridge)**: Protocol that lets a PC communicate with an Android device for file access and debugging
- **Unallocated space**: Disk area marked as free but still containing recoverable file data

### What data each source type can recover:

| Source | Data Types | Method |
|--------|-----------|--------|
| NTFS drive | All file types — docs, photos, videos, emails | MFT unallocated entry scan |
| FAT32 USB | Photos, documents, any file ≤4GB | Directory 0xE5 marker scan |
| exFAT USB | Same as FAT32 but supports large files | exFAT directory entry scan |
| Android /sdcard | Pictures, videos, screenshots, screen recordings | ADB pull |
| Android userdata (rooted) | Deleted photos, SQLite DBs (messages), docs | Raw partition carving |

---

## PART 8 — ADMIN / PERMISSION NOTES

### Windows:
- To scan physical drives (\\.\PhysicalDrive0): **Run as Administrator**
- Right-click Command Prompt → Run as Administrator
- Then: python main.py

### Linux:
- To access /dev/sda, /dev/sdb: need sudo or add user to 'disk' group
- sudo python main.py
- OR: sudo usermod -aG disk $USER (then logout/login)

### Android:
- Must enable Developer Options + USB Debugging
- Root required for partition-level carving (apps like Magisk provide root)

---

Good luck with your Digital Forensics subject! 🔍
