# Universal Forensic File Recovery Tool

Universal Forensic File Recovery Tool is a student digital forensics project. The tool provides a graphical interface for recovering files from USB drives, SD cards, disk images, and Android devices through ADB.

## Features

- GUI-based forensic recovery interface
- USB and SD card recovery
- Disk image recovery
- FAT32, exFAT, and NTFS support
- Android ADB-based data acquisition
- Selective Android recovery for pictures, videos, screenshots, and screen recordings
- Structured output folders
- MD5 and SHA-256 hash generation
- CSV and JSON report generation
- Audit logging

## Requirements

- Python 3.12
- Git
- Android Platform Tools for Android recovery
- Administrator permission for raw drive access on Windows

## Installation and Running

`cmd
py -3.12 -m venv .venv312
.\.venv312\Scripts\activate
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
python main.py
Project Type

This project is developed for academic and digital forensics learning purposes.
