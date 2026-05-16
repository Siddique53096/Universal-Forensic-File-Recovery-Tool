"""
Universal Forensic Recovery Tool — GUI v9
A clean, professional dark-theme interface with:
  • Home/Dashboard tab
  • Windows / USB / SD Card tab  (live drive detection + image files)
  • Android tab  (ADB)
  • Results tab  (unified table)
  • Guide tab    (built-in help)
"""
from __future__ import annotations

import os
import platform
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from core.logger import setup_audit_logger
from core.drive_detector import list_drives, add_image_file, DriveInfo
from core.report_generator import generate_reports
from core.scanner import UniversalScanner
from core.android_scanner import AndroidScanner


# ─────────────────────────────────────────────────────────────
# Color palette
# ─────────────────────────────────────────────────────────────
P = {
    "bg":       "#0A1628",
    "panel":    "#0F1F35",
    "card":     "#162338",
    "card2":    "#1A2B42",
    "border":   "#1E3050",
    "text":     "#E2EAF4",
    "muted":    "#5A7A99",
    "dim":      "#3A5570",
    "accent":   "#00D4FF",
    "accent2":  "#0099CC",
    "green":    "#00E676",
    "green_bg": "#002810",
    "red":      "#FF4466",
    "red_bg":   "#2A0010",
    "yellow":   "#FFD600",
    "yellow_bg":"#2A2000",
    "android":  "#3DDC84",
    "windows":  "#00ADEF",
    "orange":   "#FF8C00",
    "purple":   "#9B59B6",
}

def _size(b) -> str:
    try:
        n = int(b)
    except Exception:
        return str(b)
    for u in ("B","KB","MB","GB","TB"):
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"

def _open(path) -> None:
    p = str(path)
    try:
        if os.name == "nt":
            os.startfile(p)
        else:
            os.system(f'xdg-open "{p}"')
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────
# Main GUI class
# ─────────────────────────────────────────────────────────────
class UniversalRecoveryGUI:
    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title("Universal Forensic File Recovery Tool  v9")
        self.root.geometry("1440x860")
        self.root.minsize(1100, 700)
        self.root.configure(bg=P["bg"])
        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

        # State
        self.all_records:   list[dict[str, Any]] = []
        self.win_records:   list[dict[str, Any]] = []
        self.adb_records:   list[dict[str, Any]] = []
        self.report_paths:  dict = {}
        self.log_file:      str  = ""
        self.logger         = None
        self.drives:        list[DriveInfo] = []
        self.selected_drive: DriveInfo | None = None
        self.active_adb_scanner = None
        self._adb_stop_requested = False
        self._adb_running = False

        # Tkinter variables
        self.win_output   = tk.StringVar(value=str(Path.cwd() / "output"))
        self.win_status   = tk.StringVar(value="Select a drive or image, then click Recover.")
        self.adb_output   = tk.StringVar(value=str(Path.cwd() / "output" / "android"))
        self.adb_status   = tk.StringVar(value="Connect phone via USB, then click Recover.")
        self.adb_rooted   = tk.BooleanVar(value=False)
        self.adb_serial   = tk.StringVar()
        self.adb_mode     = tk.StringVar(value="complete")
        self.adb_cat_pictures = tk.BooleanVar(value=True)
        self.adb_cat_videos = tk.BooleanVar(value=True)
        self.adb_cat_screenshots = tk.BooleanVar(value=True)
        self.adb_cat_screen_recordings = tk.BooleanVar(value=True)
        self.filter_var   = tk.StringVar()
        self.filter_var.trace_add("write", self._apply_filter)

        self._build_style()
        self._build_ui()

    # ═══════════════════════ STYLE ════════════════════════════

    def _build_style(self) -> None:
        s = ttk.Style(self.root)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass

        def cfg(n, **kw):
            s.configure(n, **kw)

        cfg("TFrame",           background=P["bg"])
        cfg("Card.TFrame",      background=P["card"])
        cfg("TLabel",           background=P["bg"],    foreground=P["text"],  font=("Segoe UI", 9))
        cfg("Card.TLabel",      background=P["card"],  foreground=P["text"],  font=("Segoe UI", 9))
        cfg("Muted.TLabel",     background=P["card"],  foreground=P["muted"], font=("Segoe UI", 8))
        cfg("Big.TLabel",       background=P["card"],  foreground=P["accent"],font=("Consolas", 22, "bold"))
        cfg("Title.TLabel",     background=P["card"],  foreground=P["text"],  font=("Segoe UI", 11, "bold"))

        cfg("TNotebook",        background=P["panel"], borderwidth=0)
        cfg("TNotebook.Tab",    background=P["panel"], foreground=P["muted"],
            font=("Segoe UI", 9, "bold"), padding=(16, 9))
        s.map("TNotebook.Tab",
              background=[("selected", P["card"])],
              foreground=[("selected", P["accent"])])

        cfg("TEntry",           fieldbackground=P["card2"], foreground=P["text"],
            insertcolor=P["accent"], font=("Consolas", 9), padding=7)

        # Buttons
        for name, bg, fg, abg in [
            ("Blue.TButton",    P["accent"],   "#000",   P["accent2"]),
            ("Green.TButton",   P["green"],    "#000",   "#00B050"),
            ("Android.TButton", P["android"],  "#000",   "#2BAE63"),
            ("Orange.TButton",  P["orange"],   "#000",   "#CC7000"),
            ("Ghost.TButton",   P["panel"],    P["text"], P["border"]),
            ("Red.TButton",     P["red"],      "#fff",   "#CC0033"),
        ]:
            cfg(name, background=bg, foreground=fg,
                font=("Segoe UI", 9, "bold"), padding=(12, 7))
            s.map(name, background=[("active", abg), ("disabled", P["dim"])])

        cfg("Treeview",
            background=P["card"], fieldbackground=P["card"],
            foreground=P["text"], rowheight=26,
            font=("Consolas", 8), borderwidth=0)
        cfg("Treeview.Heading",
            background=P["panel"], foreground=P["muted"],
            font=("Segoe UI", 8, "bold"), padding=5)
        s.map("Treeview",
              background=[("selected", P["border"])],
              foreground=[("selected", P["accent"])])

        cfg("Horizontal.TProgressbar",
            troughcolor=P["card"], background=P["accent"],
            darkcolor=P["accent"], lightcolor=P["accent"], borderwidth=0)
        cfg("TSeparator", background=P["border"])

    # ═══════════════════════ LAYOUT ═══════════════════════════

    def _build_ui(self) -> None:
        self._build_sidebar()
        self._build_main()

    def _build_sidebar(self) -> None:
        sb = tk.Frame(self.root, bg=P["panel"], width=220)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        # Logo
        logo = tk.Frame(sb, bg=P["panel"], pady=20)
        logo.pack(fill="x")
        tk.Label(logo, text="🔍", bg=P["panel"], fg=P["accent"],
                 font=("Segoe UI", 28)).pack()
        tk.Label(logo, text="FORENSIC", bg=P["panel"], fg=P["accent"],
                 font=("Consolas", 11, "bold")).pack()
        tk.Label(logo, text="RECOVERY TOOL", bg=P["panel"], fg=P["muted"],
                 font=("Consolas", 8)).pack()
        tk.Label(logo, text="v9  Universal Edition", bg=P["panel"], fg=P["dim"],
                 font=("Segoe UI", 7)).pack(pady=(4, 0))

        tk.Frame(sb, bg=P["border"], height=1).pack(fill="x", padx=16, pady=8)

        # Nav buttons
        self.nav_frame = tk.Frame(sb, bg=P["panel"])
        self.nav_frame.pack(fill="x", pady=4)

        self._nav_btns: dict[str, tk.Label] = {}
        nav_items = [
            ("🏠", "Dashboard",   self._show_dashboard),
            ("🖥", "Windows/USB", self._show_windows),
            ("📱", "Android",     self._show_android),
            ("📋", "Results",     self._show_results),
            ("📖", "Guide",       self._show_guide),
        ]
        for icon, label, cmd in nav_items:
            self._add_nav(icon, label, cmd)

        # Stats in sidebar
        tk.Frame(sb, bg=P["border"], height=1).pack(fill="x", padx=16, pady=12)
        stats_lbl = tk.Label(sb, text="SESSION STATS", bg=P["panel"], fg=P["dim"],
                             font=("Consolas", 7, "bold"))
        stats_lbl.pack(anchor="w", padx=18, pady=(0, 6))

        self.sb_total     = self._sidebar_stat(sb, "0", "Files Found")
        self.sb_recovered = self._sidebar_stat(sb, "0", "Recovered")
        self.sb_hashed    = self._sidebar_stat(sb, "0", "Hashes")

        tk.Frame(sb, bg=P["border"], height=1).pack(fill="x", padx=16, pady=12)

        # Exit button
        tk.Button(sb, text="✕  Exit", bg=P["panel"], fg=P["red"],
                  font=("Segoe UI", 9), bd=0, activebackground=P["red_bg"],
                  activeforeground=P["red"], cursor="hand2",
                  command=self.root.destroy).pack(side="bottom", pady=16)

    def _add_nav(self, icon: str, label: str, cmd) -> None:
        f = tk.Frame(self.nav_frame, bg=P["panel"], cursor="hand2")
        f.pack(fill="x")
        inner = tk.Frame(f, bg=P["panel"], pady=10, padx=18)
        inner.pack(fill="x")

        ico = tk.Label(inner, text=icon, bg=P["panel"], fg=P["accent"],
                       font=("Segoe UI", 11), width=2)
        ico.pack(side="left")
        lbl = tk.Label(inner, text=label, bg=P["panel"], fg=P["text"],
                       font=("Segoe UI", 9, "bold"), anchor="w")
        lbl.pack(side="left", padx=8)

        def on_enter(e, widgets=(f, inner, ico, lbl)):
            for w in widgets:
                w.configure(bg=P["card2"])
        def on_leave(e, widgets=(f, inner, ico, lbl)):
            for w in widgets:
                w.configure(bg=P["panel"])
        def on_click(e):
            cmd()

        for w in (f, inner, ico, lbl):
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)
            w.bind("<Button-1>", on_click)

        self._nav_btns[label] = lbl

    def _sidebar_stat(self, parent, val: str, label: str) -> tk.StringVar:
        f = tk.Frame(parent, bg=P["panel"])
        f.pack(fill="x", padx=18, pady=2)
        var = tk.StringVar(value=val)
        tk.Label(f, textvariable=var, bg=P["panel"], fg=P["green"],
                 font=("Consolas", 14, "bold"), width=5, anchor="w").pack(side="left")
        tk.Label(f, text=label, bg=P["panel"], fg=P["muted"],
                 font=("Segoe UI", 8), anchor="w").pack(side="left")
        return var

    def _build_main(self) -> None:
        self.main = tk.Frame(self.root, bg=P["bg"])
        self.main.pack(side="left", fill="both", expand=True)
        self.main.rowconfigure(0, weight=1)
        self.main.columnconfigure(0, weight=1)

        # All pages in a dict
        self.pages: dict[str, tk.Frame] = {}
        for name in ("dashboard", "windows", "android", "results", "guide"):
            f = tk.Frame(self.main, bg=P["bg"])
            f.grid(row=0, column=0, sticky="nsew")
            self.pages[name] = f

        self._build_dashboard()
        self._build_windows_page()
        self._build_android_page()
        self._build_results_page()
        self._build_guide_page()

        self._show_dashboard()

    def _show(self, name: str) -> None:
        self.pages[name].tkraise()

    def _show_dashboard(self): self._show("dashboard")
    def _show_windows(self):   self._show("windows");   self._refresh_drives()
    def _show_android(self):   self._show("android")
    def _show_results(self):   self._show("results")
    def _show_guide(self):     self._show("guide")

    # ═══════════════════ DASHBOARD PAGE ═══════════════════════

    def _build_dashboard(self) -> None:
        p = self.pages["dashboard"]
        p.columnconfigure(0, weight=1)
        p.columnconfigure(1, weight=1)
        p.columnconfigure(2, weight=1)

        # Header
        hdr = tk.Frame(p, bg=P["bg"], pady=28)
        hdr.grid(row=0, column=0, columnspan=3, sticky="ew", padx=30)
        tk.Label(hdr, text="Universal Forensic File Recovery",
                 bg=P["bg"], fg=P["text"], font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(hdr, text="Recover deleted files from Windows drives, USB sticks, SD cards, and Android phones.",
                 bg=P["bg"], fg=P["muted"], font=("Segoe UI", 10)).pack(anchor="w", pady=(4, 0))

        # 3 quick-start cards
        cards = [
            ("🖥", "Windows / USB / SD",
             "Scan NTFS, FAT32, FAT16, FAT12, and exFAT drives.\nWorks on disk images and live drives.",
             P["windows"], self._show_windows),
            ("📱", "Android Phone",
             "Recover files from Android via ADB.\nSupports rooted partition carving.",
             P["android"], self._show_android),
            ("📋", "View Results",
             "Browse all recovered files.\nOpen, hash-verify, or export reports.",
             P["green"], self._show_results),
        ]
        for col, (icon, title, desc, color, cmd) in enumerate(cards):
            self._dash_card(p, icon, title, desc, color, cmd, row=1, col=col)

        # Stats row
        stats_frame = tk.Frame(p, bg=P["bg"])
        stats_frame.grid(row=2, column=0, columnspan=3, sticky="ew", padx=30, pady=20)
        for i in range(4):
            stats_frame.columnconfigure(i, weight=1)

        self.dash_total     = self._stat_card(stats_frame, "0",     "Total Deleted Found",  P["accent"],  0)
        self.dash_recovered = self._stat_card(stats_frame, "0",     "Successfully Recovered", P["green"], 1)
        self.dash_hashed    = self._stat_card(stats_frame, "0",     "Hashes Verified",      P["yellow"],  2)
        self.dash_sources   = self._stat_card(stats_frame, "—",     "Last Source Type",     P["orange"],  3)

        # Supported types info
        info = tk.Frame(p, bg=P["card"], pady=14, padx=20)
        info.grid(row=3, column=0, columnspan=3, sticky="ew", padx=30, pady=(0, 20))
        tk.Label(info, text="Supported Filesystems & Devices",
                 bg=P["card"], fg=P["text"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
        supported = [
            ("NTFS",    "Windows XP / Vista / 7 / 8 / 8.1 / 10 / 11",         P["windows"]),
            ("FAT32",   "USB drives ≤32 GB, SD cards, Windows 95 OSR2 / 98 / ME / XP", P["windows"]),
            ("FAT16",   "Older USB, CompactFlash, Windows 95 / 98 / ME",        P["windows"]),
            ("FAT12",   "Floppy disks, DOS systems",                             P["windows"]),
            ("exFAT",   "Modern USB drives and SD cards >32 GB",                P["accent"]),
            ("Android", "Internal storage via ADB — rooted partition carving",  P["android"]),
        ]
        row_f = tk.Frame(info, bg=P["card"])
        row_f.pack(fill="x", pady=(8, 0))
        for i, (fs, desc, color) in enumerate(supported):
            col_f = tk.Frame(row_f, bg=P["card2"], padx=10, pady=8)
            col_f.grid(row=i//3, column=i%3, sticky="ew", padx=4, pady=2)
            row_f.columnconfigure(i%3, weight=1)
            tk.Label(col_f, text=fs, bg=P["card2"], fg=color,
                     font=("Consolas", 9, "bold")).pack(anchor="w")
            tk.Label(col_f, text=desc, bg=P["card2"], fg=P["muted"],
                     font=("Segoe UI", 8), wraplength=250).pack(anchor="w")

    def _dash_card(self, parent, icon, title, desc, color, cmd, row, col) -> None:
        outer = tk.Frame(parent, bg=P["border"], cursor="hand2")
        outer.grid(row=row, column=col, sticky="nsew", padx=(30 if col==0 else 8, 8 if col<2 else 30), pady=6)
        inner = tk.Frame(outer, bg=P["card"], padx=20, pady=18)
        inner.pack(fill="both", expand=True, padx=1, pady=1)

        tk.Label(inner, text=icon, bg=P["card"], fg=color, font=("Segoe UI", 26)).pack(anchor="w")
        tk.Label(inner, text=title, bg=P["card"], fg=P["text"],
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(6, 2))
        tk.Label(inner, text=desc, bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 8), justify="left", wraplength=280).pack(anchor="w")

        btn = tk.Label(inner, text=f"Open →", bg=color, fg="#000",
                       font=("Segoe UI", 8, "bold"), padx=10, pady=5, cursor="hand2")
        btn.pack(anchor="w", pady=(12, 0))

        def go(e): cmd()
        for w in (outer, inner, btn):
            w.bind("<Button-1>", go)

    def _stat_card(self, parent, val, label, color, col) -> tk.StringVar:
        outer = tk.Frame(parent, bg=P["border"])
        outer.grid(row=0, column=col, sticky="ew", padx=(0 if col==0 else 6, 6))
        inner = tk.Frame(outer, bg=P["card"], padx=16, pady=12)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        var = tk.StringVar(value=val)
        tk.Label(inner, textvariable=var, bg=P["card"], fg=color,
                 font=("Consolas", 22, "bold")).pack(anchor="w")
        tk.Label(inner, text=label, bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 8)).pack(anchor="w")
        return var

    # ═══════════════════ WINDOWS PAGE ═════════════════════════

    def _build_windows_page(self) -> None:
        p = self.pages["windows"]
        p.columnconfigure(0, weight=1)
        p.rowconfigure(2, weight=1)

        # Header
        self._page_header(p, "🖥  Windows / USB / SD Card Recovery",
                          "Scans NTFS, FAT12, FAT16, FAT32, and exFAT — live drives and disk images.",
                          P["windows"], row=0)

        # Controls card
        ctrl = self._card(p, row=1, padx=20, pady=(0, 8))
        ctrl.columnconfigure(1, weight=1)

        # Drive selector
        tk.Label(ctrl, text="SOURCE", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=0, column=0, columnspan=4,
                                                     sticky="w", pady=(0, 6))

        self.drive_list = tk.Listbox(
            ctrl, bg=P["card2"], fg=P["text"],
            selectbackground=P["border"], selectforeground=P["accent"],
            font=("Consolas", 8), height=5, relief="flat",
            highlightthickness=1, highlightcolor=P["border"],
            activestyle="none",
        )
        self.drive_list.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(0, 4))
        self.drive_list.bind("<<ListboxSelect>>", self._on_drive_select)

        btn_row = tk.Frame(ctrl, bg=P["card"])
        btn_row.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(0, 10))
        ttk.Button(btn_row, text="🔄 Refresh Drives", style="Ghost.TButton",
                   command=self._refresh_drives).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text="📂 Load Image File (.001 / .dd / .img / .raw)",
                   style="Ghost.TButton",
                   command=self._win_load_image).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text="▶  Start Recovery", style="Blue.TButton",
                   command=self._win_start).pack(side="right")

        # Selected drive info
        self.drive_info_var = tk.StringVar(value="No drive selected.")
        tk.Label(ctrl, textvariable=self.drive_info_var,
                 bg=P["card"], fg=P["muted"], font=("Consolas", 8),
                 anchor="w").grid(row=3, column=0, columnspan=3, sticky="ew")

        # Output folder
        tk.Label(ctrl, text="OUTPUT FOLDER", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=4, column=0, columnspan=3,
                                                      sticky="w", pady=(10, 4))
        ttk.Entry(ctrl, textvariable=self.win_output).grid(
            row=5, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Button(ctrl, text="Browse", style="Ghost.TButton",
                   command=self._win_select_output).grid(row=5, column=2, sticky="ew",
                                                         padx=(6, 0))

        # Metrics
        mf = tk.Frame(p, bg=P["bg"])
        mf.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 6))
        for i in range(5):
            mf.columnconfigure(i, weight=1)
        self.win_m_total  = self._mini_stat(mf, "0", "Deleted Found",  P["accent"], 0)
        self.win_m_rec    = self._mini_stat(mf, "0", "Recovered",      P["green"],  1)
        self.win_m_hash   = self._mini_stat(mf, "0", "Hashed",         P["yellow"], 2)
        self.win_m_fs     = self._mini_stat(mf, "—", "FS Type",        P["orange"], 3)
        self.win_m_status = self._mini_stat(mf, "Ready", "Status",     P["text"],   4)

        # Body — log + table
        body = tk.Frame(p, bg=P["bg"])
        body.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 8))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        p.rowconfigure(3, weight=1)

        self.win_tree = self._results_tree(body, col=0)
        self._build_detail_panel(body, "win", col=1)

        # Status bar
        self._statusbar(p, self.win_status, row=4)

    def _refresh_drives(self) -> None:
        self.drives = list_drives()
        self.drive_list.delete(0, "end")
        if not self.drives:
            self.drive_list.insert("end", "  No drives detected.")
            return
        for d in self.drives:
            icon = "💾" if d.removable else ("🖥" if d.drive_type == "Physical" else "💽")
            tag  = f"  {icon}  {d.label}  ·  {d.size_str}  ·  {d.filesystem}"
            self.drive_list.insert("end", tag)

    def _on_drive_select(self, _event=None) -> None:
        sel = self.drive_list.curselection()
        if not sel or sel[0] >= len(self.drives):
            return
        self.selected_drive = self.drives[sel[0]]
        d = self.selected_drive
        self.drive_info_var.set(
            f"Path: {d.path}  ·  Type: {d.drive_type}  ·  FS: {d.filesystem}  ·  Size: {d.size_str}"
        )

    def _win_load_image(self) -> None:
        p = filedialog.askopenfilename(
            title="Select Disk Image",
            filetypes=[("Disk Images", "*.001 *.dd *.img *.raw *.E01 *.e01 *.iso"),
                       ("All Files", "*.*")],
        )
        if not p:
            return
        di = add_image_file(p)
        self.drives.append(di)
        icon = "📁"
        self.drive_list.insert("end", f"  {icon}  {di.label}  ·  {di.size_str}  ·  Image File")
        self.drive_list.selection_clear(0, "end")
        self.drive_list.selection_set("end")
        self.selected_drive = di
        self._on_drive_select()

    def _win_select_output(self) -> None:
        p = filedialog.askdirectory(title="Select Output Folder")
        if p:
            self.win_output.set(p)

    def _win_start(self) -> None:
        if not self.selected_drive:
            messagebox.showwarning("No Source", "Select a drive or load a disk image first.")
            return
        src = self.selected_drive.path
        out = Path(self.win_output.get())
        for sub in ("recovered_files", "reports", "logs"):
            (out / sub).mkdir(parents=True, exist_ok=True)

        self._clear_tree(self.win_tree)
        self.win_records.clear()
        self.win_m_status.set("Running…")
        self.win_m_fs.set("…")
        self.win_status.set(f"Scanning {src} …")
        threading.Thread(target=self._win_worker, args=(src, out), daemon=True).start()

    def _win_worker(self, src, out: Path) -> None:
        try:
            self.logger, lf = setup_audit_logger(out)
            self.log_file = str(lf)
            scanner = UniversalScanner(
                source_path=src,
                output_dir=out,
                logger=self.logger,
                progress_callback=lambda m: self.root.after(0, lambda m=m: self.win_status.set(m)),
                record_callback=lambda r: self.root.after(0, lambda r=r: self._add_win_row(r)),
            )
            self.win_records = scanner.scan()
            self.root.after(0, lambda: self.win_m_fs.set(scanner.fs_type))
            self.report_paths = generate_reports(self.win_records, out)
            self.root.after(0, self._win_done)
        except Exception as e:
            self.root.after(0, lambda e=e: [
                messagebox.showerror("Scan Error", str(e)),
                self.win_status.set(f"Error: {e}"),
                self.win_m_status.set("Error"),
            ])

    def _win_done(self) -> None:
        total = len(self.win_records)
        rec   = sum(1 for r in self.win_records if r.get("recovery_status","").startswith("Recovered"))
        hsh   = sum(1 for r in self.win_records if r.get("md5"))
        self.win_m_total.set(str(total))
        self.win_m_rec.set(str(rec))
        self.win_m_hash.set(str(hsh))
        self.win_m_status.set("Done ✓")
        self.win_status.set(f"Complete — {total} deleted found, {rec} recovered.")
        self._update_session(self.win_records)
        self._rebuild_results_tab()
        messagebox.showinfo("Done", f"Found: {total}\nRecovered: {rec}\nHashes: {hsh}")

    def _add_win_row(self, r: dict) -> None:
        self._insert_row(self.win_tree, r)
        self.win_m_total.set(str(len(self.win_tree.get_children())))

    # ═══════════════════ ANDROID PAGE ═════════════════════════

    def _build_android_page(self) -> None:
        p = self.pages["android"]
        p.columnconfigure(0, weight=1)
        p.rowconfigure(3, weight=1)

        self._page_header(
            p,
            "📱  Android File Recovery",
            "ADB acquisition with selectable categories and clean structured output.",
            P["android"],
            row=0,
        )

        ctrl = self._card(p, row=1, padx=20, pady=(0, 8))
        ctrl.columnconfigure(1, weight=1)
        ctrl.columnconfigure(2, weight=0)
        ctrl.columnconfigure(3, weight=0)

        # ADB check and stop
        tk.Label(ctrl, text="STEP 1 — Verify ADB Connection", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=0, column=0, columnspan=4,
                                                     sticky="w", pady=(0, 6))
        ttk.Button(ctrl, text="🔌 Check ADB Connection", style="Ghost.TButton",
                   command=self._adb_check).grid(row=1, column=0, sticky="w", pady=(0, 10))
        ttk.Button(ctrl, text="■ Stop", style="Red.TButton",
                   command=self._adb_stop).grid(row=1, column=3, sticky="e", pady=(0, 10))

        tk.Label(ctrl, text="STEP 2 — Options", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=2, column=0, columnspan=4,
                                                     sticky="w", pady=(4, 4))

        tk.Label(ctrl, text="Output Folder", bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 8)).grid(row=3, column=0, sticky="w")
        ttk.Entry(ctrl, textvariable=self.adb_output).grid(
            row=3, column=1, columnspan=2, sticky="ew", padx=6)
        ttk.Button(ctrl, text="Browse", style="Ghost.TButton",
                   command=self._adb_select_output).grid(row=3, column=3, sticky="ew")

        tk.Label(ctrl, text="Device Serial (optional)", bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 8)).grid(row=4, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(ctrl, textvariable=self.adb_serial).grid(
            row=4, column=1, columnspan=2, sticky="ew", padx=6, pady=(6, 0))

        tk.Label(ctrl, text="STEP 3 — Select Complete Phone Data Types", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=5, column=0, columnspan=4,
                                                     sticky="w", pady=(10, 4))

        checks = tk.Frame(ctrl, bg=P["card"])
        checks.grid(row=6, column=0, columnspan=4, sticky="ew", pady=(0, 8))
        for i in range(4):
            checks.columnconfigure(i, weight=1)
        ttk.Checkbutton(checks, text="Pictures", variable=self.adb_cat_pictures).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(checks, text="Videos", variable=self.adb_cat_videos).grid(row=0, column=1, sticky="w")
        ttk.Checkbutton(checks, text="Screenshots", variable=self.adb_cat_screenshots).grid(row=0, column=2, sticky="w")
        ttk.Checkbutton(checks, text="Screen Recordings", variable=self.adb_cat_screen_recordings).grid(row=0, column=3, sticky="w")

        tk.Label(ctrl, text="STEP 4 — Start Acquisition", bg=P["card"], fg=P["muted"],
                 font=("Consolas", 8, "bold")).grid(row=7, column=0, columnspan=4,
                                                     sticky="w", pady=(6, 4))
        btns = tk.Frame(ctrl, bg=P["card"])
        btns.grid(row=8, column=0, columnspan=4, sticky="ew", pady=(0, 8))
        btns.columnconfigure(0, weight=1)
        ttk.Button(btns, text="▶ Complete Phone Data", style="Android.TButton",
                   command=lambda: self._adb_start("complete")).grid(row=0, column=0, sticky="ew")

        # Info box
        info_txt = (
            "ℹ  Android acquisition:\n"
            "  • Select the data types you need, then click Complete Phone Data.\n"
            "  • Files are copied from accessible Android shared storage using ADB.\n"
            "  • Output is saved in clean category folders such as Pictures, Videos, Screenshots, and Screen Recordings."
        )
        info = tk.Label(ctrl, text=info_txt, bg=P["green_bg"], fg=P["android"],
                        font=("Segoe UI", 8), justify="left", anchor="w", padx=10, pady=8)
        info.grid(row=9, column=0, columnspan=4, sticky="ew", pady=(0, 0))

        # Metrics
        mf = tk.Frame(p, bg=P["bg"])
        mf.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 6))
        for i in range(4):
            mf.columnconfigure(i, weight=1)
        self.adb_m_total  = self._mini_stat(mf, "0", "Files Found",   P["android"], 0)
        self.adb_m_rec    = self._mini_stat(mf, "0", "Pulled", P["green"],   1)
        self.adb_m_hash   = self._mini_stat(mf, "0", "Hashed",        P["yellow"],  2)
        self.adb_m_status = self._mini_stat(mf, "Ready", "Status",    P["text"],    3)

        # Body
        body = tk.Frame(p, bg=P["bg"])
        body.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 8))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self.adb_tree = self._results_tree(body, col=0)
        self._build_detail_panel(body, "adb", col=1)

        self._statusbar(p, self.adb_status, row=4)

    def _adb_select_output(self) -> None:
        p = filedialog.askdirectory(title="Select Output Folder")
        if p:
            self.adb_output.set(p)

    def _adb_check(self) -> None:
        def _check():
            from core.android_scanner import _adb_ok, _run
            if not _adb_ok():
                msg = "ADB not found in PATH.\n\nInstall Android SDK Platform Tools:\nhttps://developer.android.com/tools/releases/platform-tools"
            else:
                rc, out, err = _run("devices")
                msg = out.strip() if rc == 0 else f"ADB error:\n{err}"
            self.root.after(0, lambda: messagebox.showinfo("ADB Connection", msg))
        threading.Thread(target=_check, daemon=True).start()

    def _adb_selected_categories(self) -> list[str]:
        selected: list[str] = []
        if self.adb_cat_pictures.get():
            selected.append("pictures")
        if self.adb_cat_videos.get():
            selected.append("videos")
        if self.adb_cat_screenshots.get():
            selected.append("screenshots")
        if self.adb_cat_screen_recordings.get():
            selected.append("screen_recordings")
        return selected

    def _adb_start(self, mode: str = "complete") -> None:
        if self._adb_running:
            messagebox.showwarning("Android Recovery", "A scan is already running. Click Stop first if you want to cancel it.")
            return
        if mode == "complete" and not self._adb_selected_categories():
            messagebox.showwarning("Android Recovery", "Select at least one data type for Complete Phone Data.")
            return
        out = Path(self.adb_output.get())
        out.mkdir(parents=True, exist_ok=True)
        self._clear_tree(self.adb_tree)
        self.adb_records.clear()
        self.adb_mode.set(mode)
        self._adb_stop_requested = False
        self._adb_running = True
        labels = {
            "complete": "Complete Phone Data",
        }
        self.adb_m_status.set("Running…")
        self.adb_status.set(f"Starting Android mode: {labels.get(mode, mode)} …")
        threading.Thread(target=self._adb_worker, args=(out, mode), daemon=True).start()

    def _adb_stop(self) -> None:
        self._adb_stop_requested = True
        if self.active_adb_scanner is not None:
            try:
                self.active_adb_scanner.request_stop()
            except Exception:
                pass
        self.adb_status.set("Stop requested. Waiting for current ADB operation to end …")
        self.adb_m_status.set("Stopping…")

    def _adb_worker(self, out: Path, mode: str) -> None:
        try:
            logger, lf = setup_audit_logger(out)
            if not self.logger:
                self.logger = logger
                self.log_file = str(lf)
            scanner = AndroidScanner(
                output_dir=out,
                logger=logger,
                progress_callback=lambda m: self.root.after(0, lambda m=m: self.adb_status.set(m)),
                record_callback=lambda r: self.root.after(0, lambda r=r: self._add_adb_row(r)),
                rooted=False,
                serial=self.adb_serial.get().strip(),
                mode=mode,
                stop_callback=lambda: self._adb_stop_requested,
                selected_categories=self._adb_selected_categories() if mode == "complete" else None,
            )
            self.active_adb_scanner = scanner
            self.adb_records = scanner.scan()
            rp = generate_reports(self.adb_records, out)
            self.report_paths = rp
            self.root.after(0, lambda: self._adb_done(rp))
        except Exception as e:
            self.root.after(0, lambda e=e: [
                messagebox.showerror("Android Error", str(e)),
                self.adb_status.set(f"Error: {e}"),
                self.adb_m_status.set("Error"),
                setattr(self, "_adb_running", False),
                setattr(self, "active_adb_scanner", None),
            ])

    def _adb_done(self, rp) -> None:
        total = len(self.adb_records)
        rec   = sum(1 for r in self.adb_records if "failed" not in r.get("recovery_status","").lower())
        hsh   = sum(1 for r in self.adb_records if r.get("md5"))
        self.adb_m_total.set(str(total))
        self.adb_m_rec.set(str(rec))
        self.adb_m_hash.set(str(hsh))
        stopped = self._adb_stop_requested
        self.adb_m_status.set("Stopped" if stopped else "Done ✓")
        self.adb_status.set(("Stopped" if stopped else "Complete") + f" — {total} files found. Structured output saved in android_acquisition folder.")
        self._adb_running = False
        self.active_adb_scanner = None
        self._update_session(self.adb_records)
        self._rebuild_results_tab()
        messagebox.showinfo("Done", f"Files found: {total}\nPulled: {rec}\nHashes: {hsh}\n\nOutput: {self.adb_output.get()}\\android_acquisition")

    def _add_adb_row(self, r: dict) -> None:
        self._insert_row(self.adb_tree, r)
        self.adb_m_total.set(str(len(self.adb_tree.get_children())))

    # ═══════════════════ RESULTS PAGE ═════════════════════════

    def _build_results_page(self) -> None:
        p = self.pages["results"]
        p.columnconfigure(0, weight=1)
        p.rowconfigure(2, weight=1)

        self._page_header(p, "📋  All Recovered Files",
                          "Combined results from all scans in this session.",
                          P["green"], row=0)

        # Toolbar
        tb = self._card(p, row=1, padx=20, pady=(0, 8))
        tb.columnconfigure(2, weight=1)
        ttk.Button(tb, text="📂 Open Recovered Files", style="Ghost.TButton",
                   command=self._open_recovered_folder).grid(row=0, column=0, padx=(0,6))
        ttk.Button(tb, text="🌐 Open HTML Report", style="Ghost.TButton",
                   command=lambda: self._open_report("html")).grid(row=0, column=1, padx=(0,6))
        ttk.Button(tb, text="📄 Open JSON Report", style="Ghost.TButton",
                   command=lambda: self._open_report("json")).grid(row=0, column=2, sticky="w")
        ttk.Button(tb, text="📜 Open Audit Log", style="Ghost.TButton",
                   command=self._open_log).grid(row=0, column=3, padx=(0,6))
        ttk.Button(tb, text="🔄 Refresh", style="Ghost.TButton",
                   command=self._rebuild_results_tab).grid(row=0, column=4)

        # Filter
        tk.Label(tb, text="Filter:", bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 8)).grid(row=0, column=5, padx=(12, 4))
        ttk.Entry(tb, textvariable=self.filter_var, width=22).grid(row=0, column=6)

        # Table
        body = tk.Frame(p, bg=P["bg"])
        body.grid(row=2, column=0, sticky="nsew", padx=20, pady=(0, 8))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        self.res_tree = self._results_tree(body, col=0)
        self._build_detail_panel(body, "res", col=1)

    def _rebuild_results_tab(self) -> None:
        self.all_records = self.win_records + self.adb_records
        self._clear_tree(self.res_tree)
        for r in self.all_records:
            self._insert_row(self.res_tree, r)

    def _apply_filter(self, *_) -> None:
        q = self.filter_var.get().lower()
        self._clear_tree(self.res_tree)
        for r in self.all_records:
            if not q or q in str(r).lower():
                self._insert_row(self.res_tree, r)

    # ═══════════════════ GUIDE PAGE ═══════════════════════════

    def _build_guide_page(self) -> None:
        p = self.pages["guide"]
        p.columnconfigure(0, weight=1)
        p.rowconfigure(1, weight=1)

        self._page_header(p, "📖  How To Use This Tool",
                          "Step-by-step instructions for every recovery scenario.",
                          P["purple"], row=0)

        outer = tk.Frame(p, bg=P["bg"])
        outer.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 10))
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(0, weight=1)

        text = tk.Text(outer, wrap="word", bg=P["card"], fg=P["text"],
                       relief="flat", font=("Segoe UI", 9),
                       padx=24, pady=20, insertbackground=P["accent"],
                       spacing2=4, spacing3=6)
        ys = ttk.Scrollbar(outer, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=ys.set)
        text.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")

        text.tag_configure("h1",  foreground=P["accent"],  font=("Consolas", 13, "bold"))
        text.tag_configure("h2",  foreground=P["green"],   font=("Segoe UI", 10, "bold"))
        text.tag_configure("h3",  foreground=P["yellow"],  font=("Segoe UI", 9, "bold"))
        text.tag_configure("cmd", foreground=P["android"], font=("Consolas", 9),
                           background=P["card2"])
        text.tag_configure("muted", foreground=P["muted"])

        def h(tag, txt): text.insert("end", txt + "\n", tag)
        def n(txt=""):   text.insert("end", txt + "\n")

        h("h1", "═══  UNIVERSAL FORENSIC RECOVERY TOOL  ═══")
        n()
        h("h2", "▌ SCENARIO 1 — Recover files from a USB drive or SD card")
        h("h3", "  Step 1:  Plug in the USB drive or SD card to your PC")
        n("  Step 2:  Click 'Windows / USB' in the left menu")
        n("  Step 3:  Click '🔄 Refresh Drives' — your USB should appear in the list")
        n("  Step 4:  Click on your USB drive name to select it")
        n("  Step 5:  Choose an Output Folder (where recovered files will be saved)")
        n("  Step 6:  Click '▶ Start Recovery'")
        n("  Step 7:  Wait — the tool scans FAT32/exFAT and extracts deleted files")
        n("  Step 8:  Open the Results tab to browse recovered files")
        n()
        h("h2", "▌ SCENARIO 2 — Recover from a Windows disk image (FTK Imager)")
        h("h3", "  Step 1:  Create the image using FTK Imager")
        n("    • Open FTK Imager → File → Create Disk Image")
        n("    • Source: Physical Drive")
        n("    • Format: Raw (dd)  ← important, NOT .ad1")
        n("    • Result: a .001 file (and .002, .003 … if drive is large)")
        n("  Step 2:  Click '📂 Load Image File' in the Windows/USB tab")
        n("  Step 3:  Select your .001 file")
        n("  Step 4:  Click Start Recovery")
        n()
        h("h2", "▌ SCENARIO 3 — Recover from Android phone (non-rooted)")
        h("h3", "  Step 1:  Enable USB Debugging on the phone")
        n("    • Settings → About Phone → tap Build Number 7 times")
        n("    • Settings → Developer Options → enable USB Debugging")
        n("  Step 2:  Connect the phone via USB")
        n("  Step 3:  Tap ALLOW on the phone when the authorization dialog appears")
        h("h3", "  Step 4:  Install ADB on your PC:")
        text.insert("end", "    https://developer.android.com/tools/releases/platform-tools\n", "cmd")
        n("  Step 5:  Click '📱 Android' in the left menu")
        n("  Step 6:  Click '🔌 Check ADB Connection' to verify")
        n("  Step 7:  Select data types, then click '▶ Complete Phone Data'")
        n("  → This pulls all accessible files from /sdcard")
        n()
        h("h2", "▌ SCENARIO 4 — Android structured output")
        n("  Complete Phone Data is saved under: output/android/android_acquisition/complete_phone_data")
        n("  Each selected category has its own clean folder, such as Pictures, Videos, Screenshots, and Screen Recordings.")
        n("  Note: non-rooted Android allows accessible/live files only. Protected private app databases may require root or a forensic image.")
        n()
        h("h2", "▌ UNDERSTANDING THE RESULTS")
        n("  🟢 Recovered       — file was extracted successfully, hash computed")
        n("  🟡 Skipped         — file was empty or metadata-only")
        n("  🔴 Failed          — file data was overwritten or unreadable")
        n()
        h("h2", "▌ FILESYSTEM GUIDE")
        n("  NTFS    → Windows XP / Vista / 7 / 8 / 10 / 11 internal drives")
        n("  FAT32   → USB drives ≤32 GB, SD cards, old Windows 95/98/ME")
        n("  FAT16   → Very old USB drives, CompactFlash cards")
        n("  FAT12   → Floppy disks")
        n("  exFAT   → Modern USB drives and SD cards >32 GB")
        n("  Android → Internal phone storage — requires ADB")
        n()
        h("h2", "▌ FORENSIC INTEGRITY")
        n("  • The tool NEVER writes to your source drive — read-only")
        n("  • MD5 and SHA-256 hashes are computed for every recovered file")
        n("  • A full audit log is saved to output/logs/")
        n("  • Reports are saved as a professional HTML report and JSON technical records")
        n()
        h("h2", "▌ INSTALLATION")
        text.insert("end", "  pip install pytsk3 adb-shell[usb]\n", "cmd")
        n("  On Linux also run:")
        text.insert("end", "  sudo apt install libtsk-dev\n", "cmd")
        n()
        h("h2", "▌ TROUBLESHOOTING")
        h("h3", "  'pytsk3 not installed'")
        text.insert("end", "  pip install pytsk3\n", "cmd")
        h("h3", "  'No drives detected' on Windows")
        n("  • Run the tool as Administrator (right-click → Run as Administrator)")
        h("h3", "  'adb not found'")
        n("  • Download Platform Tools and add to your system PATH")
        h("h3", "  'No readable filesystem found'")
        n("  • Make sure you selected a .001 or .dd file, not an .ad1 file")
        n("  • For .E01: convert to raw using FTK Imager first")
        n()

        text.configure(state="disabled")

    # ═══════════════════ SHARED WIDGETS ═══════════════════════

    def _page_header(self, parent, title, subtitle, color, row) -> None:
        f = tk.Frame(parent, bg=P["panel"], pady=18)
        f.grid(row=row, column=0, sticky="ew", padx=0)
        tk.Label(f, text=title, bg=P["panel"], fg=P["text"],
                 font=("Segoe UI", 14, "bold")).pack(anchor="w", padx=24)
        tk.Label(f, text=subtitle, bg=P["panel"], fg=P["muted"],
                 font=("Segoe UI", 9)).pack(anchor="w", padx=24, pady=(2, 0))
        tk.Frame(f, bg=color, height=3).pack(fill="x", padx=24, pady=(8, 0))

    def _card(self, parent, row, padx=20, pady=(8, 8)) -> tk.Frame:
        outer = tk.Frame(parent, bg=P["border"])
        outer.grid(row=row, column=0, sticky="ew", padx=padx, pady=pady)
        inner = tk.Frame(outer, bg=P["card"], padx=16, pady=12)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        inner.columnconfigure(1, weight=1)
        return inner

    def _mini_stat(self, parent, val, label, color, col) -> tk.StringVar:
        outer = tk.Frame(parent, bg=P["border"])
        outer.grid(row=0, column=col, sticky="ew", padx=(0 if col==0 else 5, 5))
        inner = tk.Frame(outer, bg=P["card"], padx=12, pady=8)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        var = tk.StringVar(value=val)
        tk.Label(inner, textvariable=var, bg=P["card"], fg=color,
                 font=("Consolas", 16, "bold")).pack(anchor="w")
        tk.Label(inner, text=label, bg=P["card"], fg=P["muted"],
                 font=("Segoe UI", 7)).pack(anchor="w")
        return var

    def _results_tree(self, parent, col: int) -> ttk.Treeview:
        outer = tk.Frame(parent, bg=P["border"])
        outer.grid(row=0, column=col, sticky="nsew", padx=(0, 5))
        inner = tk.Frame(outer, bg=P["card"], padx=8, pady=8)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        inner.rowconfigure(0, weight=1)
        inner.columnconfigure(0, weight=1)

        cols = ("file_name","file_size","source_type","recovery_status","md5")
        tree = ttk.Treeview(inner, columns=cols, show="headings", selectmode="browse")
        hdrs = {"file_name":"File Name","file_size":"Size",
                "source_type":"FS Type","recovery_status":"Status","md5":"MD5"}
        wids = {"file_name":220,"file_size":70,"source_type":70,
                "recovery_status":120,"md5":200}
        for c in cols:
            tree.heading(c, text=hdrs[c])
            tree.column(c, width=wids[c], anchor="w", stretch=True)

        tree.tag_configure("ok",   background=P["green_bg"])
        tree.tag_configure("fail", background=P["red_bg"])
        tree.tag_configure("skip", background=P["yellow_bg"])

        ys = ttk.Scrollbar(inner, orient="vertical",   command=tree.yview)
        xs = ttk.Scrollbar(inner, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        return tree

    def _build_detail_panel(self, parent, tag: str, col: int) -> None:
        outer = tk.Frame(parent, bg=P["border"])
        outer.grid(row=0, column=col, sticky="nsew")
        inner = tk.Frame(outer, bg=P["card"], padx=10, pady=10)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        inner.rowconfigure(1, weight=1)
        inner.columnconfigure(0, weight=1)

        tk.Label(inner, text="File Details", bg=P["card"], fg=P["text"],
                 font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 6))

        txt = tk.Text(inner, wrap="word", bg=P["card2"], fg=P["text"],
                      relief="flat", font=("Consolas", 7),
                      padx=8, pady=8, insertbackground=P["accent"])
        txt.grid(row=1, column=0, sticky="nsew")
        txt.insert("1.0", "Select a file to view details.")
        txt.configure(state="disabled")

        btns = tk.Frame(inner, bg=P["card"])
        btns.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        ttk.Button(btns, text="Open File", style="Ghost.TButton",
                   command=lambda t=tag: self._open_file(t)).pack(fill="x", pady=2)
        ttk.Button(btns, text="Copy SHA-256", style="Ghost.TButton",
                   command=lambda t=tag: self._copy_sha(t)).pack(fill="x", pady=2)

        # Bind selection
        tree_attr = f"{tag}_tree"
        detail_attr = f"{tag}_detail_txt"
        setattr(self, detail_attr, txt)

        def on_select(e, ta=tag):
            self._on_select(ta)

        # Defer binding until tree exists
        self.root.after(100, lambda: self._bind_tree(tag, on_select))

    def _bind_tree(self, tag: str, cmd) -> None:
        tree = getattr(self, f"{tag}_tree", None)
        if tree:
            tree.bind("<<TreeviewSelect>>", cmd)

    def _on_select(self, tag: str) -> None:
        tree   = getattr(self, f"{tag}_tree", None)
        detail = getattr(self, f"{tag}_detail_txt", None)
        recs   = self._get_records(tag)
        if not tree or not detail:
            return
        sel = tree.selection()
        if not sel:
            return
        idx = tree.index(sel[0])
        if idx >= len(recs):
            return
        r = recs[idx]
        info = "\n".join([
            f"File Name      : {r.get('file_name','')}",
            f"Original Path  : {r.get('original_path','')}",
            f"File Size      : {_size(r.get('file_size',0))}",
            f"FS Type        : {r.get('source_type','')}",
            f"Deleted Status : {r.get('deleted_status','')}",
            f"Recovery Status: {r.get('recovery_status','')}",
            f"Recovered Path : {r.get('recovered_path','')}",
            "",
            f"MD5            : {r.get('md5','')}",
            f"SHA-256        : {r.get('sha256','')}",
            "",
            f"Created  : {r.get('created_time','')}",
            f"Modified : {r.get('modified_time','')}",
            f"Accessed : {r.get('accessed_time','')}",
            "",
            f"Note: {r.get('forensic_note','')}",
        ])
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.insert("1.0", info)
        detail.configure(state="disabled")

    def _get_records(self, tag: str) -> list[dict]:
        if tag == "win": return self.win_records
        if tag == "adb": return self.adb_records
        return self.all_records

    def _statusbar(self, parent, var: tk.StringVar, row: int) -> None:
        bar = tk.Frame(parent, bg=P["panel"])
        bar.grid(row=row, column=0, sticky="ew")
        tk.Label(bar, textvariable=var, bg=P["panel"], fg=P["muted"],
                 font=("Consolas", 8), anchor="w", padx=10, pady=5).pack(fill="x")

    # ═══════════════════ TREE HELPERS ═════════════════════════

    def _insert_row(self, tree: ttk.Treeview, r: dict) -> None:
        st = str(r.get("recovery_status", ""))
        if st.startswith("Recovered") or st.startswith("Pulled") or st.startswith("Carved"):
            tag = "ok"
        elif "Skipped" in st or "live" in st:
            tag = "skip"
        else:
            tag = "fail"
        tree.insert("", "end", values=(
            r.get("file_name", ""),
            _size(r.get("file_size", 0)),
            r.get("source_type", ""),
            st,
            r.get("md5", ""),
        ), tags=(tag,))

    def _clear_tree(self, tree: ttk.Treeview) -> None:
        for item in tree.get_children():
            tree.delete(item)

    # ═══════════════════ ACTIONS ══════════════════════════════

    def _open_file(self, tag: str) -> None:
        tree = getattr(self, f"{tag}_tree", None)
        recs = self._get_records(tag)
        if not tree:
            return
        sel = tree.selection()
        if not sel:
            messagebox.showinfo("No Selection", "Select a file first.")
            return
        r = recs[tree.index(sel[0])]
        p = r.get("recovered_path", "")
        if p and Path(p).exists():
            _open(p)
        else:
            messagebox.showinfo("Not Available", "Recovered file path not available.")

    def _copy_sha(self, tag: str) -> None:
        tree = getattr(self, f"{tag}_tree", None)
        recs = self._get_records(tag)
        if not tree:
            return
        sel = tree.selection()
        if not sel:
            return
        sha = recs[tree.index(sel[0])].get("sha256", "")
        if sha:
            self.root.clipboard_clear()
            self.root.clipboard_append(sha)

    def _open_recovered_folder(self) -> None:
        folders = [
            Path(self.adb_output.get()) / "android_acquisition",
            Path(self.adb_output.get()) / "recovered_files",
            Path(self.win_output.get()) / "recovered_files",
        ]
        for f in folders:
            if f.exists():
                _open(f)
                return
        messagebox.showinfo("Not found", "Run a scan first.")

    def _open_report(self, rtype: str) -> None:
        p = self.report_paths.get(rtype)
        if p and Path(str(p)).exists():
            _open(p)
        else:
            messagebox.showinfo("Not available", "Run a scan first.")

    def _open_log(self) -> None:
        if self.log_file and Path(self.log_file).exists():
            _open(self.log_file)
        else:
            messagebox.showinfo("Not available", "Run a scan first.")

    # ═══════════════════ SESSION STATE ════════════════════════

    def _update_session(self, records: list[dict]) -> None:
        total = len(self.win_records) + len(self.adb_records)
        rec   = sum(1 for r in self.win_records + self.adb_records
                    if str(r.get("recovery_status","")).startswith(("Recovered","Pulled","Carved")))
        hsh   = sum(1 for r in self.win_records + self.adb_records if r.get("md5"))

        self.sb_total.set(str(total))
        self.sb_recovered.set(str(rec))
        self.sb_hashed.set(str(hsh))

        self.dash_total.set(str(total))
        self.dash_recovered.set(str(rec))
        self.dash_hashed.set(str(hsh))
        types = {r.get("source_type","") for r in records if r.get("source_type")}
        if types:
            self.dash_sources.set(" / ".join(sorted(types)))

    # ═══════════════════ RUN ══════════════════════════════════

    def run(self) -> None:
        self.root.mainloop()
