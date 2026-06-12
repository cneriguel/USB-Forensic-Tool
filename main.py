#!/usr/bin/env python3
"""
USB Forensics Tool — macOS Desktop App
Features:
  • File recovery (mounted volume scan + raw device carving)
  • User activity tracing (USB events, shell history, browser history, recent files)
  • HTML report export
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import subprocess
import os
import sqlite3
import plistlib
import shutil
import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict

# ── App theme ────────────────────────────────────────────────────────────────
APP_VERSION = "1.0.0"
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ── File signatures used for carving ────────────────────────────────────────
FILE_SIGNATURES = [
    {"name": "JPEG Image",          "header": b"\xff\xd8\xff",                       "ext": ".jpg",  "max_size": 10 * 1024 * 1024},
    {"name": "PNG Image",           "header": b"\x89PNG\r\n\x1a\n",                  "ext": ".png",  "max_size": 10 * 1024 * 1024},
    {"name": "GIF Image",           "header": b"GIF8",                               "ext": ".gif",  "max_size":  5 * 1024 * 1024},
    {"name": "PDF Document",        "header": b"%PDF-",                              "ext": ".pdf",  "max_size": 50 * 1024 * 1024},
    {"name": "ZIP / Office / APK",  "header": b"PK\x03\x04",                        "ext": ".zip",  "max_size": 100 * 1024 * 1024},
    {"name": "Word Doc (legacy)",   "header": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ext": ".doc",  "max_size": 20 * 1024 * 1024},
    {"name": "MP3 Audio (MPEG)",    "header": b"\xff\xfb",                           "ext": ".mp3",  "max_size": 20 * 1024 * 1024},
    {"name": "MP3 Audio (ID3)",     "header": b"ID3",                                "ext": ".mp3",  "max_size": 20 * 1024 * 1024},
    {"name": "BMP Image",           "header": b"BM",                                 "ext": ".bmp",  "max_size":  5 * 1024 * 1024},
    {"name": "SQLite Database",     "header": b"SQLite format 3\x00",               "ext": ".db",   "max_size": 100 * 1024 * 1024},
    {"name": "7-Zip Archive",       "header": b"7z\xbc\xaf'\x1c",                   "ext": ".7z",   "max_size": 100 * 1024 * 1024},
    {"name": "RIFF / WAV / AVI",    "header": b"RIFF",                               "ext": ".wav",  "max_size": 100 * 1024 * 1024},
    {"name": "macOS Binary Plist",  "header": b"bplist00",                           "ext": ".plist","max_size":  5 * 1024 * 1024},
    {"name": "ELF Executable",      "header": b"\x7fELF",                            "ext": "",      "max_size": 50 * 1024 * 1024},
]


# ═══════════════════════════════════════════════════════════════════════════════
#  CORE FORENSICS LOGIC
# ═══════════════════════════════════════════════════════════════════════════════

def format_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def get_connected_drives() -> List[Dict]:
    """Return all disks/partitions via diskutil plist."""
    drives = []
    try:
        result = subprocess.run(
            ["diskutil", "list", "-plist"],
            capture_output=True, text=False, timeout=10
        )
        plist = plistlib.loads(result.stdout)
        for disk in plist.get("AllDisksAndPartitions", []):
            for part in [disk] + disk.get("Partitions", []):
                pid   = part.get("DeviceIdentifier", "")
                mount = part.get("MountPoint", "")
                size  = part.get("Size", 0)
                name  = part.get("VolumeName", "") or part.get("Content", "Unknown")
                fs    = part.get("Content", "Unknown")
                if pid and size > 0:
                    drives.append({
                        "device":   f"/dev/{pid}",
                        "name":     name or "Unnamed",
                        "mount":    mount or "(not mounted)",
                        "size":     size,
                        "size_str": format_bytes(size),
                        "fs":       fs,
                    })
    except Exception as e:
        print(f"[drive list error] {e}")
    return drives


# ── File recovery ─────────────────────────────────────────────────────────────

def carve_files(
    path: str,
    output_dir: str,
    progress_cb=None,
    stop_event: Optional[threading.Event] = None,
) -> List[Dict]:
    os.makedirs(output_dir, exist_ok=True)
    if path.startswith("/dev/"):
        return _carve_raw_device(path, output_dir, progress_cb, stop_event)
    return _scan_mounted_volume(path, output_dir, progress_cb, stop_event)


def _scan_mounted_volume(
    mount: str,
    output_dir: str,
    progress_cb=None,
    stop_event=None,
) -> List[Dict]:
    found = []
    scan_roots = [mount] + [
        os.path.join(mount, d) for d in (".Trashes", "$RECYCLE.BIN", ".fseventsd")
    ]
    all_files = []
    for root_dir in scan_roots:
        if not os.path.exists(root_dir):
            continue
        for root, dirs, files in os.walk(root_dir, topdown=True):
            dirs[:] = [d for d in dirs if not d.startswith(".") or d in (".Trashes", "$RECYCLE.BIN")]
            for f in files:
                all_files.append(os.path.join(root, f))

    total = len(all_files)
    for i, fpath in enumerate(all_files):
        if stop_event and stop_event.is_set():
            break
        if progress_cb:
            progress_cb(i + 1, total, fpath)
        try:
            stat = os.stat(fpath)
            with open(fpath, "rb") as fh:
                header = fh.read(16)
            file_type = "Unknown"
            for sig in FILE_SIGNATURES:
                if header.startswith(sig["header"]):
                    file_type = sig["name"]
                    break
            found.append({
                "path":     fpath,
                "name":     os.path.basename(fpath),
                "size":     stat.st_size,
                "size_str": format_bytes(stat.st_size),
                "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "type":     file_type,
                "source":   "Filesystem scan",
                "recovered": False,
            })
        except (PermissionError, OSError):
            pass
    return found


def _carve_raw_device(
    device: str,
    output_dir: str,
    progress_cb=None,
    stop_event=None,
) -> List[Dict]:
    found = []
    READ_SIZE = 1 * 1024 * 1024  # 1 MB chunks

    try:
        info_result = subprocess.run(
            ["diskutil", "info", "-plist", device],
            capture_output=True, text=False, timeout=10
        )
        info = plistlib.loads(info_result.stdout)
        total_size = info.get("TotalSize", 0)
    except Exception:
        total_size = 0

    file_counter = 0
    bytes_read = 0

    try:
        with open(device, "rb") as fh:
            while True:
                if stop_event and stop_event.is_set():
                    break
                chunk_offset = bytes_read
                chunk = fh.read(READ_SIZE)
                if not chunk:
                    break
                bytes_read += len(chunk)

                if progress_cb and total_size > 0:
                    progress_cb(bytes_read, total_size,
                                f"Raw scan @ {format_bytes(bytes_read)}")

                for sig in FILE_SIGNATURES:
                    pos = 0
                    while True:
                        idx = chunk.find(sig["header"], pos)
                        if idx == -1:
                            break
                        file_offset = chunk_offset + idx
                        file_counter += 1
                        try:
                            fh.seek(file_offset)
                            file_data = fh.read(sig["max_size"])
                            out_name = f"recovered_{file_counter:05d}{sig['ext']}"
                            out_path = os.path.join(output_dir, out_name)
                            with open(out_path, "wb") as out:
                                out.write(file_data)
                            found.append({
                                "path":     out_path,
                                "name":     out_name,
                                "size":     len(file_data),
                                "size_str": format_bytes(len(file_data)),
                                "modified": "(deleted)",
                                "type":     sig["name"],
                                "source":   f"Raw carve @ {format_bytes(file_offset)}",
                                "recovered": True,
                            })
                            fh.seek(chunk_offset + len(chunk))
                        except (IOError, OSError):
                            pass
                        pos = idx + 1
    except PermissionError:
        found.append({"error": "Permission denied — try running the app with sudo for raw device access."})
    except Exception as e:
        found.append({"error": str(e)})
    return found


# ── User activity ─────────────────────────────────────────────────────────────

def get_activity_logs(target_path: str, days_back: int = 30) -> Dict:
    activity: Dict[str, list] = {
        "usb_events":      [],
        "shell_history":   [],
        "browser_history": [],
        "recent_files":    [],
    }
    home = Path.home()

    # 1. macOS unified log — USB / disk events
    try:
        result = subprocess.run(
            ["log", "show",
             "--predicate",
             'subsystem == "com.apple.IOKit" OR eventMessage CONTAINS "USB" '
             'OR eventMessage CONTAINS "disk" OR eventMessage CONTAINS "mount"',
             "--last", f"{days_back}d",
             "--style", "compact"],
            capture_output=True, text=True, timeout=30
        )
        for line in result.stdout.splitlines()[:500]:
            if line.strip():
                activity["usb_events"].append(line)
    except Exception as e:
        activity["usb_events"].append(f"[Error reading USB logs: {e}]")

    # 2. Shell history
    for hist_file in [home / ".bash_history", home / ".zsh_history", home / ".history"]:
        if not hist_file.exists():
            continue
        try:
            content = hist_file.read_text(errors="replace")
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                # Strip zsh ": timestamp:elapsed;" prefix
                if line.startswith(":"):
                    parts = line.split(";", 1)
                    line = parts[1] if len(parts) > 1 else line
                activity["shell_history"].append({"source": hist_file.name, "command": line})
        except Exception as e:
            activity["shell_history"].append({"source": str(hist_file), "command": f"[Error: {e}]"})

    # 3. Browser history — Safari
    safari_db = home / "Library" / "Safari" / "History.db"
    if safari_db.exists():
        try:
            conn = sqlite3.connect(str(safari_db))
            cur = conn.cursor()
            cur.execute("""
                SELECT hi.url, hi.title, hv.visit_time + 978307200
                FROM history_items hi
                JOIN history_visits hv ON hi.id = hv.history_item
                ORDER BY hv.visit_time DESC LIMIT 200
            """)
            for url, title, ts in cur.fetchall():
                try:
                    t = datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    t = "Unknown"
                activity["browser_history"].append({"browser": "Safari", "title": title or url, "url": url, "time": t})
            conn.close()
        except Exception as e:
            activity["browser_history"].append({"browser": "Safari", "title": f"Error: {e}", "url": "", "time": ""})

    # 4. Browser history — Chrome
    chrome_db = home / "Library" / "Application Support" / "Google" / "Chrome" / "Default" / "History"
    if chrome_db.exists():
        import tempfile
        try:
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
                tmp_path = tmp.name
            shutil.copy2(str(chrome_db), tmp_path)
            conn = sqlite3.connect(tmp_path)
            cur = conn.cursor()
            cur.execute("""
                SELECT u.url, u.title, v.visit_time / 1000000 - 11644473600
                FROM urls u JOIN visits v ON u.id = v.url
                ORDER BY v.visit_time DESC LIMIT 200
            """)
            for url, title, ts in cur.fetchall():
                try:
                    t = datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    t = "Unknown"
                activity["browser_history"].append({"browser": "Chrome", "title": title or url, "url": url, "time": t})
            conn.close()
            os.unlink(tmp_path)
        except Exception:
            pass

    # 5. Recently accessed files via Spotlight
    try:
        mdfind_path = target_path if os.path.isdir(target_path) else str(home)
        result = subprocess.run(
            ["mdfind", "-onlyin", mdfind_path,
             f"kMDItemLastUsedDate >= $time.today(-{days_back})"],
            capture_output=True, text=True, timeout=20
        )
        for line in result.stdout.splitlines()[:150]:
            p = line.strip()
            if not p:
                continue
            try:
                s = os.stat(p)
                activity["recent_files"].append({
                    "path":     p,
                    "accessed": datetime.fromtimestamp(s.st_atime).strftime("%Y-%m-%d %H:%M:%S"),
                    "modified": datetime.fromtimestamp(s.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                })
            except OSError:
                pass
    except Exception:
        pass

    return activity


# ── HTML report builder ───────────────────────────────────────────────────────

def build_html_report(drive_label: str, recovery: List[Dict], activity: Dict) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    deleted = [r for r in recovery if "error" not in r and
               (".Trashes" in r["path"] or "$RECYCLE.BIN" in r["path"] or r.get("recovered"))]
    rec_rows = "".join(
        f"<tr class='{'deleted' if r in deleted else ''}'>"
        f"<td>{'🗑 Deleted' if r in deleted else '✅ Present'}</td>"
        f"<td>{r['name']}</td><td>{r['type']}</td>"
        f"<td>{r['size_str']}</td><td>{r['modified']}</td></tr>"
        for r in recovery if "error" not in r
    )
    usb_text   = "\n".join(activity.get("usb_events", [])[:100])
    shell_text = "\n".join(
        f"[{e['source']}] {e['command']}"
        for e in activity.get("shell_history", [])[:200]
    )
    browser_rows = "".join(
        f"<tr><td>{e['time']}</td><td>{e.get('browser','')}</td>"
        f"<td><a href='{e['url']}'>{e['title'][:80]}</a></td></tr>"
        for e in activity.get("browser_history", [])[:100]
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>USB Forensics Report — {now}</title>
<style>
  :root {{ --bg: #0f1117; --card: #1a1d27; --accent: #4fc3f7; --text: #e0e0e0; --muted: #888; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 40px; }}
  h1 {{ color: var(--accent); font-size: 1.8rem; margin-bottom: 4px; }}
  .meta {{ color: var(--muted); font-size: .9rem; margin-bottom: 32px; }}
  h2 {{ color: var(--accent); font-size: 1.2rem; margin: 32px 0 12px; border-bottom: 1px solid #333; padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
  th {{ background: #252836; color: var(--accent); text-align: left; padding: 8px 10px; }}
  td {{ padding: 6px 10px; border-bottom: 1px solid #252836; word-break: break-all; }}
  tr:hover td {{ background: #1e2130; }}
  tr.deleted td {{ color: #fbbf24; }}
  pre {{ background: var(--card); padding: 16px; border-radius: 6px; font-size: .8rem;
         overflow-x: auto; white-space: pre-wrap; max-height: 400px; overflow-y: auto; }}
  .stat {{ display: inline-block; background: var(--card); padding: 10px 20px;
           border-radius: 8px; margin-right: 12px; margin-bottom: 12px; }}
  .stat .num {{ font-size: 2rem; font-weight: bold; color: var(--accent); }}
  .stat .lbl {{ font-size: .8rem; color: var(--muted); }}
  a {{ color: var(--accent); text-decoration: none; }}
</style>
</head>
<body>
<h1>🔍 USB Forensics Report</h1>
<p class="meta">Generated: {now} &nbsp;|&nbsp; Target: {drive_label}</p>

<div>
  <div class="stat"><div class="num">{len([r for r in recovery if 'error' not in r])}</div><div class="lbl">Files Found</div></div>
  <div class="stat"><div class="num">{len(deleted)}</div><div class="lbl">🗑 Deleted</div></div>
  <div class="stat"><div class="num">{len(activity.get('shell_history', []))}</div><div class="lbl">Shell Commands</div></div>
  <div class="stat"><div class="num">{len(activity.get('browser_history', []))}</div><div class="lbl">Browser URLs</div></div>
  <div class="stat"><div class="num">{len(activity.get('usb_events', []))}</div><div class="lbl">USB Log Entries</div></div>
</div>

<h2>🗂 File Recovery ({len([r for r in recovery if 'error' not in r])} files — 🗑 {len(deleted)} deleted)</h2>
<table>
  <tr><th>Status</th><th>Name</th><th>Type</th><th>Size</th><th>Modified</th></tr>
  {rec_rows or '<tr><td colspan="5">No files found</td></tr>'}
</table>

<h2>🖥 USB / Disk Events</h2>
<pre>{usb_text or 'No events found'}</pre>

<h2>💻 Shell History ({len(activity.get('shell_history', []))} commands)</h2>
<pre>{shell_text or 'No shell history found'}</pre>

<h2>🌐 Browser History ({len(activity.get('browser_history', []))} URLs)</h2>
<table>
  <tr><th>Time</th><th>Browser</th><th>Page</th></tr>
  {browser_rows or '<tr><td colspan="3">No browser history found</td></tr>'}
</table>

</body>
</html>"""


# ═══════════════════════════════════════════════════════════════════════════════
#  GUI APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════

class ForensicsApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("USB Forensics Tool")
        self.geometry("1250x820")
        self.minsize(1000, 660)

        self.drives: List[Dict] = []
        self.selected_drive  = tk.StringVar(value="")
        self.scan_mode       = tk.StringVar(value="mounted")
        self.scan_thread: Optional[threading.Thread] = None
        self.stop_event      = threading.Event()
        self.recovery_results: List[Dict] = []
        self.activity_data:    Dict       = {}
        self.output_dir = str(Path.home() / "Desktop" / "ForensicsOutput")

        self._apply_treeview_style()
        self._build_ui()
        self._refresh_drives()

    # ── treeview dark theme fix ──────────────────────────────────────────────
    def _apply_treeview_style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                         background="#1e2130", foreground="#e0e0e0",
                         fieldbackground="#1e2130", rowheight=24,
                         borderwidth=0)
        style.configure("Treeview.Heading",
                         background="#252836", foreground="#4fc3f7",
                         relief="flat", font=("", 11, "bold"))
        style.map("Treeview",
                  background=[("selected", "#2a3558")],
                  foreground=[("selected", "#ffffff")])

    # ── Layout ───────────────────────────────────────────────────────────────
    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=270, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        self._build_sidebar(sidebar)

        content = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=5, pady=5)
        content.grid_rowconfigure(0, weight=1)
        content.grid_columnconfigure(0, weight=1)
        self._build_tabs(content)

    # ── Sidebar ──────────────────────────────────────────────────────────────
    def _build_sidebar(self, parent):
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(6, weight=1)

        ctk.CTkLabel(parent, text="🔍 USB Forensics",
                     font=ctk.CTkFont(size=17, weight="bold")).grid(
            row=0, column=0, padx=15, pady=(20, 2), sticky="w")
        ctk.CTkLabel(parent, text=f"v{APP_VERSION}  |  macOS Edition",
                     font=ctk.CTkFont(size=10), text_color="gray").grid(
            row=1, column=0, padx=15, pady=(0, 18), sticky="w")

        ctk.CTkLabel(parent, text="TARGET DRIVE",
                     font=ctk.CTkFont(size=10, weight="bold"),
                     text_color="gray").grid(row=2, column=0, padx=15, pady=(0, 3), sticky="w")

        self.drive_combo = ctk.CTkComboBox(parent, variable=self.selected_drive,
                                            width=240, command=self._on_drive_selected,
                                            state="readonly")
        self.drive_combo.grid(row=3, column=0, padx=15, pady=(0, 6), sticky="ew")

        ctk.CTkButton(parent, text="↻  Refresh Drives", height=30,
                      command=self._refresh_drives).grid(
            row=4, column=0, padx=15, pady=(0, 14), sticky="ew")

        self.drive_info = ctk.CTkTextbox(parent, height=120, state="disabled",
                                          font=ctk.CTkFont(size=11, family="Menlo"))
        self.drive_info.grid(row=5, column=0, padx=15, pady=(0, 14), sticky="ew")

        # Output folder
        ctk.CTkLabel(parent, text="OUTPUT FOLDER",
                     font=ctk.CTkFont(size=10, weight="bold"),
                     text_color="gray").grid(row=7, column=0, padx=15, pady=(0, 3), sticky="w")

        self.out_lbl = ctk.CTkLabel(parent, text=self.output_dir,
                                     font=ctk.CTkFont(size=10), wraplength=230,
                                     text_color="#4fc3f7", justify="left", anchor="w")
        self.out_lbl.grid(row=8, column=0, padx=15, pady=(0, 5), sticky="ew")

        ctk.CTkButton(parent, text="Choose Folder…", height=28,
                      fg_color="transparent", border_width=1,
                      command=self._choose_output).grid(
            row=9, column=0, padx=15, pady=(0, 18), sticky="ew")

        self.status_lbl = ctk.CTkLabel(parent, text="● Ready",
                                        font=ctk.CTkFont(size=12, weight="bold"),
                                        text_color="#6bcb77")
        self.status_lbl.grid(row=10, column=0, padx=15, pady=(0, 15), sticky="w")

    # ── Tabs ─────────────────────────────────────────────────────────────────
    def _build_tabs(self, parent):
        self.tabs = ctk.CTkTabview(parent)
        self.tabs.grid(row=0, column=0, sticky="nsew")
        for name in ["🗂  File Recovery", "📊  User Activity", "📄  Report"]:
            self.tabs.add(name)
        self._build_recovery_tab(self.tabs.tab("🗂  File Recovery"))
        self._build_activity_tab(self.tabs.tab("📊  User Activity"))
        self._build_report_tab(self.tabs.tab("📄  Report"))

    # ── File Recovery tab ────────────────────────────────────────────────────
    def _build_recovery_tab(self, parent):
        parent.grid_rowconfigure(2, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        opts = ctk.CTkFrame(parent)
        opts.grid(row=0, column=0, padx=5, pady=5, sticky="ew")

        ctk.CTkLabel(opts, text="Scan mode:").pack(side="left", padx=10, pady=8)
        ctk.CTkRadioButton(opts, text="Mounted volume  (no sudo)",
                           variable=self.scan_mode, value="mounted").pack(side="left", padx=6)
        ctk.CTkRadioButton(opts, text="Raw device  (needs sudo)",
                           variable=self.scan_mode, value="raw").pack(side="left", padx=6)

        self.stop_rec_btn = ctk.CTkButton(opts, text="⏹  Stop", width=80,
                                           fg_color="#7f1d1d", state="disabled",
                                           command=self._stop)
        self.stop_rec_btn.pack(side="right", padx=6)
        ctk.CTkButton(opts, text="▶  Start Scan", width=130,
                      command=self._start_recovery).pack(side="right", padx=6)

        prog = ctk.CTkFrame(parent)
        prog.grid(row=1, column=0, padx=5, pady=(0, 5), sticky="ew")
        self.rec_bar = ctk.CTkProgressBar(prog)
        self.rec_bar.pack(side="left", fill="x", expand=True, padx=10, pady=8)
        self.rec_bar.set(0)
        self.rec_lbl = ctk.CTkLabel(prog, text="", width=310, font=ctk.CTkFont(size=10),
                                     anchor="w")
        self.rec_lbl.pack(side="right", padx=10)

        tree_frame = ctk.CTkFrame(parent)
        tree_frame.grid(row=2, column=0, padx=5, pady=(0, 5), sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        cols = ("Status", "Name", "Type", "Size", "Modified", "Source")
        self.rec_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                      selectmode="extended")
        for col, w in zip(cols, (80, 200, 150, 80, 155, 200)):
            self.rec_tree.heading(col, text=col)
            self.rec_tree.column(col, width=w, minwidth=50)
        # Colour tags — deleted rows glow amber
        self.rec_tree.tag_configure("deleted",  foreground="#fbbf24", background="#2a1f00")
        self.rec_tree.tag_configure("recovered", foreground="#fb923c", background="#2a1200")
        self.rec_tree.tag_configure("normal",    foreground="#e0e0e0")
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.rec_tree.yview)
        self.rec_tree.configure(yscrollcommand=vsb.set)
        self.rec_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        bar = ctk.CTkFrame(parent)
        bar.grid(row=3, column=0, padx=5, pady=(0, 5), sticky="ew")
        self.rec_count = ctk.CTkLabel(bar, text="0 files found")
        self.rec_count.pack(side="left", padx=10, pady=5)
        ctk.CTkLabel(bar, text="🗑 = Deleted",
                     font=ctk.CTkFont(size=11), text_color="#fbbf24").pack(side="left", padx=12)
        ctk.CTkLabel(bar, text="📦 = Raw-carved",
                     font=ctk.CTkFont(size=11), text_color="#fb923c").pack(side="left", padx=4)
        ctk.CTkButton(bar, text="💾  Recover All", width=120,
                      command=self._save_all).pack(side="right", padx=6, pady=5)
        ctk.CTkButton(bar, text="💾  Recover File", width=130,
                      command=self._save_selected).pack(side="right", padx=6, pady=5)

    # ── User Activity tab ────────────────────────────────────────────────────
    def _build_activity_tab(self, parent):
        parent.grid_rowconfigure(1, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        ctrl = ctk.CTkFrame(parent)
        ctrl.grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        ctk.CTkLabel(ctrl, text="Look back (days):").pack(side="left", padx=10, pady=8)
        self.days_entry = ctk.CTkEntry(ctrl, width=55)
        self.days_entry.insert(0, "30")
        self.days_entry.pack(side="left", padx=5)
        ctk.CTkButton(ctrl, text="▶  Analyze Activity", width=155,
                      command=self._start_activity).pack(side="right", padx=8, pady=5)
        ctk.CTkButton(ctrl, text="💾  Export JSON", width=120,
                      fg_color="transparent", border_width=1,
                      command=self._export_activity).pack(side="right", padx=5)

        subtabs = ctk.CTkTabview(parent)
        subtabs.grid(row=1, column=0, padx=5, pady=(0, 5), sticky="nsew")

        self.act_texts: Dict[str, tk.Text] = {}
        subtab_names = ["USB Events", "Shell History", "Browser History", "Recent Files"]
        for name in subtab_names:
            subtabs.add(name)
            tab = subtabs.tab(name)
            tab.grid_rowconfigure(0, weight=1)
            tab.grid_columnconfigure(0, weight=1)
            txt = tk.Text(tab, wrap="none", bg="#13151f", fg="#e0e0e0",
                           font=("Menlo", 11), relief="flat", insertbackground="#fff",
                           selectbackground="#2a3558")
            vsb = ttk.Scrollbar(tab, orient="vertical", command=txt.yview)
            hsb = ttk.Scrollbar(tab, orient="horizontal", command=txt.xview)
            txt.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
            txt.grid(row=0, column=0, sticky="nsew")
            vsb.grid(row=0, column=1, sticky="ns")
            hsb.grid(row=1, column=0, sticky="ew")
            self.act_texts[name] = txt

    # ── Report tab ───────────────────────────────────────────────────────────
    def _build_report_tab(self, parent):
        parent.grid_rowconfigure(1, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        ctrl = ctk.CTkFrame(parent)
        ctrl.grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        ctk.CTkButton(ctrl, text="📄  Generate Report", width=160,
                      command=self._generate_report).pack(side="left", padx=10, pady=8)
        ctk.CTkButton(ctrl, text="💾  Save HTML Report", width=165,
                      fg_color="transparent", border_width=1,
                      command=self._save_html_report).pack(side="left", padx=5)

        report_frame = ctk.CTkFrame(parent)
        report_frame.grid(row=1, column=0, padx=5, pady=(0, 5), sticky="nsew")
        report_frame.grid_rowconfigure(0, weight=1)
        report_frame.grid_columnconfigure(0, weight=1)

        self.report_text = tk.Text(report_frame, wrap="word", bg="#13151f", fg="#e0e0e0",
                                    font=("Menlo", 11), relief="flat",
                                    selectbackground="#2a3558", state="disabled")
        vsb = ttk.Scrollbar(report_frame, orient="vertical", command=self.report_text.yview)
        self.report_text.configure(yscrollcommand=vsb.set)
        self.report_text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

    # ════════════════════════════════════════════════════════════════════════
    #  HELPERS
    # ════════════════════════════════════════════════════════════════════════

    def _set_status(self, text: str, color: str = "#6bcb77"):
        self.status_lbl.configure(text=f"● {text}", text_color=color)

    def _refresh_drives(self):
        self.drives = get_connected_drives()
        labels = [f"{d['device']}  —  {d['name']}  ({d['size_str']})" for d in self.drives]
        if labels:
            self.drive_combo.configure(values=labels)
            self.drive_combo.set(labels[0])
            self._on_drive_selected(labels[0])
        else:
            self.drive_combo.configure(values=["No drives detected"])
            self.drive_combo.set("No drives detected")
            self._update_drive_info(None)

    def _on_drive_selected(self, value: str):
        for d in self.drives:
            label = f"{d['device']}  —  {d['name']}  ({d['size_str']})"
            if label == value:
                info = (f"Device : {d['device']}\n"
                        f"Name   : {d['name']}\n"
                        f"Size   : {d['size_str']}\n"
                        f"Format : {d['fs']}\n"
                        f"Mount  : {d['mount']}")
                self._update_drive_info(info)
                return

    def _update_drive_info(self, text: Optional[str]):
        self.drive_info.configure(state="normal")
        self.drive_info.delete("1.0", "end")
        self.drive_info.insert("end", text or "No drive selected")
        self.drive_info.configure(state="disabled")

    def _choose_output(self):
        p = filedialog.askdirectory(title="Choose output folder")
        if p:
            self.output_dir = p
            self.out_lbl.configure(text=p)

    def _get_target(self) -> Optional[str]:
        """Return mount point (or device path in raw mode)."""
        val = self.selected_drive.get()
        for d in self.drives:
            label = f"{d['device']}  —  {d['name']}  ({d['size_str']})"
            if label == val:
                if self.scan_mode.get() == "raw":
                    return d["device"]
                mp = d["mount"]
                return mp if mp != "(not mounted)" else None
        return None

    def _stop(self):
        self.stop_event.set()
        self._set_status("Stopping…", "#f97316")

    # ════════════════════════════════════════════════════════════════════════
    #  FILE RECOVERY
    # ════════════════════════════════════════════════════════════════════════

    def _start_recovery(self):
        target = self._get_target()
        if not target:
            messagebox.showerror("No target", "Select a mounted drive first.")
            return

        self.stop_event.clear()
        self.recovery_results.clear()
        self.rec_tree.delete(*self.rec_tree.get_children())
        self.rec_bar.set(0)
        self.stop_rec_btn.configure(state="normal")
        self._set_status("Scanning…", "#f97316")
        out_dir = os.path.join(self.output_dir, "recovered_files")

        def run():
            def cb(cur, total, msg):
                pct = cur / total if total else 0
                self.after(0, lambda: self.rec_bar.set(pct))
                self.after(0, lambda: self.rec_lbl.configure(
                    text=f"{cur}/{total}  {os.path.basename(str(msg))[:40]}"))

            results = carve_files(target, out_dir, cb, self.stop_event)
            self.recovery_results = results
            self.after(0, self._show_recovery)

        threading.Thread(target=run, daemon=True).start()

    def _show_recovery(self):
        self.rec_tree.delete(*self.rec_tree.get_children())
        count = 0
        deleted_count = 0
        for r in self.recovery_results:
            if "error" in r:
                self.rec_tree.insert("", "end",
                                      values=("⚠", "Error — " + r["error"], "", "", "", ""))
            else:
                is_raw     = r.get("recovered", False)
                is_deleted = (
                    ".Trashes" in r["path"] or
                    "$RECYCLE.BIN" in r["path"] or
                    is_raw
                )
                if is_raw:
                    status = "📦 Carved"
                    tag    = "recovered"
                    label  = r["name"]
                elif is_deleted:
                    status = "🗑 Deleted"
                    tag    = "deleted"
                    label  = r["name"]
                    deleted_count += 1
                else:
                    status = "✅ Present"
                    tag    = "normal"
                    label  = r["name"]

                self.rec_tree.insert("", "end",
                                      values=(status, label, r["type"], r["size_str"],
                                              r["modified"], r["source"]),
                                      tags=(tag,))
                count += 1

        deleted_str = f"  •  🗑 {deleted_count} deleted" if deleted_count else ""
        self.rec_count.configure(text=f"{count} files found{deleted_str}")
        self.rec_bar.set(1.0)
        self.stop_rec_btn.configure(state="disabled")
        self._set_status("Scan complete")

    def _save_selected(self):
        sel = self.rec_tree.selection()
        if not sel:
            messagebox.showinfo("Nothing selected", "Click rows in the table to select files first.")
            return
        indices = [self.rec_tree.index(i) for i in sel]
        files = [self.recovery_results[i] for i in indices if i < len(self.recovery_results)
                 and "error" not in self.recovery_results[i]]
        self._copy_files(files)

    def _save_all(self):
        self._copy_files([r for r in self.recovery_results if "error" not in r])

    def _copy_files(self, files: List[Dict]):
        if not files:
            messagebox.showinfo("Nothing to save", "No valid files to save.")
            return
        dest = filedialog.askdirectory(title="Choose destination folder")
        if not dest:
            return
        saved = 0
        for f in files:
            src = f["path"]
            if os.path.exists(src):
                try:
                    shutil.copy2(src, dest)
                    saved += 1
                except Exception as e:
                    print(f"[copy error] {src}: {e}")
        messagebox.showinfo("Done", f"Saved {saved} file(s) to:\n{dest}")


    # ════════════════════════════════════════════════════════════════════════
    #  USER ACTIVITY
    # ════════════════════════════════════════════════════════════════════════

    def _start_activity(self):
        target = self._get_target()
        if not target:
            messagebox.showerror("No target", "Select a mounted drive first.")
            return
        try:
            days = int(self.days_entry.get() or "30")
        except ValueError:
            days = 30

        self._set_status("Analyzing activity…", "#f97316")
        for txt in self.act_texts.values():
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("end", "Loading…")
            txt.configure(state="disabled")

        def run():
            data = get_activity_logs(target, days)
            self.activity_data = data
            self.after(0, self._show_activity)

        threading.Thread(target=run, daemon=True).start()

    def _show_activity(self):
        data = self.activity_data

        def fill(key: str, lines):
            txt = self.act_texts[key]
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("end", lines if lines else "(Nothing found)")
            txt.configure(state="disabled")

        fill("USB Events",
             "\n".join(data.get("usb_events", [])) or "(No USB log entries found)")

        sh_lines = "\n".join(
            f"[{e['source']}]  {e['command']}"
            for e in data.get("shell_history", [])
        )
        fill("Shell History", sh_lines or "(No shell history found)")

        bh_lines = "\n".join(
            f"{e['time']}  [{e.get('browser', '?')}]  {e['title']}\n   → {e['url']}"
            for e in data.get("browser_history", [])
        )
        fill("Browser History", bh_lines or "(No browser history found)")

        rf_lines = "\n".join(
            f"Accessed {e['accessed']}  Modified {e['modified']}\n{e['path']}"
            for e in data.get("recent_files", [])
        )
        fill("Recent Files", rf_lines or "(No recently used files found)")

        self._set_status("Activity analysis complete")

    def _export_activity(self):
        if not self.activity_data:
            messagebox.showinfo("No data", "Run an analysis first.")
            return
        os.makedirs(self.output_dir, exist_ok=True)
        fname = os.path.join(self.output_dir,
                             f"activity_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(fname, "w") as fh:
            json.dump(self.activity_data, fh, indent=2, default=str)
        messagebox.showinfo("Saved", f"Activity data saved to:\n{fname}")

    # ════════════════════════════════════════════════════════════════════════
    #  REPORT
    # ════════════════════════════════════════════════════════════════════════

    def _generate_report(self):
        drive_label = self.selected_drive.get()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "USB FORENSICS REPORT",
            f"Generated : {now}",
            f"Target    : {drive_label}",
            "=" * 60,
            "",
            f"FILE RECOVERY  —  {len([r for r in self.recovery_results if 'error' not in r])} files",
        ]
        for r in self.recovery_results[:30]:
            if "error" not in r:
                lines.append(f"  • {r['name']}  ({r['type']}, {r['size_str']})")
        if len(self.recovery_results) > 30:
            lines.append(f"  … and {len(self.recovery_results) - 30} more")

        deleted = [r for r in self.recovery_results
                   if "error" not in r and
                   (".Trashes" in r["path"] or "$RECYCLE.BIN" in r["path"] or r.get("recovered"))]
        if deleted:
            lines += ["", f"  🗑  {len(deleted)} DELETED FILE(S) FOUND:"]
            for r in deleted:
                lines.append(f"    • {r['name']}  ({r['type']}, {r['size_str']})")

        if self.activity_data:
            lines += ["", "USER ACTIVITY"]
            lines.append(f"  USB events     : {len(self.activity_data.get('usb_events', []))}")
            lines.append(f"  Shell commands : {len(self.activity_data.get('shell_history', []))}")
            lines.append(f"  Browser URLs   : {len(self.activity_data.get('browser_history', []))}")
            lines.append(f"  Recent files   : {len(self.activity_data.get('recent_files', []))}")

        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("end", "\n".join(lines))
        self.report_text.configure(state="disabled")

    def _save_html_report(self):
        self._generate_report()
        html = build_html_report(
            self.selected_drive.get(),
            self.recovery_results,
            self.activity_data,
        )
        os.makedirs(self.output_dir, exist_ok=True)
        fname = os.path.join(self.output_dir,
                             f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        with open(fname, "w") as fh:
            fh.write(html)
        messagebox.showinfo("Report saved", f"HTML report saved to:\n{fname}")
        subprocess.run(["open", fname])


# ═══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = ForensicsApp()
    app.mainloop()
