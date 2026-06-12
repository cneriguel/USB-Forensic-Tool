# USB Forensics Tool

A macOS desktop app for basic USB forensic investigation — recover deleted files, trace user activity, and export findings as an HTML report.

---

## Features

**🗂 File Recovery**
- Scan any mounted USB volume for all files, including those in `.Trashes` / `$RECYCLE.BIN`
- Deleted files are highlighted in amber with a 🗑 badge
- Raw device carving — reads block-by-block to recover files from wiped or damaged drives using file signature detection
- Recover individual files or everything at once to a folder of your choice

**📊 User Activity**
- USB plug/unplug events from the macOS unified system log
- Shell command history (`~/.zsh_history`, `~/.bash_history`)
- Browser history from Safari and Chrome
- Recently accessed files via Spotlight metadata

**📄 Report Export**
- Plain-text summary in the app
- Full HTML report with colour-coded tables, saved to your chosen output folder

---

## Requirements

- macOS 12 or later
- Python 3.9+ — install from [python.org](https://www.python.org/downloads/) if not already installed

---

## Setup & Launch

```bash
git clone https://github.com/YOUR_USERNAME/usb-forensics-tool.git
cd usb-forensics-tool
bash install_and_run.sh
```

The script creates a virtual environment, installs dependencies, and launches the app.

---

## Raw Device Carving (needs sudo)

For block-level scanning of a device, relaunch with elevated permissions:

```bash
sudo bash install_and_run.sh
```

Then switch the scan mode to **Raw device** in the File Recovery tab. Recovered files are saved to `~/Desktop/ForensicsOutput/recovered_files/`.

---

## License

MIT
