# ML Antivirus (offline-first, Linux)

A simple antivirus based on machine learning that works **fully locally** — without external API keys, without registration, and without sending files to the network. Built as a single executable that runs by double-clicking on Linux without requiring Python.

## Structure

```
antivirus-ml/
├── av_gui.py            # Entry point for .exe build
├── av.spec              # PyInstaller config (single exe build)
├── av                   # CLI entrypoint (run via ./av)
├── requirements.txt     # Python dependencies
├── .env.example         # Example .env (only if you want VirusTotal)
├── .gitignore           # .env, data, build excluded from git
├── README.md
├── src/
│   ├── __init__.py      # Package
│   ├── config.py        # Config (paths, thresholds)
│   ├── features.py      # Feature extraction from files
│   ├── detector.py      # Detector: signatures + ML/heuristics (Linux ELF)
│   ├── api_scanner.py   # Optional VirusTotal scan (if key provided)
│   ├── quarantine.py    # Quarantine module
│   ├── obfuscate.py     # String obfuscation (optional)
│   └── cli.py           # CLI interface
│   └── gui.py           # Graphical interface (PyQt6)
├── scripts/
│   └── generate_training_data.py  # Synthetic training data generator
├── data/                # Training samples (in .gitignore)
├── models/              # Trained models + signatures.json (in .gitignore)
└── quarantine/          # Quarantine (in .gitignore)
```

## Quick Start (development, Linux)

```bash
cd /home/ulitka13/antivirus-ml

# 1. Virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Generate training data and train model
python scripts/generate_training_data.py
python -m src.cli train data/training_samples.csv

# 4. CLI: scanning (offline)
python -m src.cli scan suspicious_file

# 5. GUI: graphical interface (PyQt6, modern dark theme)

**Interface:** sidebar menu, statistics cards, results tables with color coding, dark theme. Launches as a standalone application.

```bash
python -m src.gui
```

### GUI Tabs:
- **Scan** — select file/folder, threat threshold, results with highlighting
- **Quarantine** — isolate threats, restore, delete
- **Signatures** — blocklist of hashes, import/export JSON
- **Training** — train model on CSV file (`path,label`)
- **Log** — all operations performed by the application

## Building standalone binary (Linux ELF)

**Linux build:**
```bash
source .venv/bin/activate
pyinstaller av.spec --noconfirm
# Result: dist/ML Antivirus (Linux ELF)
```

## How Protection Works (No Keys Required)

Level 1 — **Signatures** (`models/signatures.json`):
- Local database of SHA-256 hashes of known threats.
- If a file hash matches — the file is flagged as a threat instantly.

Level 2 — **ML / Heuristics**:
- File features are extracted: size, entropy, suspicious strings, extension, ELF header.
- `RandomForestClassifier` (scikit-learn) or built-in heuristic estimates threat probability.
- All calculations are done locally, nothing is sent to the internet.

## Managing Signatures (Blocklist)

Add a file to the threat database manually:

```python
from src.detector import MalwareDetector
d = MalwareDetector()
d.add_signature('/path/to/malware/file', 'Trojan.Generic', 'trojan')
```

After that, any file with the same SHA-256 will be automatically detected as a threat.

## CLI

| Command | Description |
|---------|-------------|
| `./av scan <path>` | Scan file or directory (offline) |
| `./av scan <path> --quarantine` | Send threats to quarantine |
| `./av train <csv>` | Train model on sample (path,label) |
| `./av quarantine list` | List files in quarantine |
| `./av quarantine restore <name> [path]` | Restore from quarantine |

Exit codes: `0` — clean, `2` — threats found, `1` — error.

## API Keys

External API (VirusTotal) is **not required** for the antivirus to work. If you want to enable it, place the key in `.env` (file in `.gitignore`, won't be in git), set `chmod 600 .env`, and use the `--api` flag. Primary detection remains local.

## Note

This is a demonstration antivirus. For real protection, use professional solutions.