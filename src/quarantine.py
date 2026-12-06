"""Quarantine: move suspicious files to an isolated directory.

Quarantined files are renamed (to neutralize execution) and a sidecar JSON
records the original path and scan metadata so they can be restored later.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import QUARANTINE_DIR


def quarantine_file(
    file_path: str | Path,
    reason: str = "ml_threat",
    threat_probability: float | None = None,
) -> Path:
    """Move a file into quarantine.

    Returns the new (quarantined) path. A sidecar `.json` file is written
    next to it with the original path and metadata.
    """
    src = Path(file_path)
    if not src.exists():
        raise FileNotFoundError(f"File not found: {src}")

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    # Neutral name: original name + timestamp to avoid collisions
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    safe_name = f"{src.name}.{stamp}.quarantined"
    dest = QUARANTINE_DIR / safe_name

    shutil.move(str(src), str(dest))

    meta = {
        "original_path": str(src.resolve()),
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "reason": reason,
        "threat_probability": threat_probability,
        "quarantined_name": dest.name,
    }
    sidecar = dest.with_suffix(dest.suffix + ".meta.json")
    sidecar.write_text(json.dumps(meta, indent=2, ensure_ascii=False))

    return dest


def list_quarantined() -> list[dict]:
    """List all quarantined files with their metadata."""
    entries: list[dict] = []
    if not QUARANTINE_DIR.exists():
        return entries

    for meta_file in QUARANTINE_DIR.glob("*.meta.json"):
        try:
            meta = json.loads(meta_file.read_text())
            entries.append(meta)
        except (json.JSONDecodeError, OSError):
            continue
    entries.sort(key=lambda m: m.get("quarantined_at", ""), reverse=True)
    return entries


def restore(quarantined_name: str, destination: str | Path | None = None) -> Path:
    """Restore a quarantined file to its original path or a new destination."""
    qfile = QUARANTINE_DIR / quarantined_name
    if not qfile.exists():
        raise FileNotFoundError(f"Quarantined file not found: {qfile}")

    sidecar = qfile.with_suffix(qfile.suffix + ".meta.json")
    meta = {}
    if sidecar.exists():
        try:
            meta = json.loads(sidecar.read_text())
        except json.JSONDecodeError:
            pass

    target = Path(destination) if destination else Path(meta.get("original_path", ""))
    if not target:
        raise ValueError("No destination given and original path unknown")

    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(qfile), str(target))
    return target
