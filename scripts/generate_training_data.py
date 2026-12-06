"""Generate synthetic training data for the ML detector (Linux-focused).

Creates two folders:
  data/clean/     — benign-looking files (text, low entropy, normal scripts)
  data/malware/   — malware-like files (high entropy, suspicious strings, ELF headers,
                     persistence locations, reverse shells, miners)

These are NOT real malware — they are synthetic samples with statistical
properties that let the detector learn the difference. Use them only to
bootstrap the model; for production, label real samples.
"""
from __future__ import annotations

import os
import random
import string
import stat
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
CLEAN_DIR = DATA_DIR / "clean"
MALWARE_DIR = DATA_DIR / "malware"
CSV_PATH = DATA_DIR / "training_samples.csv"

random.seed(42)


def random_text(size: int) -> bytes:
    words = ["hello", "world", "config", "settings", "readme", "document", "log", "data"]
    text = " ".join(random.choice(words) for _ in range(size // 6))
    return text.encode()


def random_high_entropy(size: int) -> bytes:
    return os.urandom(size)


def fake_elf() -> bytes:
    """A minimal fake ELF-like file (ELF header + random data)."""
    # ELF64 header
    header = b"\x7fELF"  # magic
    header += b"\x02"     # 64-bit
    header += b"\x01"     # little-endian
    header += b"\x01"     # ELF version
    header += b"\x00"     # OS/ABI
    header += b"\x00" * 8 # padding
    header += b"\x02\x00"  # e_type = ET_EXEC
    header += b"\x3e\x00"  # e_machine = x86-64
    header += b"\x01\x00\x00\x00"  # e_version
    header += b"\x78\x56\x34\x12\x00\x00\x00\x00"  # e_entry
    header += b"\x40\x00\x00\x00\x00\x00\x00\x00"  # e_phoff
    header += b"\x00\x00\x00\x00\x00\x00\x00\x00"  # e_shoff
    header += b"\x00\x00\x00\x00"  # e_flags
    header += b"\x40\x00"  # e_ehsize
    header += b"\x38\x00"  # e_phentsize
    header += b"\x02\x00"  # e_phnum
    header += b"\x40\x00"  # e_shentsize
    header += b"\x00\x00"  # e_shnum
    header += b"\x00\x00"  # e_shstrndx
    return header + os.urandom(2000)


SUSPICIOUS_CHUNKS = [
    b"bash -i",
    b"/dev/tcp/",
    b"nc -e",
    b"stratum",
    b"xmrig",
    b"LD_PRELOAD",
    b"crontab",
    b"systemctl",
    b"authorized_keys",
    b"wget ",
    b"curl ",
    b"base64 -d",
    b"eval(",
    b"exec(",
    b"system(",
    b"rm -rf",
    b"history -c",
    b"keylog",
    b"mirai",
    b"reverse",
    b"socket",
    b"connect",
    b"bind(",
    b"listen(",
    b"accept(",
    b"setuid",
    b"setgid",
    b"chattr +i",
    b"insmod",
    b"modprobe",
    b"/proc/kallsyms",
    b"ptrace",
    b"docker.sock",
    b"nsenter",
    b"unshare",
    b"nicehash",
    b"monero",
    b"cryptonight",
    b"pool.",
    b"onion",
    b"bitcoin",
    b"wallet",
    b"ransom",
    b"encrypt",
    b"tor",
    b"scrot",
    b"xdotool",
    b"xinput",
    b"zmap",
    b"masscan",
    b"gafgyt",
    b"bashlite",
    b"tsunami",
    b"kaiten",
    b"nicehash",
    b"minerd",
    b"cpuminer",
]


def malware_blob() -> bytes:
    blob = bytearray()
    # Sometimes ELF, sometimes script
    if random.random() < 0.5:
        blob += fake_elf()
    else:
        blob += b"#!/bin/bash\n"
    blob += os.urandom(1500)
    for _ in range(random.randint(5, 12)):
        blob += random.choice(SUSPICIOUS_CHUNKS) + b"\n"
    blob += os.urandom(1000)
    return bytes(blob)


def main() -> None:
    CLEAN_DIR.mkdir(parents=True, exist_ok=True)
    MALWARE_DIR.mkdir(parents=True, exist_ok=True)

    rows = []

    # Clean samples — text files, low entropy
    for i in range(200):
        size = random.randint(100, 5000)
        data = random_text(size)
        path = CLEAN_DIR / f"clean_{i}.txt"
        path.write_bytes(data)
        rows.append({"path": str(path), "label": 0})

    # Clean samples — normal scripts
    for i in range(50):
        script = b"#!/bin/bash\necho 'Hello World'\nls -la\n"
        path = CLEAN_DIR / f"script_{i}.sh"
        path.write_bytes(script)
        rows.append({"path": str(path), "label": 0})

    # Clean samples — ELF-like benign binaries (low entropy, no suspicious strings)
    for i in range(50):
        data = random_text(2000).encode() if False else (b"\x00" * 100 + b"GCC: (Ubuntu) 11.4.0" + os.urandom(500))
        path = CLEAN_DIR / f"benign_{i}.bin"
        path.write_bytes(data)
        rows.append({"path": str(path), "label": 0})

    # Malware-like samples
    for i in range(200):
        data = malware_blob()
        path = MALWARE_DIR / f"malware_{i}.bin"
        path.write_bytes(data)
        rows.append({"path": str(path), "label": 1})

    # Malware samples in suspicious locations (for persistence detection)
    suspicious_dirs = ["/tmp", "/dev/shm", "/var/tmp"]
    for i in range(30):
        data = malware_blob()
        dir_path = Path(suspicious_dirs[i % len(suspicious_dirs)]) / f"mal_{i}.bin"
        try:
            dir_path.parent.mkdir(parents=True, exist_ok=True)
            dir_path.write_bytes(data)
            rows.append({"path": str(dir_path), "label": 1})
        except PermissionError:
            # Fallback to data dir
            path = MALWARE_DIR / f"mal_loc_{i}.bin"
            path.write_bytes(data)
            rows.append({"path": str(path), "label": 1})

    with open(CSV_PATH, "w", newline="") as fh:
        import csv

        writer = csv.DictWriter(fh, fieldnames=["path", "label"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated {len(rows)} samples.")
    print(f"Clean:    {CLEAN_DIR}")
    print(f"Malware:  {MALWARE_DIR}")
    print(f"CSV:      {CSV_PATH}")


if __name__ == "__main__":
    main()
