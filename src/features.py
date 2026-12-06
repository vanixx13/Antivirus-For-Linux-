"""Feature extraction for ML-based malware detection on Linux.

Extracts static, lightweight features from a file without executing it:
- file size, entropy, extension
- ELF header info (for Linux executables/libraries)
- shebang scripts, suspicious strings
- system persistence indicators (cron, systemd, SSH keys, LD_PRELOAD)
- byte histogram moments

All features are numeric and safe to compute on untrusted files.
"""
from __future__ import annotations

import math
import os
import re
import stat
from pathlib import Path
from typing import Dict, List

# --------------------------------------------------------------------------- #
# Linux-specific suspicious strings (heuristic, not definitive)
# --------------------------------------------------------------------------- #
SUSPICIOUS_STRINGS = [
    # Reverse shells / network
    b"bash -i",
    b"/dev/tcp/",
    b"nc -e",
    b"ncat -e",
    b"socat",
    b"python -c",
    b"python3 -c",
    b"perl -e",
    b"ruby -rsocket",
    b"php -r",
    b"exec 5<>/dev/tcp",
    b"mkfifo",
    b"/bin/sh -i",
    b"0>&1",
    b"1>&0",
    # Cryptominers
    b"stratum",
    b"xmrig",
    b"minerd",
    b"cpuminer",
    b"cryptonight",
    b"monero",
    b"nicehash",
    b"pool.",
    # Persistence / autostart
    b"crontab",
    b"/etc/cron",
    b"/etc/init.d",
    b"systemctl",
    b"systemd",
    b".bashrc",
    b".profile",
    b".bash_profile",
    b"/etc/rc.local",
    b"/etc/profile.d",
    b"authorized_keys",
    b"ssh-rsa",
    b"ssh-ed25519",
    # Privilege escalation / rootkit
    b"LD_PRELOAD",
    b"ld.so.preload",
    b"setuid",
    b"setgid",
    b"chattr +i",
    b"insmod",
    b"rmmod",
    b"modprobe",
    b"/proc/kallsyms",
    b"ptrace",
    b"ptrace_attach",
    # Download / dropper
    b"wget ",
    b"curl ",
    b"fetch ",
    b"tftp",
    b"ftpget",
    b"base64 -d",
    b"base64 --decode",
    b"openssl enc",
    b"dd if=",
    # Web shells
    b"eval(",
    b"exec(",
    b"system(",
    b"passthru",
    b"shell_exec",
    b"assert(",
    b"preg_replace",
    b"base64_decode",
    b"gzinflate",
    b"str_rot13",
    # Obfuscation / packing
    b"upx",
    b"packed",
    # Ransomware
    b"ransom",
    b"encrypt",
    b"decrypt",
    b"bitcoin",
    b"wallet",
    b"onion",
    b"tor",
    # Anti-forensics
    b"rm -rf",
    b"shred",
    b"history -c",
    b"unset HISTFILE",
    b"HISTSIZE=0",
    b"truncate",
    # Suspicious network
    b"socket",
    b"connect",
    b"bind(",
    b"listen(",
    b"accept(",
    b"reverse",
    # Keylogging / spying
    b"keylog",
    b"xinput",
    b"xdotool",
    b"scrot",
    b"screenshot",
    # Container escape
    b"docker.sock",
    b"/var/run/docker",
    b"nsenter",
    b"unshare",
    # Common malware names
    b"mirai",
    b"gafgyt",
    b"bashlite",
    b"tsunami",
    b"kaiten",
    b"zmap",
    b"masscan",
]

# Common suspicious file extensions on Linux
SUSPICIOUS_EXTENSIONS = {
    ".sh", ".bash", ".py", ".pyc", ".pl", ".rb", ".php", ".js",
    ".elf", ".so", ".ko", ".bin", ".run", ".out",
    ".service", ".timer", ".socket", ".target",
    ".cron", ".conf",
}

# ELF magic bytes
ELF_MAGIC = b"\x7fELF"

# Shebang patterns
SHEBANG_PATTERNS = [
    b"#!/bin/sh",
    b"#!/bin/bash",
    b"#!/usr/bin/env",
    b"#!/usr/bin/python",
    b"#!/usr/bin/perl",
    b"#!/usr/bin/ruby",
    b"#!/usr/bin/php",
    b"#!/bin/dash",
    b"#!/bin/zsh",
]


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of byte data (0 = uniform/low, 8 = high randomness)."""
    if not data:
        return 0.0
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def byte_histogram_moments(data: bytes) -> List[float]:
    """Mean and standard deviation of byte-value histogram."""
    if not data:
        return [0.0, 0.0]
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    probs = [c / length for c in counts]
    mean = sum(i * p for i, p in enumerate(probs))
    variance = sum(((i - mean) ** 2) * p for i, p in enumerate(probs))
    return [mean, math.sqrt(variance)]


def count_suspicious_strings(data: bytes) -> int:
    """Count occurrences of suspicious byte strings."""
    data_lower = data.lower()
    return sum(1 for s in SUSPICIOUS_STRINGS if s in data_lower)


def extract_elf_features(data: bytes) -> Dict[str, float]:
    """Lightweight ELF header inspection without external libs.

    Returns a dict of numeric features. Safe — no parsing of arbitrary
    structures beyond well-known offsets.
    """
    features = {
        "is_elf": 0.0,
        "elf_class": 0.0,       # 32/64 bit
        "elf_type": 0.0,        # ET_EXEC, ET_DYN, ET_REL
        "elf_machine": 0.0,     # x86, x86-64, ARM, etc.
        "num_sections": 0.0,
        "has_interp": 0.0,      # dynamic linker
        "has_textrel": 0.0,     # writable text segment
        "is_stripped": 0.0,     # no symbol table
        "has_rpath": 0.0,       # RPATH/RUNPATH
        "entry_point": 0.0,
        "is_shared_lib": 0.0,
        "has_stack_exec": 0.0,  # executable stack
    }

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return features

    features["is_elf"] = 1.0

    try:
        ei_class = data[4]  # 1=32bit, 2=64bit
        features["elf_class"] = float(ei_class)

        ei_data = data[5]  # 1=little, 2=big
        endian = "little" if ei_data == 1 else "big"

        # e_type at offset 16 (2 bytes)
        e_type = int.from_bytes(data[16:18], endian)
        features["elf_type"] = float(e_type)
        features["is_shared_lib"] = 1.0 if e_type == 3 else 0.0  # ET_DYN

        # e_machine at offset 18 (2 bytes)
        e_machine = int.from_bytes(data[18:20], endian)
        features["elf_machine"] = float(e_machine)

        # e_entry at offset 24 (32-bit) or 24 (64-bit, 8 bytes)
        if ei_class == 2:  # 64-bit
            e_entry = int.from_bytes(data[24:32], endian)
            e_phoff = int.from_bytes(data[32:40], endian)
            e_shoff = int.from_bytes(data[40:48], endian)
            e_phentsize = int.from_bytes(data[54:56], endian)
            e_phnum = int.from_bytes(data[56:58], endian)
            e_shentsize = int.from_bytes(data[58:60], endian)
            e_shnum = int.from_bytes(data[60:62], endian)
        else:  # 32-bit
            e_entry = int.from_bytes(data[24:28], endian)
            e_phoff = int.from_bytes(data[28:32], endian)
            e_shoff = int.from_bytes(data[32:36], endian)
            e_phentsize = int.from_bytes(data[42:44], endian)
            e_phnum = int.from_bytes(data[44:46], endian)
            e_shentsize = int.from_bytes(data[46:48], endian)
            e_shnum = int.from_bytes(data[48:50], endian)

        features["entry_point"] = float(e_entry)
        features["num_sections"] = float(e_shnum)

        # Parse program headers for suspicious segments
        for i in range(e_phnum):
            ph_off = e_phoff + i * e_phentsize
            if ph_off + e_phentsize > len(data):
                break

            if ei_class == 2:  # 64-bit
                p_type = int.from_bytes(data[ph_off:ph_off + 4], endian)
                p_flags = int.from_bytes(data[ph_off + 4:ph_off + 8], endian)
                p_vaddr = int.from_bytes(data[ph_off + 16:ph_off + 24], endian)
            else:  # 32-bit
                p_type = int.from_bytes(data[ph_off:ph_off + 4], endian)
                p_offset = int.from_bytes(data[ph_off + 4:ph_off + 8], endian)
                p_vaddr = int.from_bytes(data[ph_off + 8:ph_off + 12], endian)
                p_flags = int.from_bytes(data[ph_off + 24:ph_off + 28], endian)

            # PT_INTERP (3) = dynamic linker
            if p_type == 3:
                features["has_interp"] = 1.0

            # PT_GNU_STACK (0x6474e551) - check if executable
            if p_type == 0x6474e551:
                if p_flags & 0x1:  # PF_X
                    features["has_stack_exec"] = 1.0

            # Check for writable + executable segments (textrel)
            if p_type == 1:  # PT_LOAD
                if (p_flags & 0x1) and (p_flags & 0x2):  # PF_X | PF_W
                    features["has_textrel"] = 1.0

        # Check for stripped (no .symtab section)
        # Heuristic: look for ".symtab" string in section headers area
        if b".symtab" not in data:
            features["is_stripped"] = 1.0

        # Check for RPATH/RUNPATH
        if b"RPATH" in data or b"RUNPATH" in data:
            features["has_rpath"] = 1.0

    except (ValueError, IndexError, struct.error if False else Exception):
        pass

    return features


def extract_shebang_features(data: bytes) -> Dict[str, float]:
    """Detect and analyze shebang scripts."""
    features = {
        "is_script": 0.0,
        "has_shebang": 0.0,
        "shebang_type": 0.0,
        "script_lines": 0.0,
    }

    if not data:
        return features

    # Check for shebang
    if data[:2] == b"#!":
        features["is_script"] = 1.0
        features["has_shebang"] = 1.0

        # Identify interpreter
        first_line = data.split(b"\n", 1)[0].lower()
        if b"python" in first_line:
            features["shebang_type"] = 1.0
        elif b"bash" in first_line or b"sh" in first_line:
            features["shebang_type"] = 2.0
        elif b"perl" in first_line:
            features["shebang_type"] = 3.0
        elif b"ruby" in first_line:
            features["shebang_type"] = 4.0
        elif b"php" in first_line:
            features["shebang_type"] = 5.0
        else:
            features["shebang_type"] = 6.0

    # Count lines (for script complexity)
    features["script_lines"] = float(data.count(b"\n"))

    return features


def extract_persistence_features(file_path: str | Path, data: bytes) -> Dict[str, float]:
    """Check if file is in a system persistence location."""
    features = {
        "in_cron": 0.0,
        "in_systemd": 0.0,
        "in_ssh": 0.0,
        "in_profile": 0.0,
        "in_ld_preload": 0.0,
        "is_hidden": 0.0,
        "is_setuid": 0.0,
        "is_setgid": 0.0,
        "in_temp": 0.0,
        "in_dev_shm": 0.0,
    }

    path_str = str(file_path).lower()
    path_obj = Path(file_path)

    # Persistence locations
    if "/cron" in path_str or "/crontab" in path_str:
        features["in_cron"] = 1.0
    if "/systemd/" in path_str or ".service" in path_str:
        features["in_systemd"] = 1.0
    if "/.ssh/" in path_str or "authorized_keys" in path_str:
        features["in_ssh"] = 1.0
    if ".bashrc" in path_str or ".profile" in path_str or "/profile.d/" in path_str:
        features["in_profile"] = 1.0
    if "ld.so.preload" in path_str or "ld_preload" in path_str:
        features["in_ld_preload"] = 1.0
    if "/tmp/" in path_str or "/var/tmp/" in path_str:
        features["in_temp"] = 1.0
    if "/dev/shm/" in path_str:
        features["in_dev_shm"] = 1.0

    # Hidden file
    if path_obj.name.startswith("."):
        features["is_hidden"] = 1.0

    # Setuid/setgid
    try:
        mode = path_obj.stat().st_mode
        if mode & stat.S_ISUID:
            features["is_setuid"] = 1.0
        if mode & stat.S_ISGID:
            features["is_setgid"] = 1.0
    except (OSError, ValueError):
        pass

    return features


def extract_features(file_path: str | Path) -> Dict[str, float | int]:
    """Extract a flat feature vector from a file.

    Returns a dict of feature_name -> value. All values are numeric.
    """
    path = Path(file_path)
    features: Dict[str, float | int] = {}

    try:
        data = path.read_bytes()
    except OSError:
        return {
            "file_size": 0,
            "entropy": 0.0,
            "hist_mean": 0.0,
            "hist_std": 0.0,
            "suspicious_strings": 0,
            "is_elf": 0,
            "elf_class": 0,
            "elf_type": 0,
            "elf_machine": 0,
            "num_sections": 0,
            "has_interp": 0,
            "has_textrel": 0,
            "is_stripped": 0,
            "has_rpath": 0,
            "entry_point": 0,
            "is_shared_lib": 0,
            "has_stack_exec": 0,
            "is_script": 0,
            "has_shebang": 0,
            "shebang_type": 0,
            "script_lines": 0,
            "in_cron": 0,
            "in_systemd": 0,
            "in_ssh": 0,
            "in_profile": 0,
            "in_ld_preload": 0,
            "is_hidden": 0,
            "is_setuid": 0,
            "is_setgid": 0,
            "in_temp": 0,
            "in_dev_shm": 0,
            "suspicious_ext": 0,
        }

    features["file_size"] = len(data)
    features["entropy"] = shannon_entropy(data)
    hist_mean, hist_std = byte_histogram_moments(data)
    features["hist_mean"] = hist_mean
    features["hist_std"] = hist_std
    features["suspicious_strings"] = count_suspicious_strings(data)

    elf = extract_elf_features(data)
    features.update(elf)

    shebang = extract_shebang_features(data)
    features.update(shebang)

    persist = extract_persistence_features(file_path, data)
    features.update(persist)

    ext = path.suffix.lower()
    features["suspicious_ext"] = 1 if ext in SUSPICIOUS_EXTENSIONS else 0

    return features


FEATURE_ORDER: List[str] = [
    "file_size",
    "entropy",
    "hist_mean",
    "hist_std",
    "suspicious_strings",
    "is_elf",
    "elf_class",
    "elf_type",
    "elf_machine",
    "num_sections",
    "has_interp",
    "has_textrel",
    "is_stripped",
    "has_rpath",
    "entry_point",
    "is_shared_lib",
    "has_stack_exec",
    "is_script",
    "has_shebang",
    "shebang_type",
    "script_lines",
    "in_cron",
    "in_systemd",
    "in_ssh",
    "in_profile",
    "in_ld_preload",
    "is_hidden",
    "is_setuid",
    "is_setgid",
    "in_temp",
    "in_dev_shm",
    "suspicious_ext",
]


def feature_vector(features: Dict[str, float | int]) -> List[float]:
    """Return features in a fixed order suitable for ML input."""
    return [float(features.get(name, 0)) for name in FEATURE_ORDER]
