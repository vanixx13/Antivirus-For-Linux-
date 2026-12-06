"""Simple obfuscation helpers for secrets.

These are *obscurity* controls, not cryptography. They make an API key
invisible at a casual glance in source/config files, but the key still
exists in memory while the program runs. Real protection comes from:

- never committing .env (gitignored),
- chmod 600 on .env,
- passing secrets via environment at launch time.

Two layers are provided:
1. XOR with a repeating key + base64  — hides the key text.
2. Split-key — the key is stored in two parts that are combined at runtime.
"""
from __future__ import annotations

import base64
import os
from typing import Tuple

_XOR_KEY = b"ryoku-av-obfuscation-v1"


def xor_encrypt(plaintext: str, key: bytes = _XOR_KEY) -> str:
    """XOR-encrypt a string and return base64."""
    data = plaintext.encode("utf-8")
    encrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(encrypted).decode("ascii")


def xor_decrypt(ciphertext: str, key: bytes = _XOR_KEY) -> str:
    """Decrypt a base64 XOR-encrypted string back to plaintext."""
    data = base64.b64decode(ciphertext.encode("ascii"))
    decrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return decrypted.decode("utf-8")


def split_key(secret: str) -> Tuple[str, str]:
    """Split a secret into two parts; neither part alone reveals the key."""
    half = (len(secret) + 1) // 2
    return secret[:half], secret[half:]


def join_key(part_a: str, part_b: str) -> str:
    return part_a + part_b


def obfuscate_env_key(env_var: str = "VIRUSTOTAL_API_KEY") -> str:
    """Read an env var and return its obfuscated form (or empty string)."""
    secret = os.getenv(env_var, "")
    if not secret:
        return ""
    return xor_encrypt(secret)


def deobfuscate(obfuscated: str) -> str:
    """De-obfuscate a previously obfuscated string."""
    if not obfuscated:
        return ""
    return xor_decrypt(obfuscated)
