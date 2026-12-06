"""Configuration for ML Antivirus.

Reads all secrets from environment variables (loaded from .env).
Never hard-codes API keys — .env is gitignored and must not be committed.
"""
from __future__ import annotations

import os
from pathlib import Path

# Try to load python-dotenv if available; otherwise skip gracefully.
try:
    from dotenv import load_dotenv  # type: ignore

    # Load .env from the project root (one level up from src/)
    _env_path = Path(__file__).resolve().parents[1] / ".env"
    if _env_path.exists():
        load_dotenv(_env_path)
except ImportError:
    pass

BASE_DIR = Path(__file__).resolve().parents[1]

# --- API keys (from environment / .env) ---
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
HYBRID_ANALYSIS_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "")

# --- Paths ---
MODEL_PATH = BASE_DIR / os.getenv("MODEL_PATH", "models/av_model.joblib")
VECTORIZER_PATH = BASE_DIR / os.getenv("VECTORIZER_PATH", "models/vectorizer.joblib")
TRAINING_DATA = BASE_DIR / os.getenv("TRAINING_DATA", "data/training_samples.csv")
QUARANTINE_DIR = BASE_DIR / os.getenv("QUARANTINE_DIR", "quarantine")
LOG_FILE = BASE_DIR / os.getenv("LOG_FILE", "av.log")

# --- Scan settings ---
try:
    MAX_FILE_SIZE_MB = int(os.getenv("MAX_FILE_SIZE_MB", "100"))
except ValueError:
    MAX_FILE_SIZE_MB = 100

try:
    THREAT_THRESHOLD = float(os.getenv("THREAT_THRESHOLD", "0.60"))
except ValueError:
    THREAT_THRESHOLD = 0.60

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# Ensure directories exist
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
TRAINING_DATA.parent.mkdir(parents=True, exist_ok=True)

__all__ = [
    "VIRUSTOTAL_API_KEY",
    "HYBRID_ANALYSIS_API_KEY",
    "MODEL_PATH",
    "VECTORIZER_PATH",
    "TRAINING_DATA",
    "QUARANTINE_DIR",
    "LOG_FILE",
    "MAX_FILE_SIZE_MB",
    "THREAT_THRESHOLD",
    "LOG_LEVEL",
    "BASE_DIR",
]
