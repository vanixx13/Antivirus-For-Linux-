"""ML Antivirus package."""
from .config import (
    BASE_DIR,
    HYBRID_ANALYSIS_API_KEY,
    LOG_FILE,
    LOG_LEVEL,
    MAX_FILE_SIZE_MB,
    MODEL_PATH,
    QUARANTINE_DIR,
    THREAT_THRESHOLD,
    TRAINING_DATA,
    VIRUSTOTAL_API_KEY,
)
from .detector import MalwareDetector
from .features import FEATURE_ORDER, extract_features, feature_vector

__all__ = [
    "MalwareDetector",
    "extract_features",
    "feature_vector",
    "FEATURE_ORDER",
    "VIRUSTOTAL_API_KEY",
    "HYBRID_ANALYSIS_API_KEY",
    "MODEL_PATH",
    "THREAT_THRESHOLD",
    "MAX_FILE_SIZE_MB",
    "QUARANTINE_DIR",
    "LOG_FILE",
    "LOG_LEVEL",
    "BASE_DIR",
    "TRAINING_DATA",
]
