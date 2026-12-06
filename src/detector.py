"""Локальный ML-детектор вредоносного ПО (фокус на Linux).

Работает полностью офлайн — никаких внешних ключей и API не требуется.
Уровни защиты:
1. Сигнатурный уровень — SHA-256 хеш против локальной базы signatures.json
2. ML/эвристика — RandomForest (scikit-learn) или встроенная эвристика
   с расширенным анализом ELF-заголовков Linux
3. Linux-специфичные проверки — cron, systemd, SSH-ключи, LD_PRELOAD,
   setuid/setgid, /dev/shm, скрытые файлы
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import pickle
import stat
import struct
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import MODEL_PATH, THREAT_THRESHOLD
from .features import FEATURE_ORDER, extract_features, feature_vector

# --------------------------------------------------------------------------- #
# Сигнатурный уровень (локальная база угроз)
# --------------------------------------------------------------------------- #
SIGNATURES_PATH = MODEL_PATH.parent / "signatures.json"


def sha256_file(file_path: str | Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SignatureDB:
    """Локальная база хешей известных угроз."""

    def __init__(self, path: str | Path = SIGNATURES_PATH) -> None:
        self.path = Path(path)
        self.hashes: set[str] = set()
        self.names: Dict[str, str] = {}
        self.types: Dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for entry in data:
                    digest = entry.get("sha256", "")
                    if not digest:
                        continue
                    digest = digest.lower()
                    self.hashes.add(digest)
                    self.names[digest] = entry.get("name", "unknown")
                    self.types[digest] = entry.get("type", "unknown")
            elif isinstance(data, dict):
                for digest in data.get("hashes", []):
                    digest = digest.lower()
                    self.hashes.add(digest)
                    self.names[digest] = data.get("names", {}).get(digest, "unknown")
                    self.types[digest] = data.get("types", {}).get(digest, "unknown")
        except (json.JSONDecodeError, OSError):
            pass

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entries = [
            {
                "sha256": digest,
                "name": self.names.get(digest, "unknown"),
                "type": self.types.get(digest, "unknown"),
            }
            for digest in sorted(self.hashes)
        ]
        self.path.write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")

    def add(self, file_path: str | Path, name: str | None = None, ftype: str | None = None) -> str:
        digest = sha256_file(file_path).lower()
        self.hashes.add(digest)
        if name:
            self.names[digest] = name
        if ftype:
            self.types[digest] = ftype
        self.save()
        return digest

    def contains(self, file_path: str | Path) -> Tuple[bool, str, str]:
        digest = sha256_file(file_path).lower()
        if digest in self.hashes:
            return True, self.names.get(digest, "unknown"), self.types.get(digest, "unknown")
        return False, "clean", "clean"

    def export(self, path: str | Path) -> None:
        path = Path(path)
        entries = [
            {
                "sha256": digest,
                "name": self.names.get(digest, "unknown"),
                "type": self.types.get(digest, "unknown"),
            }
            for digest in sorted(self.hashes)
        ]
        path.write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")

    def import_file(self, path: str | Path) -> int:
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        count = 0
        for entry in data:
            digest = entry.get("sha256", "").lower()
            if digest:
                self.hashes.add(digest)
                self.names[digest] = entry.get("name", "unknown")
                self.types[digest] = entry.get("type", "unknown")
                count += 1
        self.save()
        return count


# --------------------------------------------------------------------------- #
# ML-детектор
# --------------------------------------------------------------------------- #
_HEURISTIC_WEIGHTS: Dict[str, float] = {
    "entropy": 0.10,
    "suspicious_strings": 0.25,
    "suspicious_ext": 0.06,
    "is_elf": 0.06,
    "has_textrel": 0.08,
    "has_stack_exec": 0.08,
    "is_stripped": 0.03,
    "in_cron": 0.12,
    "in_systemd": 0.10,
    "in_ssh": 0.08,
    "in_ld_preload": 0.15,
    "is_setuid": 0.10,
    "is_setgid": 0.06,
    "in_temp": 0.06,
    "in_dev_shm": 0.10,
    "is_hidden": 0.04,
    "script_lines": 0.02,
}


class MalwareDetector:
    """Локальный детектор: сигнатуры + ML/эвристика с Linux ELF-анализом."""

    def __init__(self, model_path: str | Path | None = None) -> None:
        self.model_path = Path(model_path) if model_path else MODEL_PATH
        self.model = None
        self._trained = False
        self.signatures = SignatureDB()
        self._load_model()

    # -- модель -------------------------------------------------------- #
    def _load_model(self) -> None:
        if self.model_path.exists():
            try:
                with open(self.model_path, "rb") as fh:
                    self.model = pickle.load(fh)
                self._trained = True
            except Exception:
                self.model = None
                self._trained = False

    def save_model(self) -> None:
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.model_path, "wb") as fh:
            pickle.dump(self.model, fh)

    # -- обучение ------------------------------------------------------ #
    def train(self, samples: List[Tuple[str, int]]) -> None:
        X: List[List[float]] = []
        y: List[int] = []
        for path, label in samples:
            feats = self._extract_all_features(path)
            X.append([float(feats.get(name, 0)) for name in FEATURE_ORDER])
            y.append(label)

        try:
            from sklearn.ensemble import RandomForestClassifier  # type: ignore

            clf = RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced")
            clf.fit(X, y)
            self.model = clf
            self._trained = True
            self.save_model()
        except ImportError:
            self.model = self._train_heuristic(X, y)
            self._trained = True
            self.save_model()

    def _train_heuristic(self, X: List[List[float]], y: List[int]) -> Dict:
        n_features = len(X[0]) if X else len(FEATURE_ORDER)
        clean_rows: List[List[float]] = []
        mal_rows: List[List[float]] = []
        for row, label in zip(X, y):
            (mal_rows if label == 1 else clean_rows).append(row)

        def col_mean(col_idx: int, rows: List[List[float]]) -> float:
            if not rows:
                return 0.0
            return sum(r[col_idx] for r in rows) / len(rows)

        return {
            "clean": [col_mean(i, clean_rows) for i in range(n_features)],
            "malware": [col_mean(i, mal_rows) for i in range(n_features)],
            "p_clean": len(clean_rows) / max(len(X), 1),
            "p_malware": len(mal_rows) / max(len(X), 1),
        }

    # -- признаки ------------------------------------------------------ #
    def _extract_all_features(self, file_path: str | Path) -> Dict:
        return extract_features(file_path)

    def _feature_vector(self, feats: Dict) -> List[float]:
        return [float(feats.get(name, 0)) for name in FEATURE_ORDER]

    # -- предсказание -------------------------------------------------- #
    def predict_proba(self, file_path: str | Path) -> float:
        feats = self._extract_all_features(file_path)
        x = [self._feature_vector(feats)]

        if self.model is None:
            return self._heuristic_score(feats)

        try:
            from sklearn.base import ClassifierMixin  # type: ignore

            if isinstance(self.model, ClassifierMixin):
                proba = self.model.predict_proba(x)[0]
                return float(proba[1]) if len(proba) > 1 else float(proba[0])
        except ImportError:
            pass

        return self._heuristic_score(feats)

    def predict(self, file_path: str | Path, threshold: float | None = None) -> bool:
        threshold = THREAT_THRESHOLD if threshold is None else threshold
        return self.predict_proba(file_path) >= threshold

    def _heuristic_score(self, feats: Dict) -> float:
        score = 0.0

        entropy = float(feats.get("entropy", 0))
        score += min(entropy / 8.0, 1.0) * _HEURISTIC_WEIGHTS["entropy"]

        susp_strings = int(feats.get("suspicious_strings", 0))
        score += min(susp_strings / 8.0, 1.0) * _HEURISTIC_WEIGHTS["suspicious_strings"]

        if int(feats.get("suspicious_ext", 0)):
            score += _HEURISTIC_WEIGHTS["suspicious_ext"]

        if int(feats.get("is_elf", 0)):
            score += _HEURISTIC_WEIGHTS["is_elf"]

        if int(feats.get("has_textrel", 0)):
            score += _HEURISTIC_WEIGHTS["has_textrel"]

        if int(feats.get("has_stack_exec", 0)):
            score += _HEURISTIC_WEIGHTS["has_stack_exec"]

        if int(feats.get("is_stripped", 0)):
            score += _HEURISTIC_WEIGHTS["is_stripped"]

        for key in ("in_cron", "in_systemd", "in_ssh", "in_ld_preload", "is_setuid",
                    "is_setgid", "in_temp", "in_dev_shm", "is_hidden"):
            if int(feats.get(key, 0)):
                score += _HEURISTIC_WEIGHTS.get(key, 0.05)

        script_lines = int(feats.get("script_lines", 0))
        if script_lines > 50:
            score += _HEURISTIC_WEIGHTS["script_lines"]

        # Bonus for files in /dev/shm (common malware staging)
        if int(feats.get("in_dev_shm", 0)):
            score += 0.05

        # Bonus for multiple suspicious indicators (compound threat)
        if susp_strings >= 3:
            score += 0.10
        if susp_strings >= 5:
            score += 0.10
        if susp_strings >= 8:
            score += 0.10

        # Bonus for setuid + suspicious strings
        if int(feats.get("is_setuid", 0)) and susp_strings > 3:
            score += 0.10

        # Bonus for reverse shell indicators
        if int(feats.get("is_script", 0)) and susp_strings >= 5:
            score += 0.15

        # Bonus for ELF in temp/dev/shm
        if int(feats.get("is_elf", 0)) and (int(feats.get("in_temp", 0)) or int(feats.get("in_dev_shm", 0))):
            score += 0.15

        # Bonus for persistence + suspicious strings
        if (int(feats.get("in_cron", 0)) or int(feats.get("in_systemd", 0)) or int(feats.get("in_profile", 0))) and susp_strings >= 3:
            score += 0.15

        return min(score, 1.0)

    # -- сканирование -------------------------------------------------- #
    def scan_file(self, file_path: str | Path) -> Dict:
        path = Path(file_path)
        exists = path.exists()

        result: Dict = {
            "file": str(path),
            "name": path.name,
            "exists": exists,
            "size": path.stat().st_size if exists else 0,
            "threat_probability": 0.0,
            "is_threat": False,
            "threat_reason": "clean",
            "signature_match": None,
            "signature_name": None,
            "signature_type": None,
            "features": {},
            "elf_info": {},
        }

        if not exists:
            return result

        # 1. Сигнатуры
        sig_found, sig_name, sig_type = self.signatures.contains(path)
        if sig_found:
            result["is_threat"] = True
            result["threat_probability"] = 1.0
            result["threat_reason"] = "signature"
            result["signature_match"] = True
            result["signature_name"] = sig_name
            result["signature_type"] = sig_type
            result["features"] = self._extract_all_features(path)
            result["elf_info"] = {k: v for k, v in result["features"].items() if k.startswith(("is_elf", "elf_", "has_", "is_", "in_", "shebang", "script"))}
            return result

        # 2. ML / эвристика
        proba = self.predict_proba(path)
        result["threat_probability"] = round(proba, 4)
        result["is_threat"] = proba >= THREAT_THRESHOLD
        result["threat_reason"] = "ml" if result["is_threat"] else "clean"
        result["features"] = self._extract_all_features(path)
        result["elf_info"] = {k: v for k, v in result["features"].items() if k.startswith(("is_elf", "elf_", "has_", "is_", "in_", "shebang", "script"))}
        return result

    def scan_directory(self, directory: str | Path, recursive: bool = True) -> List[Dict]:
        results: List[Dict] = []
        dir_path = Path(directory)
        pattern = "**/*" if recursive else "*"
        for entry in dir_path.glob(pattern):
            if entry.is_file() and not entry.is_symlink():
                try:
                    results.append(self.scan_file(entry))
                except (OSError, PermissionError):
                    continue
        results.sort(key=lambda r: r["threat_probability"], reverse=True)
        return results

    # -- сигнатуры ----------------------------------------------------- #
    def add_signature(self, file_path: str | Path, name: str | None = None, ftype: str | None = None) -> str:
        return self.signatures.add(file_path, name, ftype)
