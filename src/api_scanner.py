"""External API scanner (optional).

Works only if user manually enters VirusTotal API key in .env.
The antivirus operates fully offline by default with no API keys required.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

import requests  # type: ignore

from .config import VIRUSTOTAL_API_KEY

VT_BASE = "https://www.virustotal.com/api/v3"


class ApiScanResult:
    def __init__(
        self,
        provider: str,
        file_path: str,
        malicious: int,
        suspicious: int,
        harmless: int,
        undetected: int,
        total: int,
        permalink: Optional[str] = None,
        raw: Optional[Dict] = None,
    ) -> None:
        self.provider = provider
        self.file_path = file_path
        self.malicious = malicious
        self.suspicious = suspicious
        self.harmless = harmless
        self.undetected = undetected
        self.total = total
        self.permalink = permalink
        self.raw = raw or {}

    @property
    def is_threat(self) -> bool:
        return self.malicious > 0 or self.suspicious > 0

    @property
    def threat_ratio(self) -> float:
        return (self.malicious + self.suspicious) / max(self.total, 1)

    def to_dict(self) -> Dict:
        return {
            "provider": self.provider,
            "file": self.file_path,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "harmless": self.harmless,
            "undetected": self.undetected,
            "total": self.total,
            "is_threat": self.is_threat,
            "threat_ratio": round(self.threat_ratio, 4),
            "permalink": self.permalink,
        }


def sha256(file_path: str | Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class VirusTotalScanner:
    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = api_key or VIRUSTOTAL_API_KEY
        self.session = requests.Session()
        if self.api_key:
            self.session.headers.update({"x-apikey": self.api_key})

    def available(self) -> bool:
        return bool(self.api_key)

    def scan_by_hash(self, file_path: str | Path) -> Optional[ApiScanResult]:
        """Search for file by hash in VirusTotal database (does not upload the file)."""
        if not self.available():
            return None
        digest = sha256(file_path)
        url = f"{VT_BASE}/files/{digest}"
        try:
            resp = self.session.get(url, timeout=30)
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
        except requests.RequestException:
            return None
        data = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return ApiScanResult(
            provider="virustotal",
            file_path=str(file_path),
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
            total=int(stats.get("total", 0)),
            permalink=f"https://www.virustotal.com/gui/file/{digest}",
            raw=attrs,
        )

    def upload_and_scan(self, file_path: str | Path) -> Optional[ApiScanResult]:
        """Upload file to VirusTotal for analysis."""
        if not self.available():
            return None
        from .config import MAX_FILE_SIZE_MB

        path = Path(file_path)
        if path.stat().st_size > MAX_FILE_SIZE_MB * 1024 * 1024:
            return None
        url = f"{VT_BASE}/files"
        try:
            with open(path, "rb") as fh:
                files = {"file": (path.name, fh)}
                resp = self.session.post(url, files=files, timeout=60)
            resp.raise_for_status()
        except requests.RequestException:
            return None
        data = resp.json()
        analysis_id = data.get("data", {}).get("id")
        if not analysis_id:
            return None
        import time

        for _ in range(10):
            time.sleep(3)
            try:
                ar = self.session.get(f"{VT_BASE}/analyses/{analysis_id}", timeout=30)
                ar.raise_for_status()
            except requests.RequestException:
                continue
            result = ar.json()
            status = result.get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                stats = result.get("data", {}).get("attributes", {}).get("stats", {})
                return ApiScanResult(
                    provider="virustotal",
                    file_path=str(file_path),
                    malicious=int(stats.get("malicious", 0)),
                    suspicious=int(stats.get("suspicious", 0)),
                    harmless=int(stats.get("harmless", 0)),
                    undetected=int(stats.get("undetected", 0)),
                    total=int(stats.get("total", 0)),
                    permalink=f"https://www.virustotal.com/gui/file/{sha256(path)}",
                    raw=result.get("data", {}).get("attributes", {}),
                )
        return None

    def scan(self, file_path: str | Path) -> Optional[ApiScanResult]:
        result = self.scan_by_hash(file_path)
        if result is not None:
            return result
        return self.upload_and_scan(file_path)


def scan_with_external_api(file_path: str | Path) -> Optional[ApiScanResult]:
    """Scan with VirusTotal if API key is configured. Otherwise None."""
    vt = VirusTotalScanner()
    if vt.available():
        return vt.scan(file_path)
    return None
