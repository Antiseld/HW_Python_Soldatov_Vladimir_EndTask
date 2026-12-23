"""Minimal VirusTotal API v3 client for IP, domain, and file reports."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests


class VirusTotalError(RuntimeError):
    """Base error for VirusTotal API problems."""


class VirusTotalNotFound(VirusTotalError):
    """The requested indicator is not present in VirusTotal's dataset."""


class MyVirusTotal:
    """Query VirusTotal API v3 using the API-KEY-VT environment variable.

    File lookup is hash-only by default. Set upload_if_unknown=True to submit an
    unknown file (up to 32 MB) for scanning. Public file uploads may be shared
    with VirusTotal's community, so do not upload confidential files.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"
    MAX_UPLOAD_BYTES = 32 * 1024 * 1024

    def __init__(self, api_key: str | None = None, timeout: int = 30) -> None:
        self.api_key = api_key or os.getenv("API-KEY-VT")
        if not self.api_key:
            raise ValueError("Не задан API-ключ: установите переменную окружения API-KEY-VT.")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": self.api_key, "accept": "application/json"})

    def _request(self, method: str, endpoint: str, **kwargs: Any) -> dict[str, Any]:
        url = endpoint if endpoint.startswith("https://") else f"{self.BASE_URL}/{endpoint.lstrip('/')}"
        request_timeout = kwargs.pop("timeout", self.timeout)
        try:
            response = self.session.request(method, url, timeout=request_timeout, **kwargs)
        except requests.RequestException as exc:
            raise VirusTotalError(f"Ошибка сети при обращении к VirusTotal: {exc}") from exc

        try:
            payload = response.json()
        except ValueError:
            payload = {}

        if response.status_code == 404:
            raise VirusTotalNotFound("Объект не найден в базе VirusTotal.")
        if not response.ok:
            details = payload.get("error", {}).get("message", response.text[:300])
            raise VirusTotalError(f"VirusTotal API вернул HTTP {response.status_code}: {details}")
        return payload

    def check_ip(self, ip_address: str) -> dict[str, Any]:
        """Return the VirusTotal IP address object for an IPv4 or IPv6 address."""
        normalized_ip = str(ipaddress.ip_address(ip_address.strip()))
        return self._request("GET", f"ip_addresses/{quote(normalized_ip, safe=':')}")["data"]

    def check_domain(self, domain: str) -> dict[str, Any]:
        """Return the VirusTotal domain object. Pass a domain, not a full URL."""
        normalized_domain = domain.strip().rstrip(".").lower()
        if not normalized_domain or "://" in normalized_domain or "/" in normalized_domain:
            raise ValueError("Передайте доменное имя, например example.com, без http:// и пути.")
        return self._request("GET", f"domains/{quote(normalized_domain, safe='.-')}")["data"]

    def check_file(
        self,
        file_path: str | Path,
        *,
        upload_if_unknown: bool = False,
        wait_for_result: bool = False,
        poll_interval: int = 20,
        max_wait: int = 300,
    ) -> dict[str, Any]:
        """Look up a local file by SHA-256; optionally upload an unknown file.

        If uploaded, the API returns an analysis object. Set wait_for_result=True
        to poll the analysis endpoint until it completes or max_wait is reached.
        """
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Файл не найден: {path}")



        digest = hashlib.sha256()
        with path.open("rb") as file_handle:
            for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
                digest.update(chunk)
        sha256 = digest.hexdigest()

        try:
            return self._request("GET", f"files/{sha256}")["data"]
        except VirusTotalNotFound:
            if not upload_if_unknown:
                raise VirusTotalNotFound(
                    f"Файл с SHA-256 {sha256} не найден. Для отправки укажите upload_if_unknown=True."
                )

        size = path.stat().st_size
        if size > self.MAX_UPLOAD_BYTES:
            raise ValueError("Загрузка через этот метод поддерживается для файлов до 32 МБ.")

        with path.open("rb") as file_handle:
            payload = self._request(
                "POST",
                "files",
                files={"file": (path.name, file_handle)},
                timeout=max(self.timeout, 120),
            )
        analysis = payload["data"]
        if wait_for_result:
            return self.wait_for_analysis(
                analysis["id"], poll_interval=poll_interval, max_wait=max_wait
            )
        return analysis

    def get_analysis(self, analysis_id: str) -> dict[str, Any]:
        """Return a file or URL analysis object by its analysis ID."""
        return self._request("GET", f"analyses/{quote(analysis_id, safe='')}")["data"]

    def wait_for_analysis(
        self, analysis_id: str, *, poll_interval: int = 20, max_wait: int = 300
    ) -> dict[str, Any]:
        """Poll an analysis until it completes or the timeout is reached."""
        deadline = time.monotonic() + max_wait
        while True:
            analysis = self.get_analysis(analysis_id)
            status = analysis.get("attributes", {}).get("status")
            if status == "completed":
                return analysis
            if status in {"failed", "error"}:
                raise VirusTotalError(f"Анализ завершился со статусом: {status}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Анализ ещё не завершён. ID: {analysis_id}")
            time.sleep(max(1, poll_interval))

    def create_report(
        self,
        object_kind: str,
        value: str | Path,
        vt_object: dict[str, Any],
    ) -> dict[str, Any]:
        """Combine the submitted object details with its VirusTotal response."""
        object_info: dict[str, Any] = {
            "kind": object_kind,
            "value": str(value),
        }

        if object_kind.lower() == "file":
            path = Path(value)
            object_info["file_name"] = path.name
            if vt_object is not None:
                object_info["sha256"] = vt_object.get("id")
            if path.is_file():
                object_info["size_bytes"] = path.stat().st_size
        else:
            object_info["indicator"] = str(value)

        summary = self.detection_summary(vt_object)
        dangerous = summary["dangerous"]
        alert = {
            "dangerous": dangerous,
            "message": (
                f"ОПАСНО: {summary['malicious']} движок(ов) VirusTotal пометил(и) "
                f"объект {value} как вредоносный."
                if dangerous
                else None
            ),
        }
        report: dict[str, Any] = {
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "object": {"kind": object_kind, "value": str(value)},
            "alert": alert,
        }
        detailed_result = dangerous or summary["suspicious"] > 0
        if detailed_result:
            report["object"] = object_info
            report["detection_summary"] = summary
            report["virustotal"] = {
                "id": vt_object.get("id"),
                "type": vt_object.get("type"),
                "attributes": vt_object.get("attributes", {}),
            }
        else:
            report["detection_summary"] = {
                "status": summary["status"],
                "message": summary["message"],
            }
            report["virustotal"] = {"found": True}
        if dangerous:
            warnings.warn(alert["message"], RuntimeWarning, stacklevel=2)
        return report

    @staticmethod
    def save_report(report: dict[str, Any], output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file_handle:
            json.dump(report, file_handle, ensure_ascii=False, indent=2)
            file_handle.write("\n")
        return path

    @staticmethod
    def detection_summary(item: dict[str, Any]) -> dict[str, Any]:
        attributes = item.get("attributes", {})
        stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
        counts = {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "timeout": int(stats.get("timeout", 0)),
            "failure": int(stats.get("failure", 0)),
            "type_unsupported": int(stats.get("type-unsupported", 0)),
        }
        total = sum(counts.values())
        dangerous = counts["malicious"] > 0

        if dangerous:
            status = "dangerous"
            message = f"Опасный объект: {counts['malicious']} вредоносных вердикта."
        elif counts["suspicious"] > 0:
            status = "suspicious"
            message = f"Есть подозрительные вердикты: {counts['suspicious']}. Нужна ручная проверка."
        elif total == 0:
            status = "no_report"
            message = "Нет статистики анализа VirusTotal."
        elif counts["harmless"] > 0:
            status = "no_malicious_detections"
            message = "Вредоносных вердиктов нет; отсутствие обнаружений не гарантирует безопасность."
        else:
            status = "no_verdicts"
            message = "Движки не вынесли вердикт; данных для оценки недостаточно."

        return {
            **counts,
            "total_engines": total,
            "dangerous": dangerous,
            "status": status,
            "message": message,
        }
def make_report(vt, kind, value, check):
    try:
        vt_object = check()
        return vt.create_report(kind, value, vt_object)
    except VirusTotalNotFound as error:
        summary = {
            "status": "no_report",
            "message": "Объект не найден в базе VirusTotal.",
        }
    except FileNotFoundError as error:
        summary = {
            "status": "no_report",
            "message": "Файл не найден на диске.",
        }

        return {
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "object": {"kind": kind, "value": str(value)},
            "detection_summary": summary,
            "alert": {"dangerous": False, "message": None},
            "virustotal": {"found": False, "message": str(error)},
        }
