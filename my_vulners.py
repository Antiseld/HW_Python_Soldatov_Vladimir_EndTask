"""Vulners API v4 vulnerability checker."""

from __future__ import annotations

import os
from typing import Any

import requests


class VulnersAPIError(RuntimeError):
    """Raised when Vulners returns an error or cannot be reached."""


class VulnersChecker:
    """Check software/version vulnerability applicability with Vulners.

    The API key is read from the VULNERS_API_KEY environment variable unless
    passed explicitly to the constructor.
    """

    BASE_URL = "https://vulners.com"
    SOFTWARE_AUDIT_ENDPOINT = "/api/v4/audit/software"
    SEARCH_ENDPOINT = "/api/v3/search/lucene/"

    def __init__(self, api_key: str | None = None, timeout: int = 30) -> None:
        self.api_key = api_key or os.getenv("VULNERS_API_KEY")
        if not self.api_key:
            raise ValueError("Не задан API-ключ Vulners: переменная VULNERS_API_KEY.")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "X-Api-Key": self.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def _post(self, endpoint: str, payload: dict[str, Any]) -> Any:
        try:
            response = self.session.post(
                f"{self.BASE_URL}{endpoint}", json=payload, timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise VulnersAPIError(f"Ошибка соединения с Vulners: {exc}") from exc

        try:
            data = response.json()
        except ValueError:
            data = {}

        if not response.ok:
            details = data.get("message") or data.get("error") or response.text[:300]
            raise VulnersAPIError(f"Vulners API: HTTP {response.status_code}: {details}")
        return data

    @classmethod
    def _as_results(cls, payload: Any) -> list[dict[str, Any]]:
        """Normalize the API's bare-array and wrapped-array response forms."""
        if isinstance(payload, list):
            if not all(isinstance(item, dict) for item in payload):
                raise VulnersAPIError("Ответ Vulners содержит элементы неожиданного типа.")
            return payload
        if isinstance(payload, dict):
            for key in ("result", "data", "results", "items"):
                nested = payload.get(key)
                if isinstance(nested, (list, dict)):
                    return cls._as_results(nested)
            if any(key in payload for key in ("input", "vulnerabilities", "matched_criteria")):
                return [payload]
            keys = ", ".join(sorted(payload.keys())) or "нет"
            raise VulnersAPIError(
                f"Неожиданный JSON-ответ Vulners: объект с полями [{keys}]."
            )
        raise VulnersAPIError(
            f"Неожиданный тип ответа Vulners: {type(payload).__name__}."
        )

    def check_software(
        self,
        vendor: str,
        product: str,
        version: str,
        *,
        part: str = "a",
        match: str = "partial",
        catalog: str = "official",
    ) -> dict[str, Any]:
        """Return applicable advisories for one product/version.

        `part` is `a` for applications, `o` for operating systems, or `h` for
        hardware. `catalog="extended"` can find additional Vulners CPE matches,
        with a greater chance of false positives than the official NVD catalog.
        """
        vendor, product, version = vendor.strip(), product.strip(), version.strip()
        if not vendor or not product or not version:
            raise ValueError("Укажите производителя, продукт и версию ПО.")
        if part not in {"a", "o", "h"}:
            raise ValueError("part должен быть 'a', 'o' или 'h'.")
        if match not in {"partial", "full"}:
            raise ValueError("match должен быть 'partial' или 'full'.")
        if catalog not in {"official", "extended"}:
            raise ValueError("catalog должен быть 'official' или 'extended'.")

        software = {"part": part, "vendor": vendor, "product": product, "version": version}
        response = self._post(
            self.SOFTWARE_AUDIT_ENDPOINT,
            {
                "software": [software],
                "match": match,
                "catalog": catalog,
                "fields": [
                    "title",
                    "short_description",
                    "type",
                    "href",
                    "published",
                    "modified",
                    "ai_score",
                    "metrics",
                    "cvelist",
                ],
            },
        )
        results = self._as_results(response)
        if not results:
            return {
                "input": software,
                "matched": False,
                "matched_criteria": None,
                "fixed_version": None,
                "vulnerability_count": 0,
                "vulnerabilities": [],
                "message": "Vulners не вернул совпадение для этой записи ПО.",
            }

        result = results[0]
        vulnerabilities = result.get("vulnerabilities", [])
        return {
            **result,
            "matched": True,
            "vulnerability_count": len(vulnerabilities),
        }

    def check_linux_packages(
        self,
        os_name: str,
        os_version: str,
        packages: list[str],
        *,
        os_arch: str | None = None,
        include_unofficial: bool = False,
        include_candidates: bool = False,
        include_any_version: bool = False,
        cvelist_metrics: bool = True,
    ) -> dict[str, Any]:
        """Audit installed DEB/RPM/APK packages for a supported Linux distro.

        Each package string should contain its exact package-manager version,
        including an epoch when present, and optionally the architecture. For
        example: ``openssh-server 1:9.6p1-3ubuntu13.20 amd64``.
        """
        os_name = os_name.strip().lower()
        os_version = os_version.strip()
        if not os_name or not os_version:
            raise ValueError("Укажите имя и версию дистрибутива.")
        if not packages or any(not package.strip() for package in packages):
            raise ValueError("Передайте непустой список установленных пакетов.")

        payload: dict[str, Any] = {
            "osName": os_name,
            "osVersion": os_version,
            "packages": [package.strip() for package in packages],
            "includeUnofficial": include_unofficial,
            "includeCandidates": include_candidates,
            "includeAnyVersion": include_any_version,
            "cvelistMetrics": cvelist_metrics,
        }
        if os_arch:
            payload["osArch"] = os_arch.strip()

        response = self._post("/api/v4/audit/linux", payload)
        if not isinstance(response, dict):
            raise VulnersAPIError("Неожиданный формат ответа Vulners Linux Audit.")
        result = response.get("result", response)
        if not isinstance(result, dict):
            raise VulnersAPIError("Неожиданная структура результата Vulners Linux Audit.")
        return result

    def search(self, query: str, *, skip: int = 0, size: int = 20) -> dict[str, Any]:
        """Run a raw Vulners Lucene search, for example `CVE-2024-21762`."""
        if not query.strip():
            raise ValueError("Поисковый запрос не должен быть пустым.")
        if skip < 0 or size < 1:
            raise ValueError("skip должен быть >= 0, а size — > 0.")
        response = self._post(
            self.SEARCH_ENDPOINT,
            {"query": query, "skip": skip, "size": size},
        )
        if not isinstance(response, dict):
            raise VulnersAPIError("Неожиданный формат ответа Vulners для поиска.")
        return response
