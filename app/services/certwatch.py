from __future__ import annotations

from datetime import datetime
from typing import Any

import requests

from app.core.config import get_settings


def _compute_grade(status: str, days: int | None, proto: str, bits: int) -> str:
    """Assign a basic SSL grade (A+, A, B, C, F) from cert health, protocol, key."""
    if status in ("error", "expired"):
        return "F"
    if days is not None and days < 0:
        return "F"
    grade = "A"
    if "TLSv1.3" in proto:
        grade = "A+"
    elif "TLSv1.2" in proto:
        grade = "A"
    elif "TLSv1.1" in proto or "TLSv1.0" in proto:
        grade = "C"
    elif "SSL" in proto:
        return "F"
    if bits and bits < 128 and grade in ("A", "A+"):
        grade = "B"
    if days is not None and days < 14 and grade in ("A+", "A"):
        grade = "B"
    return grade


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def check_certificate(domain: str) -> dict[str, Any]:
    """Check a domain's SSL/TLS certificate via the CertWatch API.

    Calls the external CertWatch service (POST /v1/ssl/check) and maps its
    response to the dict VulnScope expects:
    domain, issuer, expiry_date, status, days_remaining, ssl_grade, error.
    """
    settings = get_settings()
    result: dict[str, Any] = {
        "domain": domain,
        "issuer": None,
        "expiry_date": None,
        "status": "unknown",
        "days_remaining": None,
        "ssl_grade": "—",
        "error": None,
    }

    if not settings.certwatch_api_key:
        result["status"] = "error"
        result["error"] = "CertWatch API key not configured (set CERTWATCH_API_KEY)"
        return result

    host = domain.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        resp = requests.post(
            f"{settings.certwatch_api_base}/v1/ssl/check",
            json={"domain": host, "port": 443},
            headers={"Authorization": f"Bearer {settings.certwatch_api_key}"},
            timeout=30,
        )
    except requests.RequestException as exc:
        result["status"] = "error"
        result["error"] = f"CertWatch API unreachable: {exc}"
        return result

    if resp.status_code != 200:
        result["status"] = "error"
        try:
            detail = resp.json().get("detail")
            result["error"] = f"CertWatch API error {resp.status_code}: {detail}"
        except Exception:  # noqa: BLE001
            result["error"] = f"CertWatch API error {resp.status_code}"
        return result

    data = resp.json()
    cert = data.get("certificate") or {}
    tls = data.get("tls") or {}
    cw_status = data.get("status", "unknown")
    days = cert.get("days_remaining")
    proto = tls.get("negotiated_version") or ""
    cipher = tls.get("cipher") or ()
    bits = 0
    try:
        if cipher and len(cipher) > 2:
            bits = cipher[2] or 0
    except Exception:  # noqa: BLE001
        bits = 0

    result["domain"] = data.get("domain", host)
    result["issuer"] = cert.get("issuer")
    result["expiry_date"] = _parse_iso(cert.get("not_after"))
    result["days_remaining"] = days

    if cw_status == "expired":
        result["status"] = "expired"
    elif cw_status == "valid":
        result["status"] = "expiring_soon" if (days is not None and days <= 14) else "valid"
    else:
        result["status"] = "error"
        result["error"] = data.get("error") or f"CertWatch status: {cw_status}"

    result["ssl_grade"] = _compute_grade(result["status"], days, proto, bits)
    return result