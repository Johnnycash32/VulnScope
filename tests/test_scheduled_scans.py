from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient


def test_scheduled_scan_rejects_unverified_target(
    client: TestClient, register: Any
) -> None:
    reg = register()
    target = client.post(
        "/targets",
        json={"url": "https://93.184.216.34", "verification_method": "file"},
        headers=reg["headers"],
    )
    assert target.status_code == 201, target.text

    response = client.post(
        "/scheduled-scans",
        json={
            "target_id": target.json()["target_id"],
            "name": "nightly",
            "cron_expression": "0 2 * * *",
        },
        headers=reg["headers"],
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "Target not verified"
