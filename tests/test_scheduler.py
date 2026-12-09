from __future__ import annotations

from fastapi.testclient import TestClient

import app.main as app_main


def test_app_lifespan_starts_and_stops_scheduler(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(app_main, "get_scheduler", lambda: calls.append("start"))
    monkeypatch.setattr(app_main, "shutdown_scheduler", lambda: calls.append("stop"))

    with TestClient(app_main.create_app()):
        assert calls == ["start"]

    assert calls == ["start", "stop"]
