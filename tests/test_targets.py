from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.services import ownership


class FakeResponse:
    def __init__(
        self,
        status_code: int,
        text: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}

    def close(self) -> None:
        pass


def _create_target(client: TestClient, headers: dict[str, str], url: str) -> dict[str, Any]:
    response = client.post(
        "/targets",
        json={"url": url, "verification_method": "file"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_create_target_returns_token_and_instructions(
    client: TestClient, register: Any
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")

    assert data["target_id"] > 0
    assert len(data["token"]) >= 16
    assert data["verification_url"].endswith(f"{data['token']}.txt")
    assert data["instructions"]
    assert data["token"] in data["instructions"]


def test_targets_require_authentication(client: TestClient) -> None:
    response = client.get("/targets")
    assert response.status_code == 401, response.text


def test_verify_fails_with_mocked_404(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    target_id = data["target_id"]

    monkeypatch.setattr(
        "app.services.ownership._fetch",
        lambda url: FakeResponse(404, "not found"),
    )
    monkeypatch.setattr(ownership, "_resolve_dns_txt", lambda record_name: [])

    response = client.post(f"/targets/{target_id}/verify", headers=reg["headers"])
    assert response.status_code == 400, response.text
    assert "verification" in response.json()["detail"].lower()


def test_verify_succeeds_with_matching_body(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    target_id = data["target_id"]
    token = data["token"]

    monkeypatch.setattr(
        "app.services.ownership._fetch",
        lambda url: FakeResponse(200, token),
    )

    response = client.post(f"/targets/{target_id}/verify", headers=reg["headers"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["verified_at"] is not None
    assert body["verification_token"] == token


def test_verify_rejects_file_body_with_extra_whitespace(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    token = data["token"]
    monkeypatch.setattr(ownership, "assert_public_url", lambda url: None)
    monkeypatch.setattr(
        ownership,
        "_fetch",
        lambda url: FakeResponse(
            404 if url.endswith("/") else 200,
            "not found" if url.endswith("/") else f"{token}\n",
        ),
    )
    monkeypatch.setattr(ownership, "_resolve_dns_txt", lambda record_name: [])

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=reg["headers"],
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Verification failed. We could not find the token via File, DNS, or Meta Tag."
    )


def test_verify_succeeds_with_dns_after_file_checks(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    fetched_urls: list[str] = []
    monkeypatch.setattr(ownership, "assert_public_url", lambda url: None)
    monkeypatch.setattr(
        ownership,
        "_fetch",
        lambda url: fetched_urls.append(url) or FakeResponse(404, "not found"),
    )
    monkeypatch.setattr(
        ownership,
        "_resolve_dns_txt",
        lambda record_name: [f'"{data["token"]}"'],
    )

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=reg["headers"],
    )

    assert response.status_code == 200, response.text
    assert len(fetched_urls) == 2
    assert response.json()["verified_at"] is not None


def test_verify_succeeds_with_meta_tag_after_file_and_dns_fail(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    token = data["token"]
    fetched_urls: list[str] = []
    monkeypatch.setattr(ownership, "assert_public_url", lambda url: None)
    monkeypatch.setattr(ownership, "_resolve_dns_txt", lambda record_name: [])

    def fetch(url: str) -> FakeResponse:
        fetched_urls.append(url)
        if len(fetched_urls) < 3:
            return FakeResponse(404, "not found")
        return FakeResponse(
            200,
            f'<html><head><meta name="vulnscope-site-verification" content="{token}">'
            "</head><body></body></html>",
        )

    monkeypatch.setattr(ownership, "_fetch", fetch)

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=reg["headers"],
    )

    assert response.status_code == 200, response.text
    assert fetched_urls == [
        f"https://93.184.216.34/{token}.txt",
        f"http://93.184.216.34/{token}.txt",
        "https://93.184.216.34/",
    ]
    assert response.json()["verified_at"] is not None


def test_verify_requires_meta_tag_inside_head(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    token = data["token"]
    fetched_urls: list[str] = []
    monkeypatch.setattr(ownership, "assert_public_url", lambda url: None)
    monkeypatch.setattr(ownership, "_resolve_dns_txt", lambda record_name: [])

    def fetch(url: str) -> FakeResponse:
        fetched_urls.append(url)
        if len(fetched_urls) < 3:
            return FakeResponse(404, "not found")
        return FakeResponse(
            200,
            f'<html><head></head><body><meta name="vulnscope-site-verification" '
            f'content="{token}"></body></html>',
        )

    monkeypatch.setattr(ownership, "_fetch", fetch)

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=reg["headers"],
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Verification failed. We could not find the token via File, DNS, or Meta Tag."
    )


def test_verify_failure_returns_all_methods_message(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "https://93.184.216.34")
    monkeypatch.setattr(ownership, "assert_public_url", lambda url: None)
    monkeypatch.setattr(
        ownership,
        "_fetch",
        lambda url: FakeResponse(404, "not found"),
    )
    monkeypatch.setattr(ownership, "_resolve_dns_txt", lambda record_name: [])

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=reg["headers"],
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Verification failed. We could not find the token via File, DNS, or Meta Tag."
    )


def test_fetch_rejects_redirects_to_private_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested_urls: list[str] = []
    checked_urls: list[str] = []

    class RedirectingClient:
        def __enter__(self) -> RedirectingClient:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def get(self, url: str) -> FakeResponse:
            requested_urls.append(url)
            return FakeResponse(
                302,
                "",
                {"location": "http://127.0.0.1/internal"},
            )

    def guard(url: str) -> None:
        checked_urls.append(url)
        if "127.0.0.1" in url:
            raise ownership.SSRFBlocked("private address")

    monkeypatch.setattr(ownership.httpx, "Client", lambda **kwargs: RedirectingClient())
    monkeypatch.setattr(ownership, "assert_public_url", guard)

    with pytest.raises(ownership.SSRFBlocked):
        ownership._fetch("https://example.com/")

    assert requested_urls == ["https://example.com/"]
    assert checked_urls == [
        "https://example.com/",
        "http://127.0.0.1/internal",
    ]


def test_verify_rejects_loopback_url_ssrf(
    client: TestClient, register: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg = register()
    data = _create_target(client, reg["headers"], "http://127.0.0.1")
    target_id = data["target_id"]

    def _fail(url: str) -> None:
        raise AssertionError("network fetch must not be attempted for blocked host")

    def _fail_dns(record_name: str) -> list[str]:
        raise AssertionError("DNS lookup must not be attempted for blocked host")

    monkeypatch.setattr("app.services.ownership._fetch", _fail)
    monkeypatch.setattr(ownership, "_resolve_dns_txt", _fail_dns)

    response = client.post(f"/targets/{target_id}/verify", headers=reg["headers"])
    assert response.status_code == 400, response.text
    assert response.json()["detail"] == (
        "Verification failed. We could not find the token via File, DNS, or Meta Tag."
    )


def test_users_only_see_their_own_targets(
    client: TestClient, register: Any
) -> None:
    first = register(email="first@example.com")
    second = register(email="second@example.com")

    _create_target(client, first["headers"], "https://93.184.216.34")

    listing = client.get("/targets", headers=second["headers"])
    assert listing.status_code == 200, listing.text
    assert listing.json() == []

    own = client.get("/targets", headers=first["headers"])
    assert len(own.json()) == 1


def test_verify_not_found_for_other_users_target(
    client: TestClient, register: Any
) -> None:
    owner = register(email="owner@example.com")
    intruder = register(email="intruder@example.com")

    data = _create_target(client, owner["headers"], "https://93.184.216.34")

    response = client.post(
        f"/targets/{data['target_id']}/verify",
        headers=intruder["headers"],
    )
    assert response.status_code == 404, response.text