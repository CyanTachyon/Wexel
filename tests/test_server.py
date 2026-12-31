from fastapi.testclient import TestClient

from wexel import server


def test_health_and_bearer_auth(monkeypatch, tmp_path):
    monkeypatch.setattr(server.settings, "api_token", "secret-123")
    monkeypatch.setattr(server.engine.guard, "_allow_all_unsafe", False)
    monkeypatch.setattr(server.engine.db, "_data_dir", tmp_path)
    monkeypatch.setattr(server.engine.db, "_keys_path", tmp_path / "db_keys.json")

    client = TestClient(server.app, raise_server_exceptions=False)
    assert client.get("/health").status_code == 200
    assert client.get("/v1/status").status_code == 401

    # Wrong token is rejected
    resp = client.post(
        "/v1/send",
        headers={"Authorization": "Bearer wrong"},
        json={"target": "文件传输助手", "text": "hi"},
    )
    assert resp.status_code == 401

    # Valid token passes auth and hits guard allowlist check
    resp = client.post(
        "/v1/send",
        headers={"Authorization": "Bearer secret-123"},
        json={"target": "未授权联系人", "text": "hi"},
    )
    assert resp.status_code == 403
    assert resp.json()["error"] == "target_not_allowed"

    # Invalid base64 image returns clean 400
    resp = client.post(
        "/v1/send-image-base64",
        headers={"Authorization": "Bearer secret-123"},
        json={"target": "文件传输助手", "image_base64": "!!!not-base64!!!"},
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_base64"
