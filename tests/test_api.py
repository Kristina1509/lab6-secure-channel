import json
from fastapi.testclient import TestClient
from crypto_common import AesService, RsaService
from server.main import app


def test_get_unknown_key_returns_404():
    with TestClient(app) as client:
        assert client.get("/api/crypto-keys/rsa-public-key/9999").status_code == 404


def test_secure_channel_roundtrip():
    rsa, aes = RsaService(), AesService()
    with TestClient(app) as client:
        resp = client.get("/api/crypto-keys/random-rsa-public-key")
        rsa_id, public_key = resp.headers["x-rsa-id"], resp.text

        key = aes.generate_secret_key()
        payload = json.dumps({"session_id": "s1", "key": key.key, "iv": key.iv})
        init = client.post("/api/secure-channel/init",
                           json={"data": rsa.encrypt(public_key, payload)},
                           headers={"x-rsa-id": rsa_id})
        assert init.status_code == 200

        msg = client.post("/api/secure-channel/message",
                          json={"data": aes.encrypt(key, "Hello")},
                          headers={"x-session-id": "s1"})
        assert aes.decrypt(key, msg.json()["data"]).startswith("Hello. Received:")