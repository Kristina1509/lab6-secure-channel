import json
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from crypto_common import AesService, HashService, RsaService
from server import main as srv

rsa, aes, hashes = RsaService(), AesService(), HashService()


from server.auth import require_auth

@pytest.fixture
def client():
    srv.app.dependency_overrides[require_auth] = lambda: {"sub": "test"}
    with TestClient(srv.app) as c:
        yield c
    srv.app.dependency_overrides.clear()

def open_session(client):
    resp = client.get("/api/crypto-keys/random-rsa-public-key")
    rsa_id, public_key = resp.headers["x-rsa-id"], resp.text
    key, session_id = aes.generate_secret_key(), str(uuid.uuid4())
    payload = json.dumps({"session_id": session_id, "key": key.key, "iv": key.iv})
    init = client.post("/api/secure-channel/init",
                       json={"data": rsa.encrypt(public_key, payload)},
                       headers={"x-rsa-id": rsa_id})
    assert init.status_code == 200
    return session_id, key


def send(client, session_id, key, text, hash_value=None):
    return client.post("/api/secure-channel/message",
                       json={"data": aes.encrypt(key, text),
                             "hash": hash_value or hashes.compute_hash(text)},
                       headers={"x-session-id": session_id})


def test_unknown_key_returns_404(client):
    assert client.get("/api/crypto-keys/rsa-public-key/9999").status_code == 404


def test_message_roundtrip_with_valid_hash(client):
    sid, key = open_session(client)
    resp = send(client, sid, key, "Hello")
    assert resp.status_code == 200
    reply = aes.decrypt(key, resp.json()["data"])
    assert reply.startswith("Hello. Received:")
    assert hashes.verify(reply, resp.json()["hash"])


def test_wrong_hash_returns_400(client):
    sid, key = open_session(client)
    resp = send(client, sid, key, "Hello", hash_value=hashes.compute_hash("Tampered"))
    assert resp.status_code == 400
    assert "Integrity" in resp.json()["detail"]


def test_expired_session_returns_440(client):
    sid, key = open_session(client)
    srv.sessions[sid].expires_at = srv.utcnow() - timedelta(seconds=1)
    assert send(client, sid, key, "Hello").status_code == 440


def test_unknown_session_returns_404(client):
    key = aes.generate_secret_key()
    assert send(client, "no-such-session", key, "Hello").status_code == 404


def test_sessions_list_shows_valid_and_invalid(client):
    sid, key = open_session(client)
    state = {s["session_id"]: s["state"] for s in client.get("/api/sessions").json()}
    assert state[sid] == "valid"

    srv.sessions[sid].expires_at = srv.utcnow() - timedelta(seconds=1)
    state = {s["session_id"]: s["state"] for s in client.get("/api/sessions").json()}
    assert state[sid] == "invalid"