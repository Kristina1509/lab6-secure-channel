import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from server import auth
from server.main import app

PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _FakeSigningKey:
    key = PRIVATE.public_key()


@pytest.fixture(autouse=True)
def fake_jwks(monkeypatch):
    monkeypatch.setattr(auth._jwks, "get_signing_key_from_jwt", lambda t: _FakeSigningKey())


def make_token(aud="lab-api", iss=auth.ISSUER, exp_delta=300):
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "iat": now, "exp": now + exp_delta, "sub": "u1"}
    return jwt.encode(claims, PRIVATE, algorithm="RS256")


def get_sessions(token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with TestClient(app) as c:
        return c.get("/api/sessions", headers=headers)


ROUTES = [
    ("post", "/api/crypto-keys/generate/rsa-keys"),
    ("get", "/api/crypto-keys/rsa-public-key/1"),
    ("get", "/api/crypto-keys/random-rsa-public-key"),
    ("post", "/api/secure-channel/init"),
    ("post", "/api/secure-channel/message"),
    ("get", "/api/sessions"),
]


@pytest.mark.parametrize("method,path", ROUTES)
def test_every_route_requires_token(method, path):
    with TestClient(app) as c:
        assert getattr(c, method)(path).status_code == 401


def test_garbage_token_401():
    assert get_sessions("garbage").status_code == 401


def test_valid_access_token_200():
    assert get_sessions(make_token()).status_code == 200


def test_id_token_audience_401():
    assert get_sessions(make_token(aud="lab-spa")).status_code == 401


def test_wrong_issuer_401():
    assert get_sessions(make_token(iss="http://evil/realms/x")).status_code == 401


def test_expired_token_401():
    assert get_sessions(make_token(exp_delta=-10)).status_code == 401