import json
import os
import random
import threading
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crypto_common import AesKey, AesService, HashService, RsaKeys, RsaService

from .auth import require_auth

SPA_ORIGIN = os.getenv("SPA_ORIGIN", "http://localhost:4200")

# Скільки хвилин сесія валідна (з конфігурації, за замовчуванням 1)
SESSION_EXPIRED_IN = float(os.getenv("SESSION_EXPIRED_IN", "1"))

rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class KeyStore:
    def __init__(self):
        self._keys: dict[int, RsaKeys] = {}
        self._next = 1
        self._lock = threading.Lock()

    def add(self, keys: RsaKeys) -> int:
        with self._lock:
            key_id = self._next
            self._next += 1
            self._keys[key_id] = keys
            return key_id

    def get(self, key_id: int) -> RsaKeys | None:
        return self._keys.get(key_id)

    def random(self) -> tuple[int, RsaKeys]:
        key_id = random.choice(list(self._keys))
        return key_id, self._keys[key_id]


@dataclass
class Session:
    session_id: str
    key: AesKey
    expires_at: datetime
    is_valid: bool = True


key_store = KeyStore()
sessions: dict[str, Session] = {}


class SecureRequest(BaseModel):
    data: str


class SignedRequest(BaseModel):
    data: str   # зашифроване AES повідомлення
    hash: str   # SHA-256 від відкритого тексту


class SessionInfo(BaseModel):
    session_id: str
    state: str            # "valid" / "invalid"
    expires_at: datetime  # UTC


@asynccontextmanager
async def lifespan(app: FastAPI):
    for _ in range(10):  # 10 пар RSA-ключів при старті
        key_store.add(rsa_service.generate_crypto_keys())
    yield


# Єдиний app. Залежність require_auth застосовується до ВСІХ маршрутів
app = FastAPI(
    title="Lab8 Secure Channel API",
    lifespan=lifespan,
    dependencies=[Depends(require_auth)],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[SPA_ORIGIN],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "x-rsa-id", "x-session-id"],
    expose_headers=["x-rsa-id"],   # без цього браузер не дасть прочитати x-rsa-id
)


def get_valid_session(x_session_id: str = Header()) -> Session:
    session = sessions.get(x_session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    if not session.is_valid or session.expires_at <= utcnow():
        session.is_valid = False
        raise HTTPException(status_code=440, detail="Session expired")
    return session


# ---------- ЛР6 ----------
@app.post("/api/crypto-keys/generate/rsa-keys")
def generate_rsa_keys() -> int:
    try:
        return key_store.add(rsa_service.generate_crypto_keys())
    except Exception as ex:
        raise HTTPException(status_code=400, detail=f"Key generation failed: {ex}")


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_class=PlainTextResponse)
def get_rsa_public_key(key_id: int) -> str:
    keys = key_store.get(key_id)
    if keys is None:
        raise HTTPException(status_code=404, detail="Key pair not found")
    return keys.public_key


@app.get("/api/crypto-keys/random-rsa-public-key", response_class=PlainTextResponse)
def get_random_rsa_public_key() -> PlainTextResponse:
    key_id, keys = key_store.random()
    return PlainTextResponse(keys.public_key, headers={"x-rsa-id": str(key_id)})


# ---------- ЛР7, завдання 1: сесія з терміном дії ----------
@app.post("/api/secure-channel/init")
def init_channel(body: SecureRequest, x_rsa_id: int = Header()):
    keys = key_store.get(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail="Key pair not found")
    try:
        info = json.loads(rsa_service.decrypt(keys.private_key, body.data))
        session = Session(
            session_id=info["session_id"],
            key=AesKey(key=info["key"], iv=info["iv"]),
            expires_at=utcnow() + timedelta(minutes=SESSION_EXPIRED_IN),
        )
        sessions[session.session_id] = session
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot decrypt session data")
    return {"status": "ok", "expires_at": session.expires_at.isoformat()}


# ---------- ЛР7, завдання 2: перевірка цілісності ----------
@app.post("/api/secure-channel/message")
def secure_message(
    body: SignedRequest, session: Session = Depends(get_valid_session)
) -> SignedRequest:
    try:
        plain = aes_service.decrypt(session.key, body.data)
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot decrypt message")

    if not hash_service.verify(plain, body.hash):
        raise HTTPException(status_code=400, detail="Integrity check failed: hash mismatch")

    reply = f"{plain}. Received: {utcnow():%Y-%m-%d %H:%M:%S} UTC"
    return SignedRequest(
        data=aes_service.encrypt(session.key, reply),
        hash=hash_service.compute_hash(reply),
    )


# ---------- ЛР7, завдання 3: список сесій ----------
@app.get("/api/sessions")
def list_sessions() -> list[SessionInfo]:
    now = utcnow()
    result = []
    for s in sessions.values():
        if s.expires_at <= now:
            s.is_valid = False
        result.append(SessionInfo(
            session_id=s.session_id,
            state="valid" if s.is_valid else "invalid",
            expires_at=s.expires_at,
        ))
    return result