import json
import random
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crypto_common import AesKey, AesService, RsaKeys, RsaService

rsa_service = RsaService()
aes_service = AesService()


class KeyStore:
    """Сховище RSA-пар у пам'яті."""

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


key_store = KeyStore()
sessions: dict[str, AesKey] = {}


class SecureRequest(BaseModel):
    data: str  # base64 із зашифрованими даними


@asynccontextmanager
async def lifespan(app: FastAPI):
    for _ in range(10):  # 10 пар RSA-ключів при старті
        key_store.add(rsa_service.generate_crypto_keys())
    yield


app = FastAPI(title="Lab6 Secure Channel API", lifespan=lifespan)


# ---------- Завдання 1 ----------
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


# ---------- Завдання 3 ----------
@app.get("/api/crypto-keys/random-rsa-public-key", response_class=PlainTextResponse)
def get_random_rsa_public_key() -> PlainTextResponse:
    key_id, keys = key_store.random()
    return PlainTextResponse(keys.public_key, headers={"x-rsa-id": str(key_id)})


@app.post("/api/secure-channel/init")
def init_channel(body: SecureRequest, x_rsa_id: int = Header()):
    keys = key_store.get(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail="Key pair not found")
    try:
        info = json.loads(rsa_service.decrypt(keys.private_key, body.data))
        sessions[info["session_id"]] = AesKey(key=info["key"], iv=info["iv"])
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot decrypt session data")
    return {"status": "ok"}


@app.post("/api/secure-channel/message")
def secure_message(body: SecureRequest, x_session_id: str = Header()) -> SecureRequest:
    aes_key = sessions.get(x_session_id)
    if aes_key is None:
        raise HTTPException(status_code=404, detail="Session not found")
    try:
        plain = aes_service.decrypt(aes_key, body.data)
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot decrypt message")
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    reply = f"{plain}. Received: {now} UTC"
    return SecureRequest(data=aes_service.encrypt(aes_key, reply))