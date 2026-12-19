import json
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime

import requests

from crypto_common import AesKey, AesService, HashService, RsaService

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


@dataclass
class ClientSession:
    session_id: str
    aes_key: AesKey
    expires_at: datetime  # UTC


def open_session() -> ClientSession:
    # a. публічний ключ + x-rsa-id
    resp = requests.get(f"{BASE_URL}/api/crypto-keys/random-rsa-public-key")
    resp.raise_for_status()
    rsa_id, public_key = resp.headers["x-rsa-id"], resp.text

    aes_key = aes_service.generate_secret_key()
    session_id = str(uuid.uuid4())

    payload = json.dumps({"session_id": session_id, "key": aes_key.key, "iv": aes_key.iv})
    init = requests.post(
        f"{BASE_URL}/api/secure-channel/init",
        json={"data": rsa_service.encrypt(public_key, payload)},
        headers={"x-rsa-id": rsa_id},
    )
    init.raise_for_status()
    expires_at = datetime.fromisoformat(init.json()["expires_at"])
    return ClientSession(session_id, aes_key, expires_at)


def send_message(session: ClientSession, text: str) -> requests.Response:
    return requests.post(
        f"{BASE_URL}/api/secure-channel/message",
        json={
            "data": aes_service.encrypt(session.aes_key, text),
            "hash": hash_service.compute_hash(text),   # цілісність
        },
        headers={"x-session-id": session.session_id},
    )


def main():
    session: ClientSession | None = None
    print("Введіть повідомлення (порожній рядок — вихід):")
    while True:
        text = input("> ").strip()
        if not text:
            break

        if session is None:
            session = open_session()

        resp = send_message(session, text)
        if resp.status_code == 440:
            print("Сесія закінчилась (440). Створюю нову сесію...")
            session = open_session()
            resp = send_message(session, text)
        resp.raise_for_status()

        body = resp.json()
        answer = aes_service.decrypt(session.aes_key, body["data"])
        if not hash_service.verify(answer, body["hash"]):
            print("УВАГА: хеш відповіді не співпадає, дані могли бути змінені!")
        print(f"Відповідь сервера: {answer}")
        print(f"Номер сесії: {session.session_id}")
        # UTC від сервера -> локальний час для користувача
        local = session.expires_at.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        print(f"Сесія діє до (локальний час): {local}\n")


if __name__ == "__main__":
    main()