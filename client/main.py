import json
import sys
import uuid

import requests

from crypto_common import AesService, RsaService

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
rsa_service = RsaService()
aes_service = AesService()


def main():
    print("Введіть повідомлення (порожній рядок — вихід):")
    while True:
        text = input("> ").strip()
        if not text:
            break

        resp = requests.get(f"{BASE_URL}/api/crypto-keys/random-rsa-public-key")
        resp.raise_for_status()
        rsa_id = resp.headers["x-rsa-id"]
        public_key = resp.text

        aes_key = aes_service.generate_secret_key()
        session_id = str(uuid.uuid4())

        payload = json.dumps({"session_id": session_id, "key": aes_key.key, "iv": aes_key.iv})
        init = requests.post(
            f"{BASE_URL}/api/secure-channel/init",
            json={"data": rsa_service.encrypt(public_key, payload)},
            headers={"x-rsa-id": rsa_id},
        )
        init.raise_for_status()

        reply = requests.post(
            f"{BASE_URL}/api/secure-channel/message",
            json={"data": aes_service.encrypt(aes_key, text)},
            headers={"x-session-id": session_id},
        )
        reply.raise_for_status()

        answer = aes_service.decrypt(aes_key, reply.json()["data"])
        print(f"Відповідь сервера: {answer}")
        print(f"Номер сесії: {session_id}\n")


if __name__ == "__main__":
    main()