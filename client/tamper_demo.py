import requests

from client.main import BASE_URL, aes_service, hash_service, open_session, send_message

session = open_session()

# 1. Нормальне повідомлення: хеш правильний
ok = send_message(session, "Hello")
print("Правильний хеш:", ok.status_code)

# 2. Імітація підміни даних: хеш від іншого тексту
bad = requests.post(
    f"{BASE_URL}/api/secure-channel/message",
    json={
        "data": aes_service.encrypt(session.aes_key, "Hello"),
        "hash": hash_service.compute_hash("Tampered"),
    },
    headers={"x-session-id": session.session_id},
)
print("Хибний хеш:", bad.status_code, bad.json())