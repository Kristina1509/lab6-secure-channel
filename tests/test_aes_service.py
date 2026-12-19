import pytest
from crypto_common import AesService


@pytest.fixture
def svc():
    return AesService()


@pytest.mark.parametrize("text", ["Hello", "Довге повідомлення українською, значно довше за один блок AES."])
def test_encrypt_decrypt_returns_original(svc, text):
    key = svc.generate_secret_key()
    cipher = svc.encrypt(key, text)
    assert cipher != text
    assert svc.decrypt(key, cipher) == text


def test_generate_secret_key_is_random(svc):
    assert svc.generate_secret_key().key != svc.generate_secret_key().key