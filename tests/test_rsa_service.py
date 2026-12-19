import pytest
from crypto_common import RsaService


@pytest.fixture
def svc():
    return RsaService()


@pytest.mark.parametrize("text", ["Hello", "Привіт, світе! 🔐"])
def test_encrypt_decrypt_returns_original(svc, text):
    keys = svc.generate_crypto_keys()
    cipher = svc.encrypt(keys.public_key, text)
    assert cipher != text
    assert svc.decrypt(keys.private_key, cipher) == text


def test_decrypt_with_wrong_key_fails(svc):
    a, b = svc.generate_crypto_keys(), svc.generate_crypto_keys()
    cipher = svc.encrypt(a.public_key, "secret")
    with pytest.raises(ValueError):
        svc.decrypt(b.private_key, cipher)