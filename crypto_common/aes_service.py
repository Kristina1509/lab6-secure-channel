import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .models import AesKey


class AesService:
    def generate_secret_key(self) -> AesKey:
        return AesKey(
            key=base64.b64encode(os.urandom(32)).decode(),  # AES-256
            iv=base64.b64encode(os.urandom(16)).decode(),
        )

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        padder = padding.PKCS7(128).padder()
        data = padder.update(plain_text.encode("utf-8")) + padder.finalize()
        encryptor = self._cipher(aes_key).encryptor()
        return base64.b64encode(encryptor.update(data) + encryptor.finalize()).decode()

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        decryptor = self._cipher(aes_key).decryptor()
        padded = decryptor.update(base64.b64decode(cipher_text)) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")

    @staticmethod
    def _cipher(aes_key: AesKey) -> Cipher:
        return Cipher(
            algorithms.AES(base64.b64decode(aes_key.key)),
            modes.CBC(base64.b64decode(aes_key.iv)),
        )