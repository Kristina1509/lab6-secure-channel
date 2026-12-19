import base64
import hashlib
import hmac


class HashService:
    def compute_hash(self, text: str) -> str:
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        return base64.b64encode(digest).decode()

    def verify(self, text: str, expected_hash: str) -> bool:
        # compare_digest захищає від атак за часом порівняння
        return hmac.compare_digest(self.compute_hash(text), expected_hash)