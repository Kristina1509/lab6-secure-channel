from crypto_common import HashService


def test_same_text_same_hash():
    h = HashService()
    assert h.compute_hash("abc") == h.compute_hash("abc")


def test_verify_detects_change():
    h = HashService()
    assert h.verify("abc", h.compute_hash("abc"))
    assert not h.verify("abd", h.compute_hash("abc"))