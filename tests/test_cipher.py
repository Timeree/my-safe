import os

import pytest

from mysafe.cipher import (
    ALPHABET,
    Cipher,
    InvalidContent,
    InvalidName,
    NameTooLong,
    legal_name,
)


@pytest.fixture()
def cipher():
    return Cipher("test-password")


def test_name_roundtrip(cipher):
    names = ["a", "hello.txt", "中文 文件", "emoji-😀", "x" * 160, ".hidden"]
    for name in names:
        encoded = cipher.encode_name(name)
        assert set(encoded) <= set(ALPHABET + "_")
        assert len(encoded) % 4 == 0
        assert len(encoded) <= 255
        assert cipher.decode_name(encoded) == name


def test_name_is_deterministic(cipher):
    assert cipher.encode_name("same.txt") == cipher.encode_name("same.txt")
    assert cipher.encode_name("same.txt") != cipher.encode_name("other.txt")


def test_name_padding_is_ignored(cipher):
    encoded = cipher.encode_name("pad.txt")
    assert cipher.decode_name(encoded + "_" * 4) == "pad.txt"


def test_illegal_names(cipher):
    for name in ("", ".", "..", "a/b", "a\0b", "x" * 256):
        assert not legal_name(name)
        with pytest.raises(InvalidName):
            cipher.encode_name(name)


def test_too_long_encoded_name(cipher):
    with pytest.raises(NameTooLong):
        cipher.encode_name("x" * 200)


def test_wrong_name_password(cipher):
    encoded = cipher.encode_name("secret.txt")
    other = Cipher("wrong-password")
    with pytest.raises(InvalidName):
        other.decode_name(encoded)


def test_invalid_encoded_name(cipher):
    for encoded in ("", "_", "____", "abc!", "0"):
        with pytest.raises(InvalidName):
            cipher.decode_name(encoded)


def test_content_roundtrip(cipher):
    for data in (b"", b"hello", os.urandom(4096)):
        blob = cipher.encrypt(data)
        assert blob != data
        assert cipher.decrypt(blob) == data


def test_content_uses_random_nonce(cipher):
    assert cipher.encrypt(b"same") != cipher.encrypt(b"same")


def test_content_tamper(cipher):
    blob = bytearray(cipher.encrypt(b"hello"))
    blob[-1] ^= 1
    with pytest.raises(InvalidContent):
        cipher.decrypt(bytes(blob))
    with pytest.raises(InvalidContent):
        cipher.decrypt(b"short")


def test_wrong_content_password(cipher):
    blob = cipher.encrypt(b"hello")
    other = Cipher("wrong-password")
    with pytest.raises(InvalidContent):
        other.decrypt(blob)
