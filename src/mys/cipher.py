"""Deterministic name encryption and AES-GCM content encryption."""

from __future__ import annotations

import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
PAD = "_"
NONCE_SIZE = 12
TAG_SIZE = 16
OVERHEAD = NONCE_SIZE + TAG_SIZE
MAX_NAME = 255
SALT = b"mys-v1"


class InvalidName(ValueError):
    pass


class NameTooLong(InvalidName):
    pass


class InvalidContent(ValueError):
    pass


def legal_name(name: str) -> bool:
    if name in ("", ".", "..") or "/" in name or "\0" in name:
        return False
    try:
        return len(name.encode("utf-8")) <= MAX_NAME
    except UnicodeEncodeError:
        return False


def _b62_encode(data: bytes) -> str:
    n = int.from_bytes(b"\x01" + data, "big")
    out = []
    while n:
        n, rem = divmod(n, len(ALPHABET))
        out.append(ALPHABET[rem])
    return "".join(reversed(out))


def _b62_decode(text: str) -> bytes:
    n = 0
    for char in text:
        digit = ALPHABET.find(char)
        if digit < 0:
            raise InvalidName("invalid base62 digit")
        n = n * len(ALPHABET) + digit
    if n <= 0:
        raise InvalidName("empty base62 payload")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] != 1:
        raise InvalidName("invalid base62 payload")
    return raw[1:]


@lru_cache(maxsize=8)
def _keys(password: str) -> tuple[bytes, bytes]:
    master = Scrypt(salt=SALT, length=32, n=2**14, r=8, p=1).derive(password.encode("utf-8"))
    name = HKDF(hashes.SHA256(), 32, SALT, b"mys/name").derive(master)
    content = HKDF(hashes.SHA256(), 32, SALT, b"mys/content").derive(master)
    return name, content


class Cipher:
    def __init__(self, password: str):
        name_key, content_key = _keys(password)
        self._names = AESSIV(name_key)
        self._content = AESGCM(content_key)

    def encode_name(self, name: str) -> str:
        if not legal_name(name):
            raise InvalidName(f"illegal name: {name!r}")
        encrypted = self._names.encrypt(name.encode("utf-8"), None)
        encoded = _b62_encode(encrypted)
        encoded += PAD * (-len(encoded) % 4)
        if len(encoded) > MAX_NAME:
            raise NameTooLong("encrypted name exceeds 255 bytes")
        return encoded

    def decode_name(self, encoded: str) -> str:
        text = encoded.rstrip(PAD)
        if not text:
            raise InvalidName("empty encoded name")
        ciphertext = _b62_decode(text)
        try:
            raw = self._names.decrypt(ciphertext, None)
        except (InvalidTag, ValueError) as exc:
            raise InvalidName("name authentication failed") from exc
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidName("name is not valid UTF-8") from exc
        if not legal_name(name):
            raise InvalidName(f"decrypted name is illegal: {name!r}")
        return name

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(NONCE_SIZE)
        return nonce + self._content.encrypt(nonce, plaintext, None)

    def decrypt(self, blob: bytes) -> bytes:
        if len(blob) < OVERHEAD:
            raise InvalidContent("encrypted content is too short")
        try:
            return self._content.decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], None)
        except InvalidTag as exc:
            raise InvalidContent("content authentication failed") from exc
