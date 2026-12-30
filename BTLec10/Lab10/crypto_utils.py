"""Shared encoding, key derivation and authenticated encryption for the lab."""

import base64
import binascii
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32
NONCE_BYTES = 12


class InvalidMessage(ValueError):
    """An invalid, untrusted or out-of-sequence message."""


class AuthenticationError(InvalidMessage):
    """An AEAD tag did not authenticate."""


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(data, size=None):
    if not isinstance(data, str):
        raise InvalidMessage("invalid_base64")
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise InvalidMessage("invalid_base64") from exc
    if size is not None and len(raw) != size:
        raise InvalidMessage("invalid_length")
    return raw


def json_bytes(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidMessage("duplicate_json_field")
        result[key] = value
    return result


def _reject_constant(_):
    raise InvalidMessage("invalid_json_number")


def parse_json(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields,
                          parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise InvalidMessage("invalid_json") from exc


def fields(value, *names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise InvalidMessage("invalid_fields")


def uint(value, bits, minimum=0):
    if type(value) is not int or not minimum <= value < 2**bits:
        raise InvalidMessage("invalid_integer")
    return value


def new_key():
    return secrets.token_bytes(KEY_BYTES)


def derive(key, purpose, salt=None, length=KEY_BYTES):
    if len(key) != KEY_BYTES:
        raise InvalidMessage("invalid_key_length")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=b"Lecture10/v1/" + json_bytes(purpose)).derive(key)


def encrypt(key, nonce, plaintext, aad):
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise InvalidMessage("invalid_key_or_nonce")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key, nonce, ciphertext, aad):
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise InvalidMessage("invalid_key_or_nonce")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError("invalid_tag") from exc
