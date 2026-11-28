"""A pretend passkey device for the tests: it makes and uses passkeys as a password manager does, and can be told
to get one thing wrong, so each refusal in nervus.webauthn and the UI's passkey routes can be seen to refuse.

It writes CBOR with a small encoder of its own, so the reader under test is never used to build its own input.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from nervus.webauthn import AT, ED, UP, UV, b64url


def cbor(value) -> bytes:
    """CBOR of ints, bytes, text, lists and dicts, definite lengths, as a device writes it."""
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise ValueError(n)
    if value is None:
        return bytes([0xF6])
    if isinstance(value, bool):
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value))


def client_json(kind: str, challenge: bytes, origin: str, **more) -> bytes:
    return json.dumps({"type": kind, "challenge": b64url(challenge), "origin": origin, "crossOrigin": False,
                       **more}).encode()


class Device:
    """One passkey, for one name, as a device holds it."""

    def __init__(self, rp_id: str, counter: int = 0):
        self.rp_id = rp_id
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.counter = counter

    def cose(self, changed: dict | None = None) -> dict:
        numbers = self.key.public_key().public_numbers()
        key = {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        key.update(changed or {})
        return key

    def point(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")

    def _flags(self, present: bool, checked: bool) -> int:
        return (UP if present else 0) | (UV if checked else 0)

    def make(self, challenge: bytes, origin: str, *, rp_id: str | None = None, kind: str = "webauthn.create",
             present: bool = True, checked: bool = True, key: dict | None = None, label: str = "") -> dict:
        """What the page's script posts when this passkey is made."""
        auth = (hashlib.sha256((rp_id or self.rp_id).encode()).digest()
                + bytes([self._flags(present, checked) | AT]) + struct.pack(">I", self.counter)
                + bytes(16) + struct.pack(">H", len(self.credential_id)) + self.credential_id
                + cbor(key if key is not None else self.cose()))
        attestation = cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        return {"client_data_json": b64url(client_json(kind, challenge, origin)),
                "attestation_object": b64url(attestation), "label": label}

    def use(self, challenge: bytes, origin: str, *, rp_id: str | None = None, kind: str = "webauthn.get",
            present: bool = True, checked: bool = True, signer: ec.EllipticCurvePrivateKey | None = None,
            tamper: bool = False, extensions: dict | None = None) -> dict:
        """What the page's script posts when this passkey signs in: the counter moves on, as a device's does."""
        if self.counter:
            self.counter += 1
        flags = self._flags(present, checked) | (ED if extensions is not None else 0)
        auth = (hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags])
                + struct.pack(">I", self.counter) + (cbor(extensions) if extensions is not None else b""))
        said = client_json(kind, challenge, origin)
        signature = (signer or self.key).sign(auth + hashlib.sha256(said).digest(), ec.ECDSA(hashes.SHA256()))
        if tamper:
            auth = auth[:32] + bytes([auth[32]]) + struct.pack(">I", self.counter + 7)
        return {"credential_id": b64url(self.credential_id), "client_data_json": b64url(said),
                "authenticator_data": b64url(auth), "signature": b64url(signature)}
