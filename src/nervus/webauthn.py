"""Checking a passkey: what a browser sends when one is made and when one is used (Web Authentication, level 2;
ADR-0033 question 4).

Everything here reads bytes a stranger can send, so each reader is small and strict, and every way it can fail is
Refused with a plain reason, never another exception. The caller records the reason in the audit log and tells the
browser no more than "refused". The signature is checked by `cryptography`, which nervus already depends on.

    b64url(data), from_b64url(text, limit)   base64url without padding, as the page's script sends it, strictly
    client_data(raw)                         the browser's own account: which kind, which challenge, which page
    authenticator_data(raw, made)            the name's hash, the flags, the counter, and a new passkey's id and key
    attestation(raw)                         the authenticator data inside a new passkey's attestation object
    es256_point(cose)                        a COSE key that is EC2, P-256 and ES256, as its 65-byte point
    check_made(...)                          a new passkey, every check but the challenge's, which the store makes
    check_used(...)                          a passkey used, the same

Only ES256 (ECDSA on P-256 with SHA-256, COSE algorithm -7) is offered and taken: every password manager and
device that makes passkeys offers it. The device must say it checked the person (a fingerprint, a face or a PIN),
and no proof of who made the device is asked for (attestation "none").
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from nervus import cbor

ES256 = -7
CREATE, GET = "webauthn.create", "webauthn.get"
# The authenticator data's flags: the person was present, the person was checked, a new key follows, extensions follow.
UP, UV, AT, ED = 0x01, 0x04, 0x40, 0x80
CHALLENGE_BYTES = 32
CLIENT_DATA_LIMIT = 4096
AUTHENTICATOR_DATA_LIMIT = 4096
CREDENTIAL_ID_LIMIT = 1023  # the most the standard lets an authenticator use
SIGNATURE_LIMIT = 80  # an ECDSA P-256 signature in DER is at most 72 bytes
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

# P-256 (SEC 2, section 2.4.2): the field's prime and the curve's b.
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


class Refused(Exception):
    """An attempt refused, with its plain reason, which is audited and never shown to a browser signing in."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def from_b64url(text: object, limit: int) -> bytes:
    """base64url as the page's script sends it: the URL-safe letters, no padding, and the one spelling of the
    bytes it stands for. Anything else is refused as malformed."""
    if (not isinstance(text, str) or not text or len(text) > (limit * 4 + 2) // 3 or not _B64URL.fullmatch(text)
            or len(text) % 4 == 1):
        raise Refused("malformed")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise Refused("malformed") from None
    if len(data) > limit or b64url(data) != text:  # leftover bits that are not zero: a second spelling
        raise Refused("malformed")
    return data


@dataclass(frozen=True)
class ClientData:
    type: str
    challenge: bytes
    origin: str
    cross_origin: bool


def _no_twice(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a key given twice")
        found[key] = value
    return found


def client_data(raw: bytes) -> ClientData:
    """The browser's clientDataJSON: which kind of ceremony, for which challenge, from which page."""
    if not raw or len(raw) > CLIENT_DATA_LIMIT:
        raise Refused("malformed")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_twice)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refused("malformed") from None
    if not isinstance(data, dict):
        raise Refused("malformed")
    kind, challenge, origin = data.get("type"), data.get("challenge"), data.get("origin")
    cross = data.get("crossOrigin", False)
    if not (isinstance(kind, str) and isinstance(challenge, str) and isinstance(origin, str)
            and isinstance(cross, bool)):
        raise Refused("malformed")
    if "topOrigin" in data:  # only a page inside another site's frame has one, and no site may frame nervus'
        cross = True
    return ClientData(kind, from_b64url(challenge, 64), origin, cross)


@dataclass(frozen=True)
class AuthenticatorData:
    rp_id_hash: bytes
    flags: int
    counter: int
    credential_id: bytes | None = None  # only when a passkey is made
    point: bytes | None = None  # its public key, the 65-byte P-256 point

    @property
    def user_present(self) -> bool:
        return bool(self.flags & UP)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & UV)


def authenticator_data(raw: bytes, made: bool) -> AuthenticatorData:
    """The authenticator's own bytes: the SHA-256 of the name, the flags, the counter; then, only when a passkey
    is made, its id and its public key; then any extensions. Nothing may follow."""
    if not isinstance(raw, (bytes, bytearray)) or not 37 <= len(raw) <= AUTHENTICATOR_DATA_LIMIT:
        raise Refused("malformed")
    raw = bytes(raw)
    rp_hash, flags, counter, at = raw[:32], raw[32], int.from_bytes(raw[33:37], "big"), 37
    if bool(flags & AT) != made:  # a new key where none is due, or none where one is
        raise Refused("malformed")
    credential_id = point = None
    try:
        if made:
            if len(raw) < at + 18:
                raise Refused("malformed")
            length = int.from_bytes(raw[at + 16:at + 18], "big")  # after the 16 bytes naming the device's model
            at += 18
            if length == 0 or length > CREDENTIAL_ID_LIMIT or len(raw) < at + length:
                raise Refused("malformed")
            credential_id, at = raw[at:at + length], at + length
            key, used = cbor.decode_prefix(raw[at:])
            at += used
            point = es256_point(key)
        if flags & ED:
            extensions, used = cbor.decode_prefix(raw[at:])
            if not isinstance(extensions, dict):
                raise Refused("malformed")
            at += used
    except cbor.CBORError:
        raise Refused("malformed") from None
    if at != len(raw):
        raise Refused("malformed")
    return AuthenticatorData(rp_hash, flags, counter, credential_id, point)


def attestation(raw: bytes) -> AuthenticatorData:
    """A new passkey's attestation object: {fmt, attStmt, authData}. nervus asks for no attestation, so the
    statement is not checked: whatever a device says of itself, the key is taken from its authenticator data."""
    try:
        made = cbor.decode(raw)
    except cbor.CBORError:
        raise Refused("malformed") from None
    if not (isinstance(made, dict) and set(made) == {"fmt", "attStmt", "authData"} and isinstance(made["fmt"], str)
            and isinstance(made["attStmt"], dict) and isinstance(made["authData"], bytes)):
        raise Refused("malformed")
    return authenticator_data(made["authData"], made=True)


def _on_curve(x: int, y: int) -> bool:
    return 0 <= x < _P and 0 <= y < _P and (y * y - (x * x * x - 3 * x + _B)) % _P == 0


def point_ok(point: object) -> bool:
    """A 65-byte uncompressed point of P-256, as the store keeps a passkey's key."""
    return (isinstance(point, bytes) and len(point) == 65 and point[0] == 4
            and _on_curve(int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")))


def es256_point(cose: object) -> bytes:
    """A COSE key that is EC2 (kty 2), ES256 (alg -7), P-256 (crv 1), with a 32-byte x and y that are a point on
    the curve, and nothing else. Returned as the uncompressed point, 0x04 || x || y."""
    if not isinstance(cose, dict) or set(cose) != {1, 3, -1, -2, -3}:
        raise Refused("bad_key")
    kty, alg, crv, x, y = cose[1], cose[3], cose[-1], cose[-2], cose[-3]
    if any(type(v) is not int for v in (kty, alg, crv)) or (kty, alg, crv) != (2, ES256, 1):
        raise Refused("bad_key")
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
        raise Refused("bad_key")
    point = b"\x04" + x + y
    if not point_ok(point):
        raise Refused("bad_key")
    return point


def _der_integer(data: bytes, at: int) -> int:
    """Where a DER INTEGER that is positive and minimally written ends, or Refused."""
    if at + 2 > len(data) or data[at] != 0x02:
        raise Refused("bad_signature")
    length = data[at + 1]
    body = data[at + 2:at + 2 + length]
    if (length == 0 or length > 33 or len(body) != length or body[0] & 0x80
            or (length > 1 and body[0] == 0 and not body[1] & 0x80)):
        raise Refused("bad_signature")
    return at + 2 + length


def signature_shape(signature: bytes) -> None:
    """An ECDSA signature as a passkey sends it: DER, SEQUENCE { INTEGER r, INTEGER s }, and nothing else."""
    if not 8 <= len(signature) <= SIGNATURE_LIMIT or signature[0] != 0x30 or signature[1] != len(signature) - 2:
        raise Refused("bad_signature")
    if _der_integer(signature, _der_integer(signature, 2)) != len(signature):
        raise Refused("bad_signature")


def signature_verifies(point: bytes, signature: bytes, signed: bytes) -> bool:
    """Whether signature is point's ECDSA signature, with SHA-256, over signed."""
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def rp_id_hash(rp_id: str) -> bytes:
    return hashlib.sha256(rp_id.encode("ascii")).digest()


def _from_here(said: ClientData, kind: str, origin: str) -> None:
    if said.type != kind:
        raise Refused("wrong_type")
    if said.origin != origin or said.cross_origin:
        raise Refused("wrong_origin")


def _person(data: AuthenticatorData, rp_id: str) -> None:
    if data.rp_id_hash != rp_id_hash(rp_id):
        raise Refused("wrong_name")  # a passkey made for another name
    if not data.user_present:
        raise Refused("no_person")
    if not data.user_verified:
        raise Refused("person_not_checked")


def check_made(said: ClientData, attestation_object: str, *, origin: str, rp_id: str) -> AuthenticatorData:
    """A new passkey, from a page at origin, for rp_id, with the person checked. The challenge, said.challenge,
    is the store's to check, since it is used up there."""
    _from_here(said, CREATE, origin)
    made = attestation(from_b64url(attestation_object, cbor.MAX_BYTES))
    _person(made, rp_id)
    return made


def check_used(said: ClientData, client_data_json: bytes, authenticator: str, signature: str, point: bytes, *,
               origin: str, rp_id: str) -> AuthenticatorData:
    """A passkey used, from a page at origin, for rp_id, with the person checked, signed by the key point.
    The challenge is the store's to check, as for check_made."""
    _from_here(said, GET, origin)
    raw = from_b64url(authenticator, AUTHENTICATOR_DATA_LIMIT)
    used = authenticator_data(raw, made=False)
    _person(used, rp_id)
    signed_by = from_b64url(signature, SIGNATURE_LIMIT)
    signature_shape(signed_by)
    if not point_ok(point):
        raise Refused("bad_key")
    if not signature_verifies(point, signed_by, raw + hashlib.sha256(client_data_json).digest()):
        raise Refused("bad_signature")
    return used
