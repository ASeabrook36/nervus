"""The passkey reader and checker (ADR-0033 question 4, verification 5): what a device sends is taken when it is
right, and each way it can be wrong is refused with its own reason."""

from __future__ import annotations

import base64
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from fake_passkey import Device, cbor as encode
from nervus import cbor, webauthn
from nervus.webauthn import Refused, b64url

NAME = "nervus.example"
ORIGIN = "https://nervus.example:8443"


def _reason(call) -> str:
    with pytest.raises(Refused) as caught:
        call()
    return caught.value.reason


def _made(device: Device, challenge: bytes, **wrong):
    posted = device.make(challenge, ORIGIN, **wrong)
    said = webauthn.client_data(webauthn.from_b64url(posted["client_data_json"], webauthn.CLIENT_DATA_LIMIT))
    return said, posted


def _make(device: Device, challenge: bytes = b"c" * 32, origin: str = ORIGIN, rp_id: str = NAME, **wrong):
    said, posted = _made(device, challenge, **wrong)
    return webauthn.check_made(said, posted["attestation_object"], origin=origin, rp_id=rp_id)


def _use(device: Device, challenge: bytes = b"u" * 32, origin: str = ORIGIN, rp_id: str = NAME,
         point: bytes | None = None, **wrong):
    posted = device.use(challenge, ORIGIN, **wrong)
    raw = webauthn.from_b64url(posted["client_data_json"], webauthn.CLIENT_DATA_LIMIT)
    said = webauthn.client_data(raw)
    return webauthn.check_used(said, raw, posted["authenticator_data"], posted["signature"],
                               device.point() if point is None else point, origin=origin, rp_id=rp_id)


# --- CBOR ---------------------------------------------------------------------------------------------------------

def test_cbor_reads_what_a_passkey_uses():
    value = {1: 2, 3: -7, -1: 1, "fmt": "none", "list": [b"\x00\x01", True, False, None], "big": 2**40}
    assert cbor.decode(encode(value)) == value


@pytest.mark.parametrize("data, why", [
    (bytes([0xC0, 0x00]), "a tag"),
    (bytes([0xF9, 0x3C, 0x00]), "a float"),
    (bytes([0x9F, 0x01, 0xFF]), "an indefinite-length array"),
    (bytes([0x5F, 0x41, 0x00, 0xFF]), "an indefinite-length byte string"),
    (bytes([0xA2, 0x01, 0x01, 0x01, 0x02]), "a key given twice"),
    (bytes([0xA1, 0xF5, 0x01]), "a key that is true"),
    (bytes([0xA1, 0x41, 0x00, 0x01]), "a key that is bytes"),
    (bytes([0x5A, 0xFF, 0xFF, 0xFF, 0xFF]), "a length past the end"),
    (bytes([0x9A, 0xFF, 0xFF, 0xFF, 0xFF]), "an array longer than what is left"),
    (bytes([0xBA, 0x00, 0x01, 0x00, 0x00, 0x01]), "a map longer than what is left"),
    (bytes([0x62, 0xC3, 0x28]), "text that is not UTF-8"),
    (bytes([0x81] * 5 + [0x01]), "nested five deep"),
    (bytes([0x01, 0x01]), "bytes after the item"),
    (bytes([0x99, 0x01, 0x2C]) + bytes(300), "too many items"),
    (b"", "nothing"),
    (bytes(cbor.MAX_BYTES + 1), "too large"),
])
def test_cbor_refuses(data, why):
    with pytest.raises(cbor.CBORError):
        cbor.decode(data)


# --- base64url ----------------------------------------------------------------------------------------------------

def test_base64url_round_trips():
    for n in range(40):
        data = os.urandom(n) or b"\x00"
        assert webauthn.from_b64url(b64url(data), 64) == data


@pytest.mark.parametrize("text", [
    "", "AA==", "AB", "A", "a+b/", "ab cd", None, 5, "QQ" * 100,
])
def test_base64url_refuses(text):
    # "AB" has leftover bits that are not zero: a second spelling of the byte "AA" stands for.
    assert _reason(lambda: webauthn.from_b64url(text, 64)) == "malformed"


# --- client data --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw", [
    b"", b"[]", b"not json", b"\xff",
    b'{"type": "webauthn.get", "challenge": "AAAA", "origin": "x", "origin": "y"}',
    b'{"type": 1, "challenge": "AAAA", "origin": "x"}',
    b'{"type": "webauthn.get", "challenge": "AAAA", "origin": "x", "crossOrigin": "no"}',
    b'{"type": "webauthn.get", "challenge": "AA==", "origin": "x"}',
    b"[" * 5000,
])
def test_client_data_refuses_what_is_not_the_browsers(raw):
    assert _reason(lambda: webauthn.client_data(raw)) == "malformed"


def test_a_page_inside_a_frame_counts_as_another_origin():
    raw = json.dumps({"type": "webauthn.get", "challenge": b64url(b"u" * 32), "origin": ORIGIN,
                      "crossOrigin": False, "topOrigin": "https://elsewhere.example"}).encode()
    assert webauthn.client_data(raw).cross_origin is True


# --- making a passkey ---------------------------------------------------------------------------------------------

def test_a_passkey_is_made():
    device = Device(NAME)
    made = _make(device)
    assert made.credential_id == device.credential_id
    assert made.point == device.point()
    assert made.user_verified


@pytest.mark.parametrize("wrong, reason", [
    ({"kind": "webauthn.get"}, "wrong_type"),
    ({"rp_id": "elsewhere.example"}, "wrong_name"),
    ({"present": False}, "no_person"),
    ({"checked": False}, "person_not_checked"),
])
def test_making_refuses(wrong, reason):
    assert _reason(lambda: _make(Device(NAME), **wrong)) == reason


def test_making_refuses_another_origin():
    assert _reason(lambda: _make(Device(NAME), origin="https://nervus.example:9443")) == "wrong_origin"


@pytest.mark.parametrize("changed", [
    {3: -257},  # RS256
    {-1: 2},  # P-384
    {1: 1},  # an OKP key
    {-2: b"\x01" * 32},  # a point not on the curve
    {-2: b"\x01" * 31},
    {4: 1},  # a key with more in it
])
def test_making_refuses_any_key_but_es256_on_p256(changed):
    device = Device(NAME)
    assert _reason(lambda: _make(device, key=device.cose(changed))) == "bad_key"


def test_making_refuses_an_attestation_object_with_more_in_it():
    device = Device(NAME)
    said, posted = _made(device, b"c" * 32)
    made = cbor.decode(webauthn.from_b64url(posted["attestation_object"], cbor.MAX_BYTES))
    for changed in ({**made, "extra": 1}, {"fmt": "none", "authData": made["authData"]}, {**made, "fmt": 1}):
        assert _reason(lambda: webauthn.check_made(said, b64url(encode(changed)), origin=ORIGIN,
                                                   rp_id=NAME)) == "malformed"


def test_making_refuses_authenticator_data_with_bytes_after_it():
    device = Device(NAME)
    said, posted = _made(device, b"c" * 32)
    made = cbor.decode(webauthn.from_b64url(posted["attestation_object"], cbor.MAX_BYTES))
    longer = b64url(encode({**made, "authData": made["authData"] + b"\x00"}))
    assert _reason(lambda: webauthn.check_made(said, longer, origin=ORIGIN, rp_id=NAME)) == "malformed"


# --- using a passkey ----------------------------------------------------------------------------------------------

def test_a_passkey_signs_in():
    used = _use(Device(NAME, counter=4))
    assert used.counter == 5 and used.user_verified


def test_a_passkey_with_extensions_signs_in():
    assert _use(Device(NAME), extensions={"credProps": True}).counter == 0


@pytest.mark.parametrize("wrong, reason", [
    ({"kind": "webauthn.create"}, "wrong_type"),
    ({"rp_id": "elsewhere.example"}, "wrong_name"),
    ({"present": False}, "no_person"),
    ({"checked": False}, "person_not_checked"),
    ({"tamper": True}, "bad_signature"),
    ({"signer": ec.generate_private_key(ec.SECP256R1())}, "bad_signature"),
])
def test_signing_in_refuses(wrong, reason):
    assert _reason(lambda: _use(Device(NAME), **wrong)) == reason


def test_signing_in_refuses_another_origin():
    assert _reason(lambda: _use(Device(NAME), origin="http://nervus.example:8443")) == "wrong_origin"


def test_signing_in_refuses_another_passkeys_key():
    assert _reason(lambda: _use(Device(NAME), point=Device(NAME).point())) == "bad_signature"


def test_signing_in_refuses_a_stored_key_that_is_not_a_point():
    assert _reason(lambda: _use(Device(NAME), point=b"\x04" + bytes(64))) == "bad_key"


def test_signing_in_refuses_a_new_key_where_none_is_due():
    device = Device(NAME)
    posted = device.use(b"u" * 32, ORIGIN)
    raw = webauthn.from_b64url(posted["authenticator_data"], 4096)
    flagged = b64url(raw[:32] + bytes([raw[32] | webauthn.AT]) + raw[33:])
    said_raw = webauthn.from_b64url(posted["client_data_json"], 4096)
    assert _reason(lambda: webauthn.check_used(webauthn.client_data(said_raw), said_raw, flagged,
                                               posted["signature"], device.point(), origin=ORIGIN,
                                               rp_id=NAME)) == "malformed"


@pytest.mark.parametrize("signature", [
    b"\x30\x06\x02\x01\x01\x02\x01\x01\x00",  # a byte after it
    b"\x30\x06\x02\x01\x81\x02\x01\x01",  # a negative r
    b"\x30\x07\x02\x02\x00\x01\x02\x01\x01",  # r with a needless leading zero
    b"\x31\x06\x02\x01\x01\x02\x01\x01",  # not a SEQUENCE
    b"\x30" + bytes([81]) + bytes(81),  # too long
])
def test_signing_in_refuses_a_signature_that_is_not_der(signature):
    device = Device(NAME)
    posted = device.use(b"u" * 32, ORIGIN)
    said_raw = webauthn.from_b64url(posted["client_data_json"], 4096)
    assert _reason(lambda: webauthn.check_used(webauthn.client_data(said_raw), said_raw,
                                               posted["authenticator_data"], b64url(signature), device.point(),
                                               origin=ORIGIN, rp_id=NAME)) in ("bad_signature", "malformed")


def test_the_signature_covers_the_browsers_own_account():
    """A signature over one page's account of the ceremony does not sign in with another's."""
    device = Device(NAME)
    posted = device.use(b"u" * 32, ORIGIN)
    other = json.dumps({"type": "webauthn.get", "challenge": b64url(b"v" * 32), "origin": ORIGIN}).encode()
    assert _reason(lambda: webauthn.check_used(webauthn.client_data(other), other, posted["authenticator_data"],
                                               posted["signature"], device.point(), origin=ORIGIN,
                                               rp_id=NAME)) == "bad_signature"


def test_padding_is_never_needed_by_the_script():
    assert "=" not in b64url(b"\x00")
    assert base64.urlsafe_b64decode(b64url(b"\xff\xfe") + "==") == b"\xff\xfe"
