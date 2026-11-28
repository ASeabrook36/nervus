"""A small, strict reader of CBOR (RFC 8949), for what a passkey sends and nothing more (ADR-0033 question 4).

When a passkey is made, the browser hands nervus its public key and the authenticator's data in CBOR, a compact
binary form of JSON. Those bytes come from whoever is on the other end of the page, so this reader takes only what
a passkey uses and refuses everything else:

- unsigned and negative integers, byte strings, text strings, arrays and maps, and false, true and null;
- definite lengths only: no indefinite-length item, no tag, no float, no other simple value;
- at most MAX_DEPTH levels of arrays and maps inside one another, MAX_ITEMS items in all, MAX_BYTES bytes in all;
- a map's keys are integers or text, and none appears twice;
- a length is checked against what is left before anything is taken, so a stated length cannot make it allocate;
- text is UTF-8.

decode(data) takes one item that fills the bytes exactly. decode_prefix(data) takes one item from the start and
says where it ended: in the authenticator's data the public key is followed by more. Every refusal is CBORError,
which the caller turns into a refused attempt, never an error page.
"""

from __future__ import annotations

MAX_BYTES = 16384  # an attestation object with a certificate chain is a few kilobytes
MAX_DEPTH = 4  # the attestation object, its statement, a certificate chain, and one more
MAX_ITEMS = 256
_SIMPLE = {20: False, 21: True, 22: None}


class CBORError(ValueError):
    """The bytes are not CBOR this reader takes."""


class _Reader:
    def __init__(self, data: bytes):
        if not isinstance(data, (bytes, bytearray)):
            raise CBORError("not bytes")
        if len(data) > MAX_BYTES:
            raise CBORError("too large")
        self.data, self.at, self.items = bytes(data), 0, 0

    def left(self) -> int:
        return len(self.data) - self.at

    def take(self, count: int) -> bytes:
        if count < 0 or count > self.left():
            raise CBORError("a length runs past the end")
        piece = self.data[self.at:self.at + count]
        self.at += count
        return piece

    def argument(self, info: int) -> int:
        if info < 24:
            return info
        if info in (24, 25, 26, 27):
            return int.from_bytes(self.take(1 << (info - 24)), "big")
        raise CBORError("an indefinite or reserved length")  # 28 to 31

    def item(self, depth: int):
        self.items += 1
        if self.items > MAX_ITEMS:
            raise CBORError("too many items")
        first = self.take(1)[0]
        major, info = first >> 5, first & 0x1F
        if major == 7:
            if info in _SIMPLE:
                return _SIMPLE[info]
            raise CBORError("a float or a simple value a passkey does not use")
        if major == 6:
            raise CBORError("a tag")
        value = self.argument(info)
        if major == 0:
            return value
        if major == 1:
            return -1 - value
        if major == 2:
            return self.take(value)
        if major == 3:
            try:
                return self.take(value).decode("utf-8")
            except UnicodeDecodeError:
                raise CBORError("text that is not UTF-8") from None
        if depth >= MAX_DEPTH:
            raise CBORError("nested too deep")
        if major == 4:
            if value > self.left():  # each item takes at least one byte
                raise CBORError("an array longer than what is left")
            return [self.item(depth + 1) for _ in range(value)]
        # major 5, a map: each entry takes at least two bytes
        if 2 * value > self.left():
            raise CBORError("a map longer than what is left")
        found: dict = {}
        for _ in range(value):
            key = self.item(depth + 1)
            if isinstance(key, bool) or not isinstance(key, (int, str)):
                raise CBORError("a map key that is not an integer or text")
            if key in found:
                raise CBORError("a map key given twice")
            found[key] = self.item(depth + 1)
        return found


def decode_prefix(data: bytes):
    """One item from the start of data: (the item, how many bytes it took)."""
    reader = _Reader(data)
    value = reader.item(0)
    return value, reader.at


def decode(data: bytes):
    """One item that is the whole of data, with nothing after it."""
    value, used = decode_prefix(data)
    if used != len(data):
        raise CBORError("bytes after the item")
    return value
