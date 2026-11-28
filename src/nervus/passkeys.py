"""The operator's passkeys, and the challenges that wait for one (ADR-0033 questions 2 and 4).

A passkey is kept as nervus' own id for it, the device's id, its public key, its counter, the operator's name for
it and two times: nothing secret, since its private half never leaves the operator's device or password manager. A
challenge is kept only as its SHA-256. It lasts CHALLENGE_SECONDS, is used up by the first attempt that names it,
whether or not that attempt succeeds, and is remembered until then and a while after, so a second attempt is
refused as "challenge_used" or "challenge_expired" rather than as unknown. Anyone who can reach the UI may ask for
a sign-in challenge, so at most CHALLENGES_WAITING wait at once; one for making a passkey belongs to the session
that asked, and a session's new one replaces any it had.

Where a passkey can be used: only at a DNS name, the one --ui-url names, over HTTPS (site_of). A bare address
cannot hold a passkey, and browsers turn passkeys off on a page whose certificate they warned about.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass

from nervus.database import Database, Session, start_session

CHALLENGE_SECONDS = 120
CHALLENGES_WAITING = 32
KEEP_SPENT_SECONDS = 15 * 60
LABEL_CHARACTERS = 64
CREATE, GET = "create", "get"
ID_BYTES = 8


@dataclass(frozen=True)
class Site:
    """Where passkeys work: the name a passkey belongs to, and the one page origin it is made and used from."""

    rp_id: str
    origin: str


def site_of(ui_url: str) -> Site | None:
    """The Site --ui-url names, or None where it names none: unset, plain HTTP, or a bare address."""
    if not ui_url:
        return None
    parts = urllib.parse.urlsplit(ui_url)
    host = (parts.hostname or "").rstrip(".").lower()
    if parts.scheme != "https" or not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if not host.isascii():
        return None
    port = parts.port
    return Site(rp_id=host, origin=f"https://{host}" + (f":{port}" if port not in (None, 443) else ""))


@dataclass(frozen=True)
class Passkey:
    id: str
    label: str
    made_at: float
    last_used_at: float | None


@dataclass(frozen=True)
class Stored:
    """A passkey as signing in needs it."""

    id: str
    label: str
    public_key: bytes
    sign_count: int


class SignInRefused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def label_of(text: str, now: float) -> str | None:
    """The operator's name for a passkey: plain text of at most LABEL_CHARACTERS, or, if empty, a dated one.
    None for anything else."""
    text = unicodedata.normalize("NFC", text).strip()
    if not text:
        return "Passkey made " + time.strftime("%Y-%m-%d", time.gmtime(now))
    if len(text) > LABEL_CHARACTERS or any(unicodedata.category(c).startswith("C") for c in text):
        return None
    return text


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def session_hash(value: str) -> str:
    return hashlib.sha256(b"nervus passkey session\0" + value.encode()).hexdigest()


def _now(now: float | None) -> float:
    return time.time() if now is None else now


class Passkeys:
    def __init__(self, database: Database):
        self.database = database

    # --- challenges ---------------------------------------------------------------------------

    def challenge(self, purpose: str, session: str | None = None, now: float | None = None) -> bytes | None:
        """A new challenge for purpose, belonging to session's value when making a passkey; None when
        CHALLENGES_WAITING of its purpose wait already."""
        now = _now(now)
        value = secrets.token_bytes(32)
        owner = session_hash(session) if session is not None else None
        with self.database.transaction() as db:
            db.execute("DELETE FROM passkey_challenge WHERE expires_at <= ?", (now - KEEP_SPENT_SECONDS,))
            if owner is not None:
                db.execute("DELETE FROM passkey_challenge WHERE purpose = ? AND session = ?", (purpose, owner))
            waiting = db.execute("SELECT COUNT(*) FROM passkey_challenge WHERE purpose = ? AND used_at IS NULL "
                                 "AND expires_at > ?", (purpose, now)).fetchone()[0]
            if waiting >= CHALLENGES_WAITING:
                return None
            db.execute("INSERT INTO passkey_challenge (hash, purpose, session, expires_at) VALUES (?, ?, ?, ?)",
                       (_hash(value), purpose, owner, now + CHALLENGE_SECONDS))
        return value

    @staticmethod
    def _use_challenge(db, challenge: bytes, purpose: str, session: str | None, now: float) -> str | None:
        """Use the challenge up; None if it was one that waited, for this purpose and session, in time, or why not."""
        row = db.execute("SELECT purpose, session, expires_at, used_at FROM passkey_challenge WHERE hash = ?",
                         (_hash(challenge),)).fetchone()
        if row is None:
            return "challenge_unknown"
        db.execute("UPDATE passkey_challenge SET used_at = ? WHERE hash = ? AND used_at IS NULL",
                   (now, _hash(challenge)))
        if row[3] is not None:
            return "challenge_used"
        if row[0] != purpose or row[1] != (session_hash(session) if session is not None else None):
            return "challenge_unknown"
        if now >= row[2]:
            return "challenge_expired"
        return None

    def use_challenge(self, challenge: bytes, purpose: str, session: str | None = None,
                      now: float | None = None) -> str | None:
        with self.database.transaction() as db:
            return self._use_challenge(db, challenge, purpose, session, _now(now))

    # --- passkeys -----------------------------------------------------------------------------

    def listing(self) -> list[Passkey]:
        """Every passkey, oldest first, as the header shows them: no key and no device id."""
        with self.database.transaction(write=False) as db:
            rows = db.execute("SELECT id, label, made_at, last_used_at FROM passkey ORDER BY made_at, id").fetchall()
        return [Passkey(*row) for row in rows]

    def credential_ids(self) -> list[bytes]:
        with self.database.transaction(write=False) as db:
            return [row[0] for row in db.execute("SELECT credential_id FROM passkey ORDER BY made_at").fetchall()]

    def by_credential(self, credential_id: bytes) -> Stored | None:
        with self.database.transaction(write=False) as db:
            row = db.execute("SELECT id, label, public_key, sign_count FROM passkey WHERE credential_id = ?",
                             (credential_id,)).fetchone()
        return None if row is None else Stored(*row)

    def add(self, credential_id: bytes, point: bytes, counter: int, label: str,
            now: float | None = None) -> str | None:
        """A new passkey's id; None if that device's passkey is kept already."""
        now = _now(now)
        new_id = "pk-" + secrets.token_hex(ID_BYTES)
        with self.database.transaction() as db:
            if db.execute("SELECT 1 FROM passkey WHERE credential_id = ?", (credential_id,)).fetchone():
                return None
            db.execute("INSERT INTO passkey (id, credential_id, public_key, sign_count, label, made_at) "
                       "VALUES (?, ?, ?, ?, ?, ?)", (new_id, credential_id, point, counter, label, now))
        return new_id

    def remove(self, passkey_id: str) -> str | None:
        """The removed passkey's label; None if there was none of that id."""
        with self.database.transaction() as db:
            row = db.execute("SELECT label FROM passkey WHERE id = ?", (passkey_id,)).fetchone()
            if row is None:
                return None
            db.execute("DELETE FROM passkey WHERE id = ?", (passkey_id,))
        return row[0]

    def sign_in(self, passkey_id: str, counter: int, now: float | None = None) -> tuple[str, Session]:
        """Start a session for a passkey whose signature checked: in one transaction, the passkey is still there,
        its counter moved on (or is 0, as a password manager's stays), and the session begins. SignInRefused."""
        now = _now(now)
        with self.database.transaction() as db:
            row = db.execute("SELECT sign_count FROM passkey WHERE id = ?", (passkey_id,)).fetchone()
            if row is None:
                raise SignInRefused("unknown_passkey")
            if not (counter > row[0] or counter == row[0] == 0):
                raise SignInRefused("counter_went_back")
            db.execute("UPDATE passkey SET sign_count = ?, last_used_at = ? WHERE id = ?", (counter, now, passkey_id))
            return start_session(db, now)
