"""Signing in with a passkey (ADR-0033 questions 2 to 5, verification 4 and 5): where passkeys are offered, making
one from a session begun by link, signing in with it, each way a sign-in is refused (audited with its reason, the
browser told the same bytes every time), Remove asking twice, and the page's security policy for the one script."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time

import pytest
from starlette.testclient import TestClient

from fake_passkey import Device
from nervus import ui as ui_module
from nervus.audit import AuditError, AuditLog
from nervus.database import Database
from nervus.exposure import check
from nervus.first_run import FirstRun
from nervus.passkeys import CHALLENGES_WAITING, CREATE, GET, Passkeys, Site, site_of
from nervus.script import SCRIPT, SCRIPT_INTEGRITY
from nervus.ui import SECURITY_HEADERS, Setup, build_ui, form_token
from nervus.webauthn import b64url

NAME = "nervus.example"
ORIGIN = "https://nervus.example:8443"
SITE = Site(rp_id=NAME, origin=ORIGIN)
COOKIE = "__Host-nervus-session"
HERE = {"Origin": ORIGIN}


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "nervus.db")
    database.open()
    return database


@pytest.fixture
def audit(tmp_path):
    return AuditLog(path=tmp_path / "audit.jsonl")


@pytest.fixture
def keys(db):
    return Passkeys(db)


def _browser(db, audit, keys, site=SITE, setup=None, secure=True):
    return TestClient(build_ui(db, audit, secure=secure, passkeys=keys, site=site, setup=setup),
                      base_url=ORIGIN, follow_redirects=False)


@pytest.fixture
def browser(db, audit, keys):
    return _browser(db, audit, keys)


def _records(audit):
    return [json.loads(line) for line in audit.path.read_text().splitlines()] if audit.path.exists() else []


def _sign_in_by_link(browser, db) -> str:
    link, _ = db.make_link()
    response = browser.post("/signin", data={"link": link}, headers=HERE)
    assert response.status_code == 303
    return response.cookies[COOKIE]


def _challenge(answer) -> bytes:
    assert answer.status_code == 200, answer.text
    return base64.urlsafe_b64decode(answer.json()["publicKey"]["challenge"] + "==")


def _make(browser, value: str, device: Device, label: str = "This Mac", **wrong):
    token = form_token(value)
    challenge = _challenge(browser.post("/passkey-make-options", data={"form_token": token}, headers=HERE))
    return browser.post("/passkey-make", data={"form_token": token, **device.make(challenge, ORIGIN, label=label,
                                                                                    **wrong)}, headers=HERE)


@pytest.fixture
def made(browser, db):
    """A passkey made from a session begun by link, and a fresh browser with no session."""
    value = _sign_in_by_link(browser, db)
    device = Device(NAME, counter=1)
    answer = _make(browser, value, device)
    assert answer.status_code == 200, answer.text
    browser.cookies.clear()
    return device, answer.json()["passkey"]


def _sign_in(browser, device: Device, challenge: bytes | None = None, headers=HERE, **wrong):
    if challenge is None:
        challenge = _challenge(browser.post("/passkey-options", headers=HERE))
    return browser.post("/passkey-signin", data=device.use(challenge, ORIGIN, **wrong), headers=headers)


def _refusals(audit):
    return [r for r in _records(audit) if r.get("phase") == "refused" and r.get("method") == "passkey"]


# --- where passkeys are offered -----------------------------------------------------------------------------------

@pytest.mark.parametrize("url, site", [
    ("https://nervus.example:8443", Site("nervus.example", "https://nervus.example:8443")),
    ("https://Nervus.Example.:443/", Site("nervus.example", "https://nervus.example")),
    ("https://nervus.example", Site("nervus.example", "https://nervus.example")),
    ("https://192.0.2.10:8443", None),
    ("https://[2001:db8::1]:8443", None),
    ("http://localhost:8443", None),
    ("", None),
])
def test_passkeys_need_a_name_over_https(url, site):
    """ADR-0033 context: a passkey belongs to a DNS name, and needs a certificate the browser trusts."""
    assert site_of(url) == site


def test_without_a_name_nothing_changes(db, audit, keys):
    plain = _browser(db, audit, keys, site=None)
    page = plain.get("/")
    assert "passkey" not in page.text.lower() and "<script" not in page.text
    assert page.headers["content-security-policy"] == SECURITY_HEADERS["content-security-policy"]
    assert plain.get("/nervus.js").status_code == 404
    assert plain.post("/passkey-options", headers=HERE).status_code == 404


def test_plain_http_offers_no_passkeys(db, audit, keys):
    assert "passkey" not in _browser(db, audit, keys, secure=False).get("/").text.lower()


# --- the script and the page's policy (verification 4) ------------------------------------------------------------

def test_the_policy_allows_only_nervus_own_script_and_its_posts_home(browser):
    policy = browser.get("/").headers["content-security-policy"]
    parts = dict(part.strip().split(" ", 1) for part in policy.split(";"))
    assert parts["script-src"] == f"{ORIGIN}/nervus.js"
    assert parts["connect-src"] == "'self'"
    assert parts["default-src"] == "'none'" and parts["style-src"] == "'self'"
    assert "unsafe" not in policy


def test_the_script_served_is_the_one_its_tag_names_by_fingerprint(browser):
    served = browser.get("/nervus.js")
    assert served.status_code == 200 and served.headers["content-type"].startswith("text/javascript")
    assert served.text == SCRIPT
    assert "sha256-" + base64.b64encode(hashlib.sha256(served.content).digest()).decode() == SCRIPT_INTEGRITY
    assert f'<script src="nervus.js" integrity="{SCRIPT_INTEGRITY}" defer></script>' in browser.get("/").text


def test_the_script_writes_no_page_and_reaches_nowhere_else():
    """It sets text, never markup, and posts only to nervus' own routes, by relative address."""
    assert "innerHTML" not in SCRIPT and "outerHTML" not in SCRIPT and "document.write" not in SCRIPT
    assert "eval(" not in SCRIPT and "Function(" not in SCRIPT
    assert set(re.findall(r'post\("([^"]+)"', SCRIPT)) == {"passkey-options", "passkey-signin",
                                                           "passkey-make-options", "passkey-make"}
    assert "http" not in SCRIPT.replace("https://", "")


def test_signed_out_the_page_offers_a_passkey_and_the_link(browser):
    page = browser.get("/").text
    assert 'id="passkey-signin-button"' in page and "nervus-ctl signin" in page
    assert f'data-origin="{ORIGIN}"' in page
    assert "which has not run here" in page  # with scripts off, it says to use the link


# --- making one -----------------------------------------------------------------------------------------------------

def test_a_passkey_is_made_from_a_session_and_listed_in_the_header(browser, db, audit):
    value = _sign_in_by_link(browser, db)
    assert "No passkey yet" in browser.get("/").text
    answer = _make(browser, value, Device(NAME), label="Work laptop")
    assert answer.status_code == 200
    passkey = answer.json()["passkey"]
    home = browser.get("/").text
    assert "Passkeys (1)" in home and "Work laptop" in home and "not used yet" in home
    made = [r for r in _records(audit) if r.get("action") == "passkey-made"]
    assert len(made) == 1 and made[0]["passkey"] == passkey and made[0]["label"] == "Work laptop"
    assert value not in json.dumps(made)


def test_options_for_making_one_ask_for_es256_a_checked_person_and_no_attestation(browser, db):
    value = _sign_in_by_link(browser, db)
    _make(browser, value, Device(NAME))
    options = browser.post("/passkey-make-options", data={"form_token": form_token(value)}, headers=HERE).json()
    key = options["publicKey"]
    assert key["rp"]["id"] == NAME
    assert key["pubKeyCredParams"] == [{"type": "public-key", "alg": -7}]
    assert key["authenticatorSelection"]["userVerification"] == "required"
    assert key["attestation"] == "none"
    assert len(key["excludeCredentials"]) == 1  # the one made: a device is not asked to make it twice


def test_making_one_needs_a_session_and_the_pages_token(browser, db, audit, keys):
    assert browser.post("/passkey-make-options", data={"form_token": "x"}, headers=HERE).status_code == 403
    value = _sign_in_by_link(browser, db)
    assert browser.post("/passkey-make-options", data={"form_token": "wrong"}, headers=HERE).status_code == 403
    assert browser.post("/passkey-make-options", data={"form_token": form_token(value)},
                        headers={"Origin": "https://elsewhere.example"}).status_code == 403
    assert keys.listing() == []


@pytest.mark.parametrize("wrong, reason", [
    ({"checked": False}, "person_not_checked"),
    ({"present": False}, "no_person"),
    ({"rp_id": "elsewhere.example"}, "wrong_name"),
    ({"label": "two\nlines"}, "label"),
    ({"label": "x" * 65}, "label"),
])
def test_making_one_refuses_and_says_why(browser, db, audit, keys, wrong, reason):
    value = _sign_in_by_link(browser, db)
    answer = _make(browser, value, Device(NAME), **wrong)
    assert answer.status_code == 400 and answer.json()["reason"] == reason
    assert keys.listing() == []
    refused = [r for r in _records(audit) if r.get("action") == "passkey-make"]
    assert refused and refused[-1]["reason"] == reason


def test_the_same_passkey_is_not_made_twice(browser, db, keys):
    value = _sign_in_by_link(browser, db)
    device = Device(NAME)
    assert _make(browser, value, device).status_code == 200
    assert _make(browser, value, device).json()["reason"] == "already_made"
    assert len(keys.listing()) == 1


def test_a_challenge_for_making_one_belongs_to_the_session_that_asked(browser, db, audit, keys):
    first = _sign_in_by_link(browser, db)
    challenge = _challenge(browser.post("/passkey-make-options", data={"form_token": form_token(first)},
                                        headers=HERE))
    second = _sign_in_by_link(browser, db)
    answer = browser.post("/passkey-make", data={"form_token": form_token(second),
                                                 **Device(NAME).make(challenge, ORIGIN)}, headers=HERE)
    assert answer.json()["reason"] == "challenge_unknown" and keys.listing() == []


def test_before_a_tier_is_chosen_no_passkey_is_made(db, audit, keys):
    """ADR-0015 decision A: until a tier is chosen, no form but setup's changes anything."""
    setup = Setup(FirstRun(db), check("127.0.0.1", interfaces=lambda: ["127.0.0.1"]))
    browser = _browser(db, audit, keys, setup=setup)
    value = _sign_in_by_link(browser, db)
    answer = browser.post("/passkey-make-options", data={"form_token": form_token(value)}, headers=HERE)
    assert answer.status_code == 400 and answer.json()["reason"] == "tier_not_chosen"
    FirstRun(db).choose_tier(1, by="test")
    assert _make(browser, value, Device(NAME)).status_code == 200


def test_a_passkey_whose_making_cannot_be_audited_is_not_kept(browser, db, audit, keys, monkeypatch):
    value = _sign_in_by_link(browser, db)
    real = AuditLog.record_operator

    def failing(self, action, fields, tool="nervus-ctl"):
        if action == "passkey-made":
            raise AuditError("disk full")
        return real(self, action, fields, tool=tool)
    monkeypatch.setattr(AuditLog, "record_operator", failing)
    answer = _make(browser, value, Device(NAME))
    assert answer.status_code == 500 and answer.json()["reason"] == "audit"
    assert keys.listing() == []


# --- signing in -------------------------------------------------------------------------------------------------------

def test_a_passkey_signs_in_a_fresh_browser(browser, made, audit, keys):
    device, passkey = made
    answer = _sign_in(browser, device)
    assert answer.status_code == 200 and answer.json() == {"signed_in": True}
    cookie = answer.headers["set-cookie"]
    assert cookie.startswith(f"{COOKIE}=") and "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    home = browser.get("/")
    assert "Sign out" in home.text and "last used" in home.text
    signin = [r for r in _records(audit) if r.get("action") == "signin" and r.get("method") == "passkey"]
    assert len(signin) == 1 and signin[0]["passkey"] == passkey
    assert answer.cookies[COOKIE] not in json.dumps(signin) and answer.cookies[COOKIE] not in home.text


def test_options_for_signing_in_name_no_passkey(browser, made):
    options = browser.post("/passkey-options", headers=HERE).json()["publicKey"]
    assert options["allowCredentials"] == [] and options["rpId"] == NAME
    assert options["userVerification"] == "required"


def test_a_challenge_needs_this_pages_origin(browser, made):
    assert browser.post("/passkey-options").status_code == 403
    assert browser.post("/passkey-options", headers={"Origin": "https://elsewhere.example"}).status_code == 403


def _expired(keys):
    return keys.challenge(GET, now=time.time() - 300)


def _refused(browser, audit, attempt):
    answer = attempt()
    assert answer.status_code == 403 and "set-cookie" not in answer.headers
    return answer.content, _refusals(audit)[-1]["reason"]


def test_each_refused_sign_in_is_audited_with_its_reason_and_the_browser_told_the_same(browser, made, audit, keys,
                                                                                         db):
    """Verification 5: a reused challenge, an expired one, a wrong origin, another name's passkey, a removed
    passkey, a signature that does not check, and no person checked."""
    device, passkey = made
    reused = _challenge(browser.post("/passkey-options", headers=HERE))
    assert _sign_in(browser, device, reused).status_code == 200
    browser.cookies.clear()
    stranger = Device(NAME)
    attempts = {
        "challenge_used": lambda: _sign_in(browser, device, reused),
        "challenge_expired": lambda: _sign_in(browser, device, _expired(keys)),
        "wrong_origin": lambda: _sign_in(browser, device, headers={"Origin": "https://elsewhere.example"}),
        "wrong_name": lambda: _sign_in(browser, device, rp_id="elsewhere.example"),
        "unknown_passkey": lambda: _sign_in(browser, stranger),
        "bad_signature": lambda: _sign_in(browser, device, tamper=True),
        "person_not_checked": lambda: _sign_in(browser, device, checked=False),
        "challenge_unknown": lambda: _sign_in(browser, device, b"never given" * 3),
        "wrong_type": lambda: _sign_in(browser, device, kind="webauthn.create"),
    }
    said = set()
    for reason, attempt in attempts.items():
        content, recorded = _refused(browser, audit, attempt)
        assert recorded == reason
        said.add(content)
    assert said == {b'{"error":"refused"}'}
    assert browser.get("/").text.count("Sign out") == 0


def test_the_wrong_origin_inside_the_browsers_account_is_refused(browser, made, audit):
    """The Origin header can be right while the browser's own account names another page: a passkey made for
    this name used from another page of it."""
    device, _ = made
    challenge = _challenge(browser.post("/passkey-options", headers=HERE))
    posted = device.use(challenge, "https://nervus.example:9443")
    assert browser.post("/passkey-signin", data=posted, headers=HERE).status_code == 403
    assert _refusals(audit)[-1]["reason"] == "wrong_origin"


def test_a_counter_that_goes_back_is_refused(browser, made, audit):
    device, _ = made
    assert _sign_in(browser, device).status_code == 200
    browser.cookies.clear()
    device.counter -= 2
    assert _sign_in(browser, device).status_code == 403
    assert _refusals(audit)[-1]["reason"] == "counter_went_back"


def test_malformed_posts_are_refused_and_audited(browser, made, audit):
    for data in ({}, {"credential_id": "!!", "client_data_json": "x"}, {"credential_id": "AA"}):
        assert browser.post("/passkey-signin", data=data, headers=HERE).status_code == 403
        assert _refusals(audit)[-1]["reason"] == "malformed"


def test_only_so_many_sign_in_challenges_wait_at_once(browser, keys):
    for _ in range(CHALLENGES_WAITING):
        assert keys.challenge(GET) is not None
    answer = browser.post("/passkey-options", headers=HERE)
    assert answer.status_code == 429 and int(answer.headers["retry-after"]) > 0
    assert keys.challenge(CREATE, session="s") is not None  # a session's own are counted apart


def test_a_sign_in_that_cannot_be_audited_is_undone(browser, made, audit, db, monkeypatch):
    device, _ = made

    def failing(self, action, fields, tool="nervus-ctl"):
        raise AuditError("disk full")
    monkeypatch.setattr(AuditLog, "record_operator", failing)
    answer = _sign_in(browser, device)
    assert answer.status_code == 500 and "set-cookie" not in answer.headers
    assert db.sign_out_all() == 1  # the link's, from making the passkey; none begun by it


def test_signout_all_ends_a_passkey_session(browser, made, db):
    device, _ = made
    assert _sign_in(browser, device).status_code == 200
    assert "Sign out" in browser.get("/").text
    assert db.sign_out_all() == 2  # the link's, from making the passkey, and the passkey's
    assert "Sign out" not in browser.get("/").text


def test_a_session_begun_by_passkey_lasts_twelve_hours_as_a_links_does(browser, made, db):
    device, _ = made
    answer = _sign_in(browser, device)
    session = db.session(answer.cookies[COOKIE])
    assert session.expires_at - session.signed_in_at == 12 * 3600


# --- removing one -----------------------------------------------------------------------------------------------------

def test_remove_asks_twice_and_the_passkey_then_signs_nothing_in(browser, made, audit, db, keys):
    device, passkey = made
    value = _sign_in_by_link(browser, db)
    token = form_token(value)
    asked = browser.post("/passkey-remove", data={"form_token": token, "passkey_id": passkey}, headers=HERE)
    assert asked.status_code == 200 and "Yes, remove it" in asked.text and "signout" in asked.text
    assert value not in asked.text
    assert [p.id for p in keys.listing()] == [passkey]  # asking removed nothing
    done = browser.post("/passkey-remove", data={"form_token": token, "passkey_id": passkey, "confirm": "yes"},
                        headers=HERE)
    assert done.status_code == 200 and "is removed" in done.text and "Passkeys (0)" in done.text
    assert keys.listing() == []
    assert [r["passkey"] for r in _records(audit) if r.get("action") == "passkey-removed"] == [passkey]
    browser.cookies.clear()
    assert _sign_in(browser, device).status_code == 403
    assert _refusals(audit)[-1]["reason"] == "unknown_passkey"


def test_removing_needs_the_pages_token(browser, made, db, keys):
    _, passkey = made
    _sign_in_by_link(browser, db)
    answer = browser.post("/passkey-remove", data={"form_token": "wrong", "passkey_id": passkey, "confirm": "yes"},
                          headers=HERE)
    assert answer.status_code == 403 and len(keys.listing()) == 1


def test_removing_a_passkey_that_is_not_there_changes_nothing(browser, made, db, keys):
    value = _sign_in_by_link(browser, db)
    for passkey_id in ("pk-0000000000000000", "../etc", ""):
        answer = browser.post("/passkey-remove", data={"form_token": form_token(value), "passkey_id": passkey_id,
                                                       "confirm": "yes"}, headers=HERE)
        assert answer.status_code == 303
    assert len(keys.listing()) == 1


def test_removing_one_does_not_end_the_sessions_it_started(browser, made, db, keys):
    device, passkey = made
    answer = _sign_in(browser, device)
    value = answer.cookies[COOKIE]
    browser.post("/passkey-remove", data={"form_token": form_token(value), "passkey_id": passkey, "confirm": "yes"},
                 headers=HERE)
    assert keys.listing() == [] and db.session(value) is not None


def test_the_session_value_is_on_no_page(browser, made, db):
    """A page carries the form token, derived from the session, never the session's value."""
    device, passkey = made
    value = _sign_in(browser, device).cookies[COOKIE]
    for path in ("/", "/audit", "/nervus.js"):
        assert value not in browser.get(path).text
    asked = browser.post("/passkey-remove", data={"form_token": form_token(value), "passkey_id": passkey},
                         headers=HERE)
    assert value not in asked.text


# --- a database that fails: a refusal on record, never an unrecorded error page ----------------------------------------

def test_a_sign_in_whose_session_cannot_be_started_is_refused_on_record(browser, made, audit, monkeypatch):
    from nervus.database import DatabaseUnusable
    device, passkey = made

    def failing(self, passkey_id, counter, now=None):
        raise DatabaseUnusable("disk full")
    monkeypatch.setattr(Passkeys, "sign_in", failing)
    answer = _sign_in(browser, device)
    assert answer.status_code == 403 and answer.content == b'{"error":"refused"}'
    assert _refusals(audit)[-1]["reason"] == "database" and _refusals(audit)[-1]["passkey"] == passkey


@pytest.mark.parametrize("broken", ["add", "challenge"])
def test_a_passkey_that_cannot_be_kept_is_refused_on_record(browser, db, audit, keys, monkeypatch, broken):
    from nervus.database import DatabaseUnusable
    value = _sign_in_by_link(browser, db)
    if broken == "add":
        monkeypatch.setattr(Passkeys, "add", lambda *a, **k: (_ for _ in ()).throw(DatabaseUnusable("disk full")))
        answer = _make(browser, value, Device(NAME))
    else:
        monkeypatch.setattr(Passkeys, "challenge", lambda *a, **k: (_ for _ in ()).throw(DatabaseUnusable("disk full")))
        answer = browser.post("/passkey-make-options", data={"form_token": form_token(value)}, headers=HERE)
    assert answer.status_code == 500 and answer.json()["reason"] == "database"
    assert [r for r in _records(audit) if r.get("action") == "passkey-make"][-1]["reason"] == "database"


def test_a_sign_in_challenge_that_cannot_be_kept_says_so_without_a_record(browser, audit, monkeypatch):
    from nervus.database import DatabaseUnusable
    monkeypatch.setattr(Passkeys, "challenge", lambda *a, **k: (_ for _ in ()).throw(DatabaseUnusable("disk full")))
    assert browser.post("/passkey-options", headers=HERE).status_code == 503
    assert _refusals(audit) == []
