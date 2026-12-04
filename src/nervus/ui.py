"""The UI's web application: the operator signs in with a link from
`nervus-ctl signin`, and a browser session lasts 12 hours (ADR-0011 question
A, ADR-0012). Later pieces add the rest of its screens.

    GET  /            the home page, or how to sign in
    GET  /audit       the audit log, filtered and paged by the address; with
                      ?at=, one row's own page (ADR-0013)
    GET  /clients     every client, lockdown, and issuing a token (ADR-0014)
    POST /clients     switch a client off or on, lockdown on or off, issue a
                      token, or revoke one issued here
    GET  /machines    machines enrolled here, codes made lately, and adding
                      a machine (ADR-0024)
    POST /machines    connect to a machine and ask for its admin login, enroll
                      it with that login, make a code and show its line,
                      change a machine's address, or remove one and show what
                      takes nervus off it (ADR-0026)
    GET  /enrolling   the progress of an enrollment by login, by its code's id
    GET  /backups     nervus' backups, the last check that passed, and where
                      copies go (ADR-0027); with ?download=, one backup
    POST /backups     make a backup now
    GET  /setup       first-run setup: the non-goals, the tier, and the ranges
                      declared internal (ADR-0015)
    POST /setup       choose the tier, declare a range internal, or withdraw
                      a declaration
    GET  /signin      what a link opens: one button
    POST /signin      the button: spend the link, start a session
    POST /signout     end this browser's session
    GET  /nervus.css  the stylesheet
    GET  /nervus.js   the one script, for passkeys (ADR-0033 question 3)

Passkeys (ADR-0033 questions 2 to 5), only where --ui-url names nervus by a
DNS name over HTTPS (passkeys.site_of): every route a POST from that one
origin, and every answer but Remove's for the script, in JSON.

    POST /passkey-options       a challenge for signing in; needs no session
    POST /passkey-signin        a passkey used: a session, as a link's
    POST /passkey-make-options  a challenge for making one, for this session
    POST /passkey-make          a new passkey, checked and kept
    POST /passkey-remove        a passkey removed, after a page that asks first

What protects it, beyond the link itself:
- The session cookie goes only to this host, only over HTTPS, never to a
  script, and never with a request another site starts (SameSite=Strict).
- A form posted from another origin is refused, and Sign out also needs a
  token only nervus' own page carries, derived from the session.
- Every response carries SECURITY_HEADERS: no script runs, nothing loads from
  elsewhere, no other site can frame a page, nothing is cached, and no
  address, such as the sign-in page's, is sent to another site as a referrer.
- Sign-ins, refused links and sign-outs are audited, actor "operator", with
  the browser's address and the link and session by their audit ids
  (decision 6). A sign-in whose record cannot be written is undone.
- Every form refused is audited too, as a refusal: the page, the action asked
  and why not, with the machine, token or range it named. Its fields are named
  one by one, never taken from the form, which can hold a password. A post
  that carries no session is refused without a record, as a call with no token
  is: anyone who can reach the port could otherwise write to the audit log.
- Connect is audited the same way before nervus contacts the machine: the
  name, the address it reaches out to and the level. Without that record it
  contacts nothing (ADR-0001 section 10).
- A backup is downloaded only once its download is audited, and only by a
  name the backup folder holds; a path is never taken from the address. No
  page opens a backup: that needs the recovery key, which never comes here
  (ADR-0027 question 5).

Until a tier is chosen, every signed-in page but setup sends the browser to
setup, and every other form changes nothing (ADR-0015 decision A). MCP is
not held back meanwhile.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import anyio.to_thread
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from nervus.audit import AuditError, AuditLog
from nervus import restore
from nervus.audit_view import Cursor, Query, count_since, read_page, read_row
from nervus.backup import kept as backup_kept, made_at as backup_made_at
from nervus.config import ConfigError
from nervus.auth import Tokens
from nervus.clients import clients_view
from nervus.database import Database, DatabaseUnusable, LinkRefused, Session, TokenRefused, audit_id
from nervus.enrolled_hosts import LEVELS, EnrolledHostStore, HostRefused, check
from nervus.enrollment_codes import LOGIN, EnrollmentCodes
from nervus.enrollments import EnrollmentRefused, host_keys
from nervus.exposure import Exposure
from nervus.first_run import FirstRun, SetupRefused
from nervus.accounts import READONLY, READWRITE, MachineAccounts, has_both
from nervus.host_enrollment import enroll_line, enroll_url, remove_commands, remove_readonly_commands
from nervus.laptop import laptop_line, laptop_url, powershell_line
from nervus import webauthn
from nervus.passkeys import CHALLENGE_SECONDS, CREATE, GET, Passkeys, SignInRefused, Site, label_of
from nervus.script import SCRIPT
from nervus.webauthn import Refused
from nervus.token_codes import CLIENTS, TokenCodes, silent_readwrite_tokens
from nervus.host_login import LoginEnrollment, LoginRefused, LoginRun, fingerprint, key_file
from nervus.pages import (
    PLAIN_HTTP,
    PLAIN_HTTP_TOKENS,
    STYLESHEET,
    Markup,
    Overview,
    Standing,
    page_audit,
    page_audit_row,
    page_backups,
    page_clients,
    page_enroll_confirm,
    page_enroll_lines,
    page_enroll_login,
    page_enrolling,
    page_home,
    page_machine_removed,
    page_machines,
    page_names_confirm,
    page_passkey_remove,
    page_passkey_removed,
    names_hidden,
    page_setup,
    page_signed_out,
    page_signin,
    page_token_issued,
    page_token_shown,
)
from nervus.switches import Switches, SwitchesSwapped, SwitchesUnreadable, change_switches, load_switches

# Never Strict-Transport-Security. With a certificate nobody vouches for, as
# nervus' own is, a browser that has seen it refuses to let the operator past
# its certificate warning at all.
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "x-content-type-options": "nosniff",
    # same-origin, not no-referrer: under no-referrer a browser sends
    # "Origin: null" with a page's own form posts (the Fetch standard), which
    # the origin check must refuse. Found in a browser, 2026-10-07. A page here
    # links to no other site and may load nothing from one, so the sign-in
    # page's address, which holds its link, still goes nowhere but nervus.
    "referrer-policy": "same-origin",
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
}



def security_headers(site: Site | None = None) -> dict[str, str]:
    """SECURITY_HEADERS, and where passkeys are offered, nervus' one script by
    its address (the tag that loads it carries its fingerprint, so a browser
    runs it only if every byte is nervus'), and its posts back to nervus
    itself (ADR-0033 question 3). No other script, nothing inline, nothing
    from elsewhere."""
    if site is None:
        return dict(SECURITY_HEADERS)
    return {**SECURITY_HEADERS, "content-security-policy": (
        f"default-src 'none'; style-src 'self'; script-src {site.origin}/nervus.js; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")}


# Forms here hold a link or a token; anything larger is not a form of nervus'.
MAX_BODY_BYTES = 64 * 1024

# All a browser signing in is told of a refused passkey, whatever the reason: the reason is in the audit log.
REFUSED_PASSKEY = {"error": "refused"}
PASSKEY_ID = re.compile(r"pk-[0-9a-f]{16}")
REFUSED_LINK = "That link cannot be used. A link works once, within 5 minutes; make another with nervus-ctl signin."
ANOTHER_SITE = "posted from another site, not from nervus' own page"
NO_FORM_TOKEN = "posted without the token nervus' own page carries for this session"
_ACTION = re.compile(r"[a-z][a-z-]{0,31}")


def _position(text: str | None) -> int | None:
    """A position in the audit log, from the address: plain decimal digits, or
    nothing. The reader checks that it fits the file."""
    return int(text) if text is not None and re.fullmatch(r"[0-9]{1,20}", text) else None


@dataclass(frozen=True)
class Management:
    """What the clients page works with (ADR-0014): every token nervus
    accepts, the switch file nervus re-reads on every request, the
    inventory's host names, from which a token's hosts are chosen, and those
    of them marked `issue: never`, which are neither offered nor issued
    (ADR-0019 decision D)."""

    tokens: Tokens
    switches: Path
    hosts: list[str]
    never_issued: frozenset[str] = frozenset()
    # ADR-0032 question 5: the one-time codes that hand each token issued here to its laptop; nervus' key as
    # curl pins it, None while MCP serves plain HTTP; MCP's port; and the host a laptop reaches nervus at,
    # from --ui-url, or "" for the one the browser used.
    codes: TokenCodes | None = None
    pin: Callable[[], str | None] = lambda: None
    port: int = 8000
    nervus_host: str = ""


@dataclass(frozen=True)
class Machines:
    """What the machines page works with (ADR-0024): the enrollment codes and
    the enrolled-host store; nervus' key as curl pins it, read at each page,
    None while MCP serves plain HTTP; MCP's port; the names hosts.yaml has,
    which are not enrolled here; the host a machine reaches nervus at, from
    --ui-url, or "" for the one the browser used; and, where nervus can log in
    to a machine with an admin login given once, what does it (ADR-0026)."""

    codes: EnrollmentCodes
    store: EnrolledHostStore
    pin: Callable[[], str | None]
    port: int
    by_hand: list[str]
    nervus_host: str = ""
    login: LoginEnrollment | None = None
    # ADR-0031: what each machine's accounts are, and the machines described by
    # hand that may be given a read-only account from this page (question 4).
    accounts: MachineAccounts | None = None
    described: dict = field(default_factory=dict)
    # For each of those, the accounts every hosts.yaml entry at its address is
    # described with, none of which may be its read-only account (procedure 068, section 12).
    taken: dict = field(default_factory=dict)
    # nervus' key words, its authority's and its own, as a line holds them: the removal commands take the line
    # off an account that was there before nervus by them (ADR-0031 question 9).
    key_words: Callable[[], tuple] = lambda: ()
    # The script a code's line fetches, by the code and its URL, shown beneath the line (ADR-0032 question 7),
    # and "", or no script and why the line would be refused.
    shown: Callable[[str, str], tuple[str | None, str]] = lambda value, url: (None, "")
    # In nervus' container image, the one address Docker opens nervus' ports on (--published-on), for the words
    # beside a machine's line; "" elsewhere. And whether nervus sees where a machine's report comes from: not in
    # Docker Desktop, where a machine's line needs the machine's address given (ADR-0036 "Decided again").
    published_on: str = ""
    callers_seen: bool = True


@dataclass(frozen=True)
class Setup:
    """What first-run setup works with (ADR-0015): the store of the tier and
    the ranges declared internal, and what the address check found at start,
    matched again with the declared ranges at every page (decision D, as
    clarified on 2026-10-20)."""

    store: FirstRun
    exposure: Exposure


@dataclass(frozen=True)
class Backups:
    """What the backups page works with (ADR-0027): the folder nervus keeps
    them in, the recovery key's public half, and what makes one now, as
    `nervus-ctl backup` does, its record the UI's."""

    folder: Path
    recovery_key: Path
    make: Callable[[], object]


class _Refused(Exception):
    """An action that does not apply, and why, for the operator: 400."""


def form_token(session_value: str) -> str:
    """The token nervus' own pages put in their forms, for one session.

    A page on another site can make the operator's browser post a form here,
    with the session cookie if SameSite ever failed, but cannot read nervus'
    page to learn this. It is a hash of the session's value, so it needs no
    storage and tells nothing of the value.
    """
    return hashlib.sha256(b"nervus form token\0" + session_value.encode()).hexdigest()


class _SecurityHeaders:
    """Put the security headers on every response, the router's own 404 and
    405 included, in place of any the application set."""

    def __init__(self, app, headers: dict[str, str] | None = None):
        self.app = app
        self.headers = SECURITY_HEADERS if headers is None else headers

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.decode("latin-1").lower() not in self.headers]
                headers += [(k.encode("latin-1"), v.encode("latin-1")) for k, v in self.headers.items()]
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def build_ui(database: Database, audit: AuditLog, secure: bool, management: Management | None = None,
             machines: Machines | None = None, setup: Setup | None = None,
             backups: Backups | None = None, passkeys: Passkeys | None = None,
             site: Site | None = None) -> Starlette:
    """The UI as an ASGI application.

    `secure`: the UI is served over HTTPS, so its cookie is Secure and named
    __Host-, which binds it to this host and path /. Off loopback it always is
    (ADR-0011 question B); plain HTTP on loopback cannot carry a Secure cookie.
    `setup`: first-run setup (ADR-0015), which also gives every signed-in page
    its tier and its warning or notes. nervus always gives it; without it, as
    in tests of other pages, there is no setup page and no page is held back.
    `backups`: the backups page, and the warning on every page a day without
    a new backup gives (ADR-0027 question 4).
    `passkeys`, `site`: signing in with a passkey (ADR-0033), offered only
    with both, over HTTPS: `site` is where --ui-url says browsers reach nervus.
    """
    cookie = "__Host-nervus-session" if secure else "nervus-session"
    if passkeys is None or not secure:
        site = None

    def signed_out(notice: str = "") -> Markup:
        return page_signed_out(notice=notice, passkeys_at=site.origin if site is not None else "")

    def with_session(response: Response, value: str, session: Session) -> Response:
        response.set_cookie(cookie, value, max_age=int(session.expires_at - session.signed_in_at),
                            path="/", secure=secure, httponly=True, samesite="strict")
        return response

    def page(markup: Markup, status: int = 200) -> HTMLResponse:
        return HTMLResponse(str(markup), status_code=status)

    def address(request: Request) -> str | None:
        return request.client.host if request.client else None

    def same_origin(request: Request) -> bool:
        """A browser names the origin of the page a form was posted from. It
        must be this one: the scheme and the host the browser asked for."""
        origin = request.headers.get("origin")
        if origin is None:
            return True  # not a browser's cross-site post; the link or the token still decides
        return origin == f"{request.url.scheme}://{request.headers.get('host', '')}"

    def refused() -> PlainTextResponse:
        return PlainTextResponse("Refused: this request did not come from nervus' own page.", status_code=403)

    def refusal(request: Request, page_name: str, action: str, reason: str, **named: object) -> None:
        """A form that changed nothing, on record: the page, what was asked and
        why not, as a client's refused call is (ADR-0001 section 10; ADR-0012
        decision 6 as amended). `named` is what the form was about, given one by
        one by the caller and never taken from the form whole, which on the
        login holds a password. A refusal changes nothing, so it stands whether
        or not its record can be written."""
        fields = {"actor": "operator", "page": page_name,
                  "action": action if _ACTION.fullmatch(action) else "(not an action nervus knows)",
                  **{name: value for name, value in named.items() if value not in ("", None)},
                  "reason": reason, "address": address(request)}
        try:
            audit.record_refusal("ui", fields)
        except AuditError as exc:
            print(f"nervus: a refusal in the UI was not audited: {exc}", file=sys.stderr, flush=True)

    async def not_ours(request: Request, page_name: str, why: str, action: str | None = None) -> PlainTextResponse:
        """A post that did not come from nervus' own page: refused, and
        recorded where the browser carries a session, since a signed-in browser
        was then made to send it. With no session there is no record, as for a
        call with no token: anyone who can reach the port could otherwise write
        to the audit log."""
        if await session_of(request) is not None:
            if action is None:
                action = str((await request.form()).get("action", ""))
            refusal(request, page_name, action, why)
        return refused()

    async def session_of(request: Request) -> tuple[str, Session] | None:
        value = request.cookies.get(cookie)
        if not value:
            return None
        found = await anyio.to_thread.run_sync(database.session, value)
        return None if found is None else (value, found)

    def read_standing() -> Standing:
        backup_warning = restore.stale(restore.listing(backups.folder)) if backups is not None else ""
        if setup is None:
            return Standing(backup_warning=backup_warning, **passkeys_standing())
        tier = setup.store.tier()
        exposure = setup.exposure.with_declared(setup.store.declared())
        return Standing(tier=None if tier is None else tier.tier, warning=exposure.warning(),
                        notes=tuple(exposure.notes()), backup_warning=backup_warning, **passkeys_standing())

    def passkeys_standing() -> dict:
        """The header's passkeys, where they are offered; none where they
        cannot be read, rather than a list that says there are none."""
        if site is None:
            return {}
        try:
            return {"passkeys": tuple(passkeys.listing()), "passkeys_at": site.origin}
        except DatabaseUnusable:
            return {}

    def restored_note() -> str:
        """After a restore, until the next backup (ADR-0027 question 6)."""
        if backups is None:
            return ""
        try:
            return restore.restored_note(restore.events(database))
        except DatabaseUnusable:
            return ""

    async def standing_now() -> Standing:
        """The tier and the warning or notes, read for each page, so a change
        at setup shows at once."""
        return await anyio.to_thread.run_sync(read_standing)

    async def signed_in(request: Request) -> tuple[str, Session, Standing] | Response:
        """The browser's session and what stands on its pages; or how to sign
        in; or, until a tier is chosen, setup (ADR-0015 decision A)."""
        found = await session_of(request)
        if found is None:
            return page(signed_out())
        standing = await standing_now()
        if setup is not None and standing.tier is None:
            return RedirectResponse("setup", status_code=303)
        return (*found, standing)

    async def form_field(request: Request, name: str) -> str:
        value = (await request.form()).get(name)
        return value if isinstance(value, str) else ""

    async def home(request: Request) -> Response:
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        value, session, standing = found
        return page(page_home(until=session.expires_at, form_token=form_token(value), standing=standing,
                              overview=await overview_now()))

    async def overview_now() -> Overview:
        """The Overview's figures (ADR-0033 question 7), each read now, in a
        worker thread. One that cannot be read is left out, or for the calls
        said to be unknown; none stops the page."""
        def read() -> Overview:
            since = time.time() // 86400 * 86400  # midnight UTC, as every time on these pages is
            machines_now: int | None = None
            if management is not None or machines is not None:
                names = set(management.hosts) if management is not None else set()
                if machines is not None:
                    names |= set(machines.described)
                    try:
                        names |= {m.name for m in machines.store.all()}
                    except DatabaseUnusable:
                        pass
                machines_now = len(names)
            clients = off = None
            lockdown = unreadable = False
            if management is not None:
                try:
                    tokens = [t.id for t in management.tokens.in_file()] + [i.token.id for i in database.issued_tokens()]
                except DatabaseUnusable:
                    tokens = None
                try:
                    state = load_switches(management.switches)
                    lockdown, disabled = state.lockdown, state.disabled
                except SwitchesUnreadable:
                    unreadable, disabled = True, frozenset()
                if tokens is not None:
                    clients, off = len(tokens), sum(1 for t in tokens if t in disabled)
            try:
                count = count_since(audit.path, since)
            except OSError:
                count = None
            last = None
            if backups is not None:
                found = restore.listing(backups.folder)
                last = max((b.made_at for b in found), default=None)
            return Overview(machines=machines_now, clients=clients, clients_off=off or 0, lockdown=lockdown,
                            switches_unreadable=unreadable,
                            calls=None if count is None else count.calls,
                            refused=0 if count is None else count.refused,
                            more=False if count is None else count.more, since=since,
                            last_backup=last, backups=backups is not None)
        return await anyio.to_thread.run_sync(read)

    async def signin_page(request: Request) -> Response:
        link = request.query_params.get("link", "")
        return page(page_signin(link=link) if link else signed_out())

    async def signin(request: Request) -> Response:
        if not same_origin(request):
            return await not_ours(request, "signin", ANOTHER_SITE, action="signin")
        link = await form_field(request, "link")
        where = address(request)
        try:
            value, session = await anyio.to_thread.run_sync(database.use_link, link)
        except LinkRefused as exc:
            audit.record_refusal("ui", {"actor": "operator", "action": "signin", "reason": exc.reason,
                                        "link": audit_id(link), "address": where})
            return page(signed_out(notice=REFUSED_LINK), 403)
        try:
            audit.record_operator("signin", {"link": audit_id(link), "session": audit_id(value),
                                             "expires": session.expires_at, "address": where}, tool="ui")
        except AuditError as exc:
            # ADR-0001 section 10: what cannot be audited does not happen.
            await anyio.to_thread.run_sync(database.sign_out, value)
            print(f"nervus: a sign-in was undone: {exc}", file=sys.stderr, flush=True)
            return page(signed_out(
                notice="nervus could not write its audit log, so you are not signed in."), 500)
        return with_session(RedirectResponse("./", status_code=303), value, session)

    async def signout(request: Request) -> Response:
        if not same_origin(request):
            return await not_ours(request, "signout", ANOTHER_SITE, action="signout")
        found = await session_of(request)
        token = await form_field(request, "form_token")
        if found is not None:
            value, _ = found
            if not hmac.compare_digest(token, form_token(value)):
                return await not_ours(request, "signout", NO_FORM_TOKEN, action="signout")
            await anyio.to_thread.run_sync(database.sign_out, value)
            try:
                audit.record_operator("signout", {"session": audit_id(value), "address": address(request)},
                                      tool="ui")
            except AuditError as exc:
                # Signing out only takes access away; it stands without its record.
                print(f"nervus: a sign-out was not audited: {exc}", file=sys.stderr, flush=True)
        response = page(signed_out(notice="Signed out."))
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="strict")
        return response

    async def audit_log(request: Request) -> Response:
        """The audit log, read from the file nervus writes, in a worker thread
        so a long read does not stop nervus answering (ADR-0013). Reading it
        writes nothing: views are not audited (decision G)."""
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        value, session, standing = found
        framing = {"until": session.expires_at, "form_token": form_token(value), "standing": standing}
        params = request.query_params
        cant_read = "nervus could not read its audit log: {}"
        if "at" in params:
            at = _position(params["at"])
            try:
                row = None if at is None else await anyio.to_thread.run_sync(read_row, audit.path, at)
            except OSError as exc:
                return page(page_audit(rows=[], query=Query(), older=None, paged=False,
                                       notice=cant_read.format(exc), **framing), 500)
            return page(page_audit_row(row=row, **framing), 200 if row is not None else 404)
        query = Query(client=params.get("client", ""), host=params.get("host", ""), tool=params.get("tool", ""),
                      kind=params.get("kind", ""), text=params.get("q", ""))
        before, upto = _position(params.get("before")), _position(params.get("upto"))
        cursor = Cursor(before, upto) if before is not None and upto is not None else None
        try:
            found_page = await anyio.to_thread.run_sync(read_page, audit.path, query, cursor)
        except OSError as exc:
            return page(page_audit(rows=[], query=query, older=None, paged=cursor is not None,
                                   notice=cant_read.format(exc), **framing), 500)
        return page(page_audit(rows=found_page.rows, query=query, older=found_page.older,
                               paged=cursor is not None, **framing))

    # --- client management (ADR-0014) -------------------------------------------------

    async def clients_page(request: Request, value: str, session: Session, notice: str = "",
                           status: int = 200) -> Response:
        assert management is not None
        view = await anyio.to_thread.run_sync(lambda: clients_view(
            management.tokens, database.issued_tokens(), management.switches, audit.path,
            lines=management.codes.of_tokens() if management.codes is not None else {}))
        offered = [h for h in await issuable() if h not in management.never_issued]
        return page(page_clients(view=view, hosts=offered, until=session.expires_at, both=await both_accounts(),
                                 form_token=form_token(value), standing=await standing_now(), notice=notice,
                                 by_line=management.codes is not None and management.pin() is not None), status)

    def laptop_page(request: Request, token_id: str, code, code_value: str, session: Session, value: str,
                    standing: Standing) -> Markup:
        """The lines that hand a token to its laptop, and nervus' key to check first (ADR-0032 questions 4,
        5 and 11; ADR-0038), shown this once: nervus keeps only the code's hash."""
        pin = management.pin()
        host = management.nervus_host or request.url.hostname or ""
        return page_token_issued(token_id=token_id, client=CLIENTS[code.client], pin=pin, host=host,
                                 line=laptop_line(laptop_url(host, management.port, code_value), pin),
                                 windows_line=powershell_line(laptop_url(host, management.port, code_value, True), pin),
                                 until=session.expires_at, form_token=form_token(value), standing=standing,
                                 prompt=code.prompt)

    async def clients(request: Request) -> Response:
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        if management is None:
            return PlainTextResponse("Client management is not set up in this nervus.", status_code=404)
        return await clients_page(request, *found[:2])

    async def both_accounts() -> frozenset[str]:
        """The machines a token may be read-only or read-write on (ADR-0031):
        those with a read-only account beside their read-write one, as nervus
        checked them; offered with an explicit pick."""
        if machines is None or machines.accounts is None:
            return frozenset()
        kept = {a.name: a for a in await anyio.to_thread.run_sync(machines.accounts.all)}
        rows = await anyio.to_thread.run_sync(machines.store.all)
        found = {name for name, host in machines.described.items()
                 if name in kept and kept[name].enrolled_at is None and kept[name].readonly}
        found |= {row.name for row in rows if has_both(row.as_host(kept.get(row.name)))
                  and row.name not in management.hosts}
        return frozenset(found)

    async def issuable() -> list[str]:
        """The machines a token may name: hosts.yaml's, then those enrolled
        here, read now (ADR-0024 decision 3)."""
        enrolled = [] if machines is None else [m.name for m in await anyio.to_thread.run_sync(machines.store.all)]
        return list(management.hosts) + [m for m in enrolled if m not in management.hosts]

    async def switch(change: Callable[[Switches], Switches]) -> Switches:
        return await anyio.to_thread.run_sync(change_switches, management.switches, change)

    async def recorded(action: str, fields: dict, undo: Callable[[], object] | None = None) -> str | None:
        """Write an action's audit record. If it cannot be written, undo the
        action unless it took access away (`undo` None), which stands. Returns
        the notice to show, or None if the record was written."""
        try:
            audit.record_operator(action, fields, tool="ui")
            return None
        except AuditError as exc:
            if undo is None:
                print(f"nervus: a {action} in the UI stands but was not audited: {exc}", file=sys.stderr, flush=True)
                return None
            await anyio.to_thread.run_sync(undo)
            print(f"nervus: a {action} in the UI was undone, not audited: {exc}", file=sys.stderr, flush=True)
            return "nervus could not write its audit log, so nothing changed."

    async def manage(request: Request) -> Response:
        if not same_origin(request):
            return await not_ours(request, "clients", ANOTHER_SITE)
        found = await signed_in(request)
        if isinstance(found, RedirectResponse):
            return found  # setup first: nothing here changes (ADR-0015 decision A)
        if isinstance(found, Response) or management is None:
            return refused()
        value, session, standing = found
        form = await request.form()
        if not hmac.compare_digest(str(form.get("form_token", "")), form_token(value)):
            return await not_ours(request, "clients", NO_FORM_TOKEN)
        action, token_id = str(form.get("action", "")), str(form.get("id", ""))
        where = {"address": address(request)}
        try:
            if action in ("off", "on"):
                known = management.tokens.file_ids() | {
                    i.token.id for i in await anyio.to_thread.run_sync(database.issued_tokens)}
                if token_id not in known:
                    raise _Refused(f"There is no token {token_id}.")
                if action == "off":
                    await switch(lambda s: Switches(s.lockdown, s.disabled | {token_id}))
                    await recorded("lock", {"target": token_id, "kill_work": False, **where})
                else:
                    def lift(s: Switches) -> Switches:
                        if token_id not in s.disabled:
                            raise _Refused(f"{token_id} is not switched off.")
                        return Switches(s.lockdown, s.disabled - {token_id})
                    await switch(lift)
                    failed = await recorded("unlock", {"target": token_id, **where}, undo=lambda: change_switches(
                        management.switches, lambda s: Switches(s.lockdown, s.disabled | {token_id})))
                    if failed:
                        return await clients_page(request, value, session, failed, 500)
            elif action == "lockdown-on":
                await switch(lambda s: Switches(True, s.disabled))
                await recorded("lock", {"target": "all", "kill_work": False, **where})
            elif action == "lockdown-off":
                await switch(lambda s: Switches(False, s.disabled))
                failed = await recorded("unlock", {"target": "all", **where}, undo=lambda: change_switches(
                    management.switches, lambda s: Switches(True, s.disabled)))
                if failed:
                    return await clients_page(request, value, session, failed, 500)
            elif action == "issue":
                hosts = [str(h) for h in form.getlist("hosts")]
                known = await issuable()
                both = await both_accounts()
                unknown = [h for h in hosts if h not in known]
                if unknown:
                    raise _Refused(f"Not in the inventory: {', '.join(unknown)}.")
                # ADR-0031: each machine with both accounts has an explicit pick, and only those have one.
                picked = {k[len("level-"):]: str(form.get(k)) for k in form.keys() if k.startswith("level-")}
                strays = sorted(set(picked) - both) + sorted(h for h in hosts if h in both)
                if strays:
                    raise _Refused(f"Not issued: {', '.join(strays)} cannot be read-only on this token here, or was "
                                   f"given twice.")
                unpicked = sorted(h for h in both if h not in management.never_issued
                                  and picked.get(h) not in ("none", "read-only", "read-write"))
                if unpicked:
                    raise _Refused(f"Not issued: choose for {', '.join(unpicked)} whether this token is on it, "
                                   f"read-only or read-write.")
                readonly = sorted(h for h, level in picked.items() if level == "read-only")
                hosts += [h for h, level in picked.items() if level in ("read-only", "read-write")]
                # ADR-0032 question 5 and ADR-0038: the client from a list, so the laptop's script can rely on it;
                # "other" by name.
                kind, project = str(form.get("client", "")), str(form.get("project", ""))
                if kind not in CLIENTS:
                    raise _Refused("Not issued: choose the client it is for: Antigravity, Claude Code, Codex, "
                                   "Cursor, or another.")
                client = kind if kind != "other" else str(form.get("client-name", "")).strip()
                if not client:
                    raise _Refused("Not issued: give the other client's name.")
                if management.codes is None or management.pin() is None:
                    # ADR-0032 question 13 a: over plain HTTP no line can pin nervus' key, so the value is shown
                    # once, as before ADR-0032.
                    try:
                        issued = await anyio.to_thread.run_sync(lambda: database.issue_token(
                            token_id, client, project, hosts, taken=management.tokens.file_ids(),
                            never_issued=management.never_issued, readonly=readonly))
                    except TokenRefused as exc:
                        raise _Refused(f"Not issued: {exc}.") from exc
                    failed = await recorded("issue_token", {"target": token_id, "client": client.strip(),
                                                            "client_kind": kind, "project": project.strip(),
                                                            "hosts": sorted(set(hosts)), "read_only": readonly,
                                                            "shown_once": True, **where},
                                            undo=lambda: database.revoke_token(token_id))
                    if failed:
                        return await clients_page(request, value, session, failed, 500)
                    return page(page_token_shown(token_id=token_id, value=issued, until=session.expires_at,
                                                 form_token=form_token(value), standing=standing))
                # ADR-0038 question 2: macOS Keychain per-reconnect prompting defaults to full (root) or
                # unverified by-hand read-write access; standard and read-only tokens store silently in 0600 files.
                prompt_mode = str(form.get("macos-prompt", "auto") or "auto")
                if prompt_mode not in ("auto", "always", "never"):
                    raise _Refused("Not issued: choose when macOS prompts before reading the token: automatic, "
                                   "always, or never.")
                if prompt_mode == "always":
                    prompt = True
                elif prompt_mode == "never":
                    prompt = False
                else:
                    enrolled_levels = (
                        {} if machines is None
                        else {row.name: row.level for row in await anyio.to_thread.run_sync(machines.store.all)
                              if row.name not in management.hosts}
                    )
                    rw = set(hosts) - set(readonly)
                    prompt = any(enrolled_levels.get(h) in (None, "full") for h in rw)
                try:
                    code_value, code = await anyio.to_thread.run_sync(lambda: management.codes.issue(
                        token_id, kind, client, project, hosts, taken=management.tokens.file_ids(),
                        never_issued=management.never_issued, readonly=readonly, prompt=prompt))
                except TokenRefused as exc:
                    raise _Refused(f"Not issued: {exc}.") from exc

                def unissue() -> None:
                    database.revoke_token(token_id)  # its code with it
                failed = await recorded("issue_token", {"target": token_id, "client": client.strip(),
                                                        "client_kind": kind, "project": project.strip(),
                                                        "hosts": sorted(set(hosts)), "read_only": readonly,
                                                        "macos_prompt": prompt, "code_id": code.id, **where},
                                        undo=unissue)
                if failed:
                    return await clients_page(request, value, session, failed, 500)
                return page(laptop_page(request, token_id, code, code_value, session, value, standing))
            elif action == "new-line":
                # ADR-0032 question 5: a token whose line expired unused gets another; one handed over, never.
                if management.codes is None or management.pin() is None:
                    raise _Refused(PLAIN_HTTP_TOKENS)
                try:
                    code_value, code = await anyio.to_thread.run_sync(management.codes.again, token_id)
                except ValueError as exc:
                    raise _Refused(f"No new line: {exc}.") from exc
                failed = await recorded("token_code", {"target": token_id, "code_id": code.id, **where},
                                        undo=lambda: management.codes.cancel(code.id))
                if failed:
                    return await clients_page(request, value, session, failed, 500)
                return page(laptop_page(request, token_id, code, code_value, session, value, standing))
            elif action == "revoke":
                ours = {i.token.id for i in await anyio.to_thread.run_sync(database.issued_tokens)}
                if token_id not in ours:
                    raise _Refused(f"{token_id} was not issued here, so it cannot be revoked here.")
                if str(form.get("confirm", "")) != token_id:
                    raise _Refused(f"To revoke {token_id}, type its id exactly. Nothing was revoked.")
                # Its one-time codes go with it, in the same transaction (ADR-0032).
                await anyio.to_thread.run_sync(database.revoke_token, token_id)
                await recorded("revoke_token", {"target": token_id, **where})
            else:
                raise _Refused("That is not an action nervus knows.")
        except _Refused as exc:
            refusal(request, "clients", action, str(exc), target=token_id)
            return await clients_page(request, value, session, str(exc), 400)
        except SwitchesSwapped as exc:
            refusal(request, "clients", action, f"Nothing changed: {exc}.", target=token_id)
            return await clients_page(request, value, session, f"Nothing changed: {exc}.", 409)
        except SwitchesUnreadable as exc:
            said = f"Nothing changed: the switch file is unreadable ({exc})."
            refusal(request, "clients", action, said, target=token_id)
            return await clients_page(request, value, session, said, 409)
        return RedirectResponse("clients", status_code=303)

    # --- machines (ADR-0024) ----------------------------------------------------------

    async def machines_page(value: str, session: Session, notice: str = "", status: int = 200) -> Response:
        assert machines is not None
        rows = await anyio.to_thread.run_sync(machines.store.all)
        codes = await anyio.to_thread.run_sync(machines.codes.recent)
        kept = {a.name: a for a in await anyio.to_thread.run_sync(machines.accounts.all)} if machines.accounts else {}
        described = [(name, host.agent_user, kept[name].readonly if name in kept and kept[name].enrolled_at is None
                      else None) for name, host in sorted(machines.described.items())]
        return page(page_machines(machines=rows, codes=codes, by_hand=list(machines.by_hand), described=described,
                                  callers_seen=machines.callers_seen,
                                  accounts=kept,
                                  can_enroll=machines.pin() is not None, now=time.time(), until=session.expires_at,
                                  form_token=form_token(value), standing=await standing_now(), notice=notice,
                                  can_login=machines.login is not None,
                                  restored=await anyio.to_thread.run_sync(restored_note)),
                    status)

    async def machines_view(request: Request) -> Response:
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        if machines is None:
            return PlainTextResponse("Enrolling machines is not set up in this nervus.", status_code=404)
        return await machines_page(*found[:2])

    async def naming(name: str) -> list[str]:
        """The ids of the tokens whose allowlist names machine `name`."""
        issued = [i.token for i in await anyio.to_thread.run_sync(database.issued_tokens)]
        in_file = management.tokens.in_file() if management is not None else []
        return sorted({t.id for t in [*in_file, *issued] if name in t.hosts})

    async def silent_for(name: str) -> list[tuple[str, tuple[str, ...]]]:
        """Silent (prompt=False) read-write UI tokens naming `name`, with their other hosts (ADR-0038 Q3)."""
        def read() -> list[tuple[str, tuple[str, ...]]]:
            with database.transaction(write=False) as db:
                return silent_readwrite_tokens(db, name)
        return await anyio.to_thread.run_sync(read)

    async def ask_first(form, *, name: str, level: str, at: str, action: str, value: str, session: Session,
                        standing: Standing, confirmed_level: str | None = None,
                        carried: Markup = Markup("")) -> tuple[list[str], Response | None]:
        """ADR-0024 question 8, asked the same way before Connect, the login and
        the line: tokens follow the name, so ask before they would reach a
        machine they did not, or a higher level. Returns the tokens shown, and
        the page asking if the name was not typed; `action` is what that page
        goes on with. `confirmed_level`, for a name typed on an earlier page, is
        the level it was typed at: above it, the name typed answers nothing
        (ADR-0026 question 7).

        When moving to `full` from a lower level or a removed name (ADR-0038
        question 3), also lists silent read-write tokens that will be
        automatically revoked on commit along with any other machines they reach."""
        row = await anyio.to_thread.run_sync(machines.store.get, name)
        shown, reason = await naming(name), None
        if shown and row is None:
            reason = (f"No machine has the name {name} now, but these tokens still name it, so they will "
                      f"reach the machine you are adding")
        elif shown and LEVELS.index(level) > LEVELS.index(row.level):
            reason = (f"{name} goes from {row.level} to {level}, so these tokens, which reach it, will "
                      f"reach it at {level}")
        if reason is None:
            return [], None
        will_revoke = await silent_for(name) if (level == "full" and (row is None or row.level != "full")) else []
        if will_revoke and len(will_revoke) == len(shown):
            if row is None:
                reason = f"No machine has the name {name} now, and existing silent tokens still name it"
            else:
                reason = f"{name} goes from {row.level} to {level}"
        typed = str(form.get("confirm", "")) == name
        if typed and confirmed_level is not None:
            typed = confirmed_level in LEVELS and LEVELS.index(level) <= LEVELS.index(confirmed_level)
        if not typed:
            return shown, page(page_enroll_confirm(name=name, level=level, address=at, reason=reason, tokens=shown,
                                                   until=session.expires_at, form_token=form_token(value),
                                                   standing=standing, action=action, carried=carried,
                                                   will_revoke=will_revoke))
        return shown, None

    def account_names(form) -> tuple[str, str]:
        """The accounts' names the form gives (ADR-0031 question 8), nervus' own where left blank."""
        return (str(form.get("readwrite", "")).strip() or READWRITE, str(form.get("readonly", "")).strip() or READONLY)

    def carried(form) -> Markup:
        readwrite, readonly = account_names(form)
        return names_hidden(readwrite, readonly, str(form.get("typed_readwrite", "")),
                            str(form.get("typed_readonly", "")))

    def ask_names(form, *, name: str, level: str, action: str, value: str, session: Session, standing: Standing,
                  fields: dict) -> Response | None:
        """As the operator added to question 8: a name other than nervus' own
        is asked about first, and goes on only when it is typed again."""
        readwrite, readonly = account_names(form)
        unusual = [(n, f"typed_{which}") for n, which, default in
                   ((readwrite if level in ("standard", "full") else None, "readwrite", READWRITE),
                    (readonly, "readonly", READONLY)) if n and n != default]
        if all(str(form.get(f, "")) == n for n, f in unusual):
            return None
        kept = {**fields, "readwrite": readwrite, "readonly": readonly,
                **{f: str(form.get(f, "")) for f in ("confirm", "confirmed_level", "host_key") if form.get(f)}}
        return page(page_names_confirm(name=name, names=unusual, fields=kept, action=action,
                                       until=session.expires_at, form_token=form_token(value), standing=standing))

    async def accounts_before(name: str) -> set[str]:
        """The accounts nervus used on machine `name` before, whose line its
        script takes off where they are not this enrollment's (ADR-0031)."""
        row = await anyio.to_thread.run_sync(machines.store.get, name)
        if row is None:
            return set()
        kept = await anyio.to_thread.run_sync(machines.accounts.get, name) if machines.accounts else None
        host = row.as_host(kept)
        return {a for a in (host.agent_user, host.readonly_user) if a}

    def one_host_key(text: str) -> str:
        """The host key as the store keeps it; exactly one, as the login is
        pinned to exactly the key the owner was shown."""
        try:
            keys = host_keys([text])
        except EnrollmentRefused as exc:
            raise _Refused(f"Not connected: {exc.message}") from exc
        if len(keys) != 1 or len(text.strip().splitlines()) != 1:
            raise _Refused("Not connected: give exactly one host key, the one the machine answered with.")
        return keys[0]

    async def enroll_page(name: str, level: str, host: str, code_value: str, pin: str, session: Session, value: str,
                          standing: Standing) -> Markup:
        """The one line for a code, its root-shell form, and the script it runs
        beneath them (ADR-0032 question 7). The script is read in a thread, as
        the database is everywhere here; one that cannot be shown is said, and
        the line still stands."""
        url = enroll_url(host, machines.port, code_value)
        try:
            script, why = await anyio.to_thread.run_sync(machines.shown, code_value, url)
        except Exception as exc:  # the line was made and recorded: losing the page would lose it
            script, why = None, f"nervus could not show the script ({type(exc).__name__})"
        return page_enroll_lines(name=name, level=level, line=enroll_line(url, pin),
                                 root_line=enroll_line(url, pin, sudo=False), pin=pin, nervus_host=host,
                                 published_on=machines.published_on,
                                 script=script, no_script=why, until=session.expires_at,
                                 form_token=form_token(value), standing=standing)

    async def manage_machines(request: Request) -> Response:
        if not same_origin(request):
            return await not_ours(request, "machines", ANOTHER_SITE)
        found = await signed_in(request)
        if isinstance(found, RedirectResponse):
            return found  # setup first: nothing here changes (ADR-0015 decision A)
        if isinstance(found, Response) or machines is None:
            return refused()
        value, session, standing = found
        form = await request.form()
        if not hmac.compare_digest(str(form.get("form_token", "")), form_token(value)):
            return await not_ours(request, "machines", NO_FORM_TOKEN)
        action, name = str(form.get("action", "")), str(form.get("name", "")).strip()
        where = {"address": address(request)}
        try:
            if action == "add":
                pin = machines.pin()
                if pin is None:
                    raise _Refused(PLAIN_HTTP)
                at, level = str(form.get("address", "")).strip(), str(form.get("level", ""))
                try:
                    check(name, at, level, machines.by_hand)
                except HostRefused as exc:
                    raise _Refused(f"No commands made: {exc.message}") from exc
                if not at and not machines.callers_seen:
                    raise _Refused(f"No commands made: give {name}'s address. In Docker Desktop nervus cannot see "
                                   f"which address a machine reaches it from, so it cannot be left blank.")
                shown, asked = await ask_first(form, name=name, level=level, at=at, action="add", value=value,
                                               session=session, standing=standing, carried=carried(form))
                if asked is not None:
                    return asked
                asked = ask_names(form, name=name, level=level, action="add", value=value, session=session,
                                  standing=standing, fields={"name": name, "address": at, "level": level})
                if asked is not None:
                    return asked
                readwrite, readonly = account_names(form)
                before = await accounts_before(name)
                try:
                    code_value, code = await anyio.to_thread.run_sync(lambda: machines.codes.make(
                        name=name, address=at, level=level, made_by="operator", reserved=machines.by_hand,
                        readwrite=readwrite, readonly=readonly, off=before))
                except HostRefused as exc:
                    raise _Refused(f"No commands made: {exc.message}") from exc
                made = await anyio.to_thread.run_sync(machines.codes.accounts_of, code.id)
                failed = await recorded("enrollment_code", {
                    "target": code.name, "code_id": code.id, "level": code.level,
                    "readwrite": made.readwrite, "readonly": made.readonly, "off": list(made.off),
                    "tokens_shown": shown,
                    "machine_address": code.address or "where its report comes from", **where},
                    undo=lambda: machines.codes.cancel(code.id))
                if failed:
                    return await machines_page(value, session, failed, 500)
                host = machines.nervus_host or request.url.hostname or ""
                return page(await enroll_page(code.name, code.level, host, code_value, pin, session, value, standing))
            if action in ("connect", "login"):
                return await connect_or_login(request, form, action, name=name, value=value, session=session,
                                              standing=standing, where=where)
            if action == "readonly-account":
                # ADR-0031 question 4: a machine described by hand gains a read-only account by its line.
                pin = machines.pin()
                if pin is None:
                    raise _Refused(PLAIN_HTTP)
                host = machines.described.get(name)
                if host is None:
                    raise _Refused(f"No commands made: {name} is not a machine described by hand that a token "
                                   f"may be issued for.")
                _, readonly = account_names(form)
                if readonly == host.agent_user or readonly in machines.taken.get(name, ()):
                    raise _Refused(f"No commands made: {readonly} is the account {name}, or another entry of "
                                   f"hosts.yaml at its address, is described with.")
                asked = ask_names(form, name=name, level="read-only", action="readonly-account", value=value,
                                  session=session, standing=standing, fields={"name": name})
                if asked is not None:
                    return asked
                try:
                    code_value, code = await anyio.to_thread.run_sync(lambda: machines.codes.make_readonly_account(
                        name=name, made_by="operator", described=machines.described, readonly=readonly))
                except HostRefused as exc:
                    raise _Refused(f"No commands made: {exc.message}") from exc
                failed = await recorded("enrollment_code", {"target": code.name, "code_id": code.id,
                                                            "level": code.level, "readonly": readonly, **where},
                                        undo=lambda: machines.codes.cancel(code.id))
                if failed:
                    return await machines_page(value, session, failed, 500)
                nervus_at = machines.nervus_host or request.url.hostname or ""
                return page(await enroll_page(code.name, f"the read-only account {readonly}", nervus_at, code_value,
                                              pin, session, value, standing))
            if action == "forget-readonly":
                kept = await anyio.to_thread.run_sync(machines.accounts.get, name) if machines.accounts else None
                if kept is None or kept.enrolled_at is not None or name not in machines.described:
                    raise _Refused(f"{name} has no read-only account recorded here.")
                await anyio.to_thread.run_sync(machines.accounts.remove, name)
                # Forgetting takes access away, so it stands without its record.
                await recorded("forget_readonly_account", {"target": name, "readonly": kept.readonly, **where})
                return page(page_machine_removed(name=f"{name}'s read-only account",
                                                 commands=remove_readonly_commands(kept.readonly, made=kept.made,
                                                                                   keys=machines.key_words()),
                                                 tokens=[], until=session.expires_at, form_token=form_token(value),
                                                 standing=standing))
            row = await anyio.to_thread.run_sync(machines.store.get, name)
            if row is None:
                raise _Refused(f"There is no machine {name} enrolled here.")
            if action == "move":
                to = str(form.get("address", "")).strip()
                try:
                    await anyio.to_thread.run_sync(machines.store.move, name, to)
                except HostRefused as exc:
                    raise _Refused(f"Not changed: {exc.message}") from exc
                moved = await anyio.to_thread.run_sync(machines.store.get, name)
                failed = await recorded("move_machine", {"target": name, "from": row.address,
                                                         "to": moved.address, **where},
                                        undo=lambda: machines.store.move(name, row.address))
                if failed:
                    return await machines_page(value, session, failed, 500)
            elif action == "remove":
                if str(form.get("confirm", "")) != name:
                    raise _Refused(f"To remove {name}, type its name exactly. Nothing was removed.")
                kept = await anyio.to_thread.run_sync(machines.accounts.get, name) if machines.accounts else None
                gone = row.as_host(kept)
                # Which accounts nervus made there, where its record of this enrollment says (ADR-0031 question 9);
                # where it cannot tell, none, so nothing the machine's owner made is deleted.
                made = kept.made if kept is not None and kept.enrolled_at == row.enrolled_at else ()
                await anyio.to_thread.run_sync(machines.store.remove, name)
                if machines.accounts is not None:
                    await anyio.to_thread.run_sync(machines.accounts.remove, name)
                # Removing takes access away, so it stands without its record.
                await recorded("remove_machine", {"target": name, "machine_address": row.address,
                                                  "level": row.level, "machine_id": row.machine_id, **where})
                return page(page_machine_removed(name=name, commands=remove_commands(gone.agent_user,
                                                                                    gone.readonly_user, made=made,
                                                                                    keys=machines.key_words()),
                                                 tokens=await naming(name),
                                                 until=session.expires_at, form_token=form_token(value),
                                                 standing=standing))
            else:
                raise _Refused("That is not an action nervus knows.")
        except _Refused as exc:
            # Named one by one: on the login this form holds a password, which goes in no record.
            refusal(request, "machines", action, str(exc), target=name,
                    machine_address=str(form.get("address", "")).strip(), level=str(form.get("level", "")))
            return await machines_page(value, session, str(exc), 400)
        return RedirectResponse("machines", status_code=303)

    async def connect_or_login(request: Request, form, action: str, *, name: str, value: str, session: Session,
                               standing: Standing, where: dict) -> Response:
        """ADR-0026: Connect records that nervus is about to contact the address,
        then fetches the machine's host key and shows it, with the login to give;
        the login makes a code with the account and that key, records it, and
        starts the run in the background. The password goes to `start` and
        nowhere else: not a record, not a page, not a refusal's page."""
        assert machines is not None
        login = machines.login
        if login is None:
            raise _Refused("That is not an action nervus knows.")
        pin = machines.pin()
        if pin is None:
            raise _Refused(PLAIN_HTTP)
        if login.locked():
            raise _Refused("nervus is locked down, so it enrolls nothing")
        at, level = str(form.get("address", "")).strip(), str(form.get("level", ""))
        try:
            check(name, at, level, machines.by_hand)
        except HostRefused as exc:
            raise _Refused(f"Not connected: {exc.message}") from exc
        if not at:
            raise _Refused("Give the address nervus should connect to.")
        # A raised level, or a reused name, is asked about before anything is sent; the confirmation
        # goes on through Connect, so the key is shown afresh and the password typed again.
        # On the login, the name typed counts only up to the level it was typed at (ADR-0026 question 7).
        shown, asked = await ask_first(form, name=name, level=level, at=at, action="connect", value=value,
                                       session=session, standing=standing,
                                       confirmed_level=str(form.get("confirmed_level", "")) if action == "login" else None,
                                       carried=carried(form))
        if asked is not None:
            return asked
        if action == "connect":
            asked = ask_names(form, name=name, level=level, action="connect", value=value, session=session,
                              standing=standing, fields={"name": name, "address": at, "level": level})
            if asked is not None:
                return asked
        framing = {"until": session.expires_at, "form_token": form_token(value), "standing": standing}
        confirm = str(form.get("confirm", ""))
        confirmed_level = (level if action == "connect" else str(form.get("confirmed_level", ""))) if confirm == name else ""
        if action == "connect":
            # ADR-0001 section 10: nervus is about to reach out to an address the operator typed, so its
            # record comes first, and without the record nothing is contacted. The fields are named one by
            # one, never taken from the form, which on the login holds a password.
            try:
                audit.record_operator("connect", {"target": name, "machine_address": at, "level": level, **where},
                                      tool="ui")
            except AuditError as exc:
                print(f"nervus: a connect in the UI was refused, not audited: {exc}", file=sys.stderr, flush=True)
                return await machines_page(
                    value, session, "nervus could not write its audit log, so it connected to nothing.", 500)
            try:
                key = await login.host_key(at)
            except LoginRefused as exc:
                raise _Refused(f"Not connected: {exc.message}") from exc
            return page(page_enroll_login(name=name, address=at, level=level, host_key=key,
                                          fingerprint=fingerprint(key), key_file=key_file(key), confirm=confirm,
                                          confirmed_level=confirmed_level, carried=carried(form), **framing))
        key = one_host_key(str(form.get("host_key", "")))
        account, password = str(form.get("login", "")).strip(), str(form.get("password", ""))
        again = {"name": name, "address": at, "level": level, "host_key": key, "fingerprint": fingerprint(key),
                 "key_file": key_file(key), "carried": carried(form),
                 "confirm": confirm, "confirmed_level": confirmed_level, **framing}
        if not LOGIN.fullmatch(account):
            said = "Give the admin account to log in as: root, or an account that can use sudo. Nothing was sent."
            refusal(request, "machines", action, said, target=name, machine_address=at, level=level)
            return page(page_enroll_login(notice=said, **again), 400)
        if not password:
            said = "Give that account's password. Nothing was sent."
            refusal(request, "machines", action, said, target=name, machine_address=at, level=level)
            return page(page_enroll_login(notice=said, **again), 400)
        # The names were asked about at Connect; at a level raised since, the read-write one is asked about now.
        asked = ask_names(form, name=name, level=level, action="connect", value=value, session=session,
                          standing=standing, fields={"name": name, "address": at, "level": level})
        if asked is not None:
            return asked
        readwrite, readonly = account_names(form)
        before = await accounts_before(name)
        try:
            code_value, code = await anyio.to_thread.run_sync(lambda: machines.codes.make(
                name=name, address=at, level=level, made_by="operator", reserved=machines.by_hand, login=account,
                host_key=key, readwrite=readwrite, readonly=readonly, off=before))
        except HostRefused as exc:
            raise _Refused(f"No commands made: {exc.message}") from exc
        failed = await recorded("enrollment_code", {
            "target": code.name, "code_id": code.id, "level": code.level, "tokens_shown": shown,
            "machine_address": code.address, "method": "login", "login": account, "host_key": fingerprint(key),
            **where}, undo=lambda: machines.codes.cancel(code.id))
        if failed:
            return await machines_page(value, session, failed, 500)
        login.start(code, code_value=code_value, pin=pin, host_key=key, login=account, password=password)
        return RedirectResponse(f"enrolling?id={code.id}", status_code=303)

    async def enrolling_view(request: Request) -> Response:
        """The progress of an enrollment by login: the run nervus has, or, for one
        it no longer runs, what its code's record says (ADR-0026 question 6)."""
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        if machines is None or machines.login is None:
            return PlainTextResponse("Enrolling by login is not set up in this nervus.", status_code=404)
        value, session, standing = found
        code_id = request.query_params.get("id", "")
        if not re.fullmatch(r"[0-9a-f]{16}", code_id):
            return PlainTextResponse("There is no such enrollment.", status_code=404)
        run = machines.login.get(code_id)
        if run is None:
            code = await anyio.to_thread.run_sync(machines.codes.get, code_id)
            if code is None:
                return PlainTextResponse("There is no such enrollment.", status_code=404)
            run = await anyio.to_thread.run_sync(lambda: from_record(code))
        return page(page_enrolling(run=run, until=session.expires_at, form_token=form_token(value),
                                   standing=standing))

    def from_record(code) -> LoginRun:
        """A finished run, as far as the code's record tells it, for one nervus
        no longer runs: it was restarted, or the run is long forgotten."""
        assert machines is not None
        made = machines.codes.login_of(code.id)
        outcome = code.outcome or ("nervus is no longer running this enrollment, perhaps because it was restarted; "
                                   "Machines shows what became of it")
        return LoginRun(code_id=code.id, name=code.name, address=code.address, level=code.level,
                        login=made.login if made else "", fingerprint=fingerprint(made.host_key) if made else "",
                        started_at=code.made_at, finished_at=code.used_at or code.made_at,
                        enrolled=outcome.startswith("enrolled"), outcome=outcome)

    # --- first-run setup (ADR-0015) ---------------------------------------------------

    async def setup_page(value: str, session: Session, notice: str = "", status: int = 200) -> Response:
        assert setup is not None
        tier = await anyio.to_thread.run_sync(setup.store.tier)
        declared = await anyio.to_thread.run_sync(setup.store.declared)
        return page(page_setup(tier=None if tier is None else tier.tier, declared=declared,
                               public=[str(a) for a in setup.exposure.addresses if a.is_global],
                               until=session.expires_at, form_token=form_token(value),
                               standing=await standing_now(), notice=notice), status)

    async def setup_view(request: Request) -> Response:
        if setup is None:
            return PlainTextResponse("Setup is not part of this nervus.", status_code=404)
        found = await session_of(request)
        if found is None:
            return page(signed_out())
        return await setup_page(*found)

    async def manage_setup(request: Request) -> Response:
        """Choose the tier, declare a range internal, or withdraw one, each
        audited (ADR-0015 decisions B and C). A change that would quiet the
        warning, or change the tier, is undone if its record cannot be
        written; a withdrawal only makes the warning louder, so it stands."""
        if not same_origin(request):
            return await not_ours(request, "setup", ANOTHER_SITE)
        found = await session_of(request)
        if found is None or setup is None:
            return refused()
        value, session = found
        form = await request.form()
        if not hmac.compare_digest(str(form.get("form_token", "")), form_token(value)):
            return await not_ours(request, "setup", NO_FORM_TOKEN)
        action, where = str(form.get("action", "")), {"address": address(request)}
        try:
            if action == "tier":
                given = str(form.get("tier", ""))
                tier = int(given) if re.fullmatch(r"[0-9]", given) else given
                previous = await anyio.to_thread.run_sync(lambda: setup.store.choose_tier(tier, by="operator"))
                failed = await recorded("choose_tier", {"tier": tier,
                                                        "from": None if previous is None else previous.tier, **where},
                                        undo=lambda: setup.store.restore_tier(previous))
                if failed:
                    return await setup_page(value, session, failed, 500)
                return RedirectResponse("./" if previous is None else "setup", status_code=303)
            network = str(form.get("network", ""))
            if action == "declare":
                kept = await anyio.to_thread.run_sync(lambda: setup.store.declare(network, by="operator"))
                failed = await recorded("declare_internal", {"target": kept, **where},
                                        undo=lambda: setup.store.withdraw(kept))
                if failed:
                    return await setup_page(value, session, failed, 500)
            elif action == "withdraw":
                if not await anyio.to_thread.run_sync(setup.store.withdraw, network):
                    raise _Refused(f"{network} is not declared internal.")
                await recorded("withdraw_internal",
                               {"target": str(ipaddress.ip_network(network.strip(), strict=False)), **where})
            else:
                raise _Refused("That is not an action nervus knows.")
        except (SetupRefused, _Refused) as exc:
            refusal(request, "setup", action, str(exc),
                    target=str(form.get("tier" if action == "tier" else "network", "")))
            return await setup_page(value, session, str(exc), 400)
        return RedirectResponse("setup", status_code=303)

    async def backups_page(value: str, session: Session, standing: Standing, notice: str = "",
                           status: int = 200) -> Response:
        assert backups is not None
        found = await anyio.to_thread.run_sync(restore.listing, backups.folder)
        try:
            checked = [e for e in await anyio.to_thread.run_sync(restore.events, database) if e[0] == "checked"]
        except DatabaseUnusable:
            checked = []
        last = (f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(checked[-1][3]))}, of {checked[-1][1]}"
                if checked else "")
        return page(page_backups(backups=found, last_check=last, has_key=backups.recovery_key.is_file(),
                                 tier=standing.tier, until=session.expires_at, form_token=form_token(value),
                                 standing=standing, notice=notice,
                                 restored=await anyio.to_thread.run_sync(restored_note)), status)

    async def backups_view(request: Request) -> Response:
        found = await signed_in(request)
        if isinstance(found, Response):
            return found
        if backups is None:
            return PlainTextResponse("Backups are not set up in this nervus.", status_code=404)
        value, session, standing = found
        name = request.query_params.get("download")
        if name is None:
            return await backups_page(value, session, standing)
        # Only a name the folder holds: never a path from the address. A backup's own name, or the
        # name one is kept under from before an upgrade (ADR-0029 step 7).
        path = backups.folder / name
        if _backup_made(name) is None or not path.is_file():
            return PlainTextResponse("No such backup.", status_code=404)
        try:
            audit.record_operator("backup_download", {"file": name, "address": address(request)}, tool="ui")
        except AuditError as exc:
            print(f"nervus: a backup download was refused: {exc}", file=sys.stderr, flush=True)
            return await backups_page(value, session, standing,
                                      "nervus could not write its audit log, so nothing was downloaded.", 500)
        try:
            await anyio.to_thread.run_sync(lambda: _downloaded(database, name))
        except DatabaseUnusable as exc:
            print(f"nervus: a backup download was not noted: {exc}", file=sys.stderr, flush=True)
        return FileResponse(path, media_type="application/octet-stream", filename=name)

    async def manage_backups(request: Request) -> Response:
        if not same_origin(request):
            return await not_ours(request, "backups", ANOTHER_SITE)
        found = await signed_in(request)
        if isinstance(found, RedirectResponse):
            return found  # setup first: nothing here changes (ADR-0015 decision A)
        if isinstance(found, Response) or backups is None:
            return refused()
        value, session, standing = found
        form = await request.form()
        if not hmac.compare_digest(str(form.get("form_token", "")), form_token(value)):
            return await not_ours(request, "backups", NO_FORM_TOKEN)
        action = str(form.get("action", ""))
        if action != "make":
            refusal(request, "backups", action, "That is not an action nervus knows.")
            return await backups_page(value, session, standing, "That is not an action nervus knows.", 400)
        try:
            await anyio.to_thread.run_sync(backups.make)
        except ConfigError as exc:
            # Where the backup's own record was written, its failure is recorded beside it (backup.py);
            # where it stopped before that, this is the only record of the asking.
            refusal(request, "backups", action, f"No backup was made: {exc}")
            return await backups_page(value, session, await standing_now(), f"No backup was made: {exc}", 500)
        return RedirectResponse("backups", status_code=303)

    async def stylesheet(request: Request) -> Response:
        return Response(STYLESHEET, media_type="text/css; charset=utf-8")

    async def script(request: Request) -> Response:
        return Response(SCRIPT, media_type="text/javascript; charset=utf-8")

    # --- passkeys (ADR-0033) ------------------------------------------------------------

    def from_site(request: Request) -> bool:
        """A passkey route is posted by nervus' script, from the one page
        origin passkeys work at, and a browser always names it."""
        return request.headers.get("origin") == site.origin

    def refused_passkey(request: Request, reason: str, passkey_id: str | None = None) -> JSONResponse:
        """A refused sign-in: audited with its reason (ADR-0033 question 4,
        verification 5), the browser told "refused" and no more, the same bytes
        whatever the reason."""
        fields = {"actor": "operator", "action": "signin", "method": "passkey", "reason": reason,
                  "address": address(request)}
        if passkey_id:
            fields["passkey"] = passkey_id
        try:
            audit.record_refusal("ui", fields)
        except AuditError as exc:
            print(f"nervus: a refused passkey sign-in was not audited: {exc}", file=sys.stderr, flush=True)
        return JSONResponse(REFUSED_PASSKEY, status_code=403)

    def busy() -> JSONResponse:
        return JSONResponse(REFUSED_PASSKEY, status_code=429, headers={"retry-after": str(CHALLENGE_SECONDS)})

    async def passkey_options(request: Request) -> Response:
        if not from_site(request):
            return JSONResponse(REFUSED_PASSKEY, status_code=403)
        try:
            challenge = await anyio.to_thread.run_sync(passkeys.challenge, GET)
        except DatabaseUnusable as exc:
            print(f"nervus: no passkey challenge could be kept: {exc}", file=sys.stderr, flush=True)
            return JSONResponse(REFUSED_PASSKEY, status_code=503)
        if challenge is None:
            return busy()
        # No list of the passkeys there are: the page tells a stranger nothing of them.
        return JSONResponse({"publicKey": {
            "challenge": webauthn.b64url(challenge), "rpId": site.rp_id, "timeout": CHALLENGE_SECONDS * 1000,
            "userVerification": "required", "allowCredentials": []}})

    async def passkey_signin(request: Request) -> Response:
        if not from_site(request):
            return refused_passkey(request, "wrong_origin")
        form = await request.form()
        try:
            credential_id = webauthn.from_b64url(form.get("credential_id"), webauthn.CREDENTIAL_ID_LIMIT)
            raw = webauthn.from_b64url(form.get("client_data_json"), webauthn.CLIENT_DATA_LIMIT)
            said = webauthn.client_data(raw)
        except Refused as exc:
            return refused_passkey(request, exc.reason)

        def look():  # the challenge is used up here, by this attempt, whatever comes of it
            return passkeys.use_challenge(said.challenge, GET), passkeys.by_credential(credential_id)

        try:
            unfresh, stored = await anyio.to_thread.run_sync(look)
        except DatabaseUnusable as exc:
            print(f"nervus: a passkey could not be checked: {exc}", file=sys.stderr, flush=True)
            return refused_passkey(request, "database")
        try:
            if stored is None:
                raise Refused("unknown_passkey")  # never made here, or removed
            if said.type != webauthn.GET:
                raise Refused("wrong_type")
            if unfresh is not None:
                raise Refused(unfresh)
            used = webauthn.check_used(said, raw, form.get("authenticator_data"), form.get("signature"),
                                       stored.public_key, origin=site.origin, rp_id=site.rp_id)
            value, session = await anyio.to_thread.run_sync(passkeys.sign_in, stored.id, used.counter)
        except (Refused, SignInRefused) as exc:
            return refused_passkey(request, exc.reason, stored.id if stored is not None else None)
        except DatabaseUnusable as exc:
            print(f"nervus: a passkey sign-in could not be started: {exc}", file=sys.stderr, flush=True)
            return refused_passkey(request, "database", stored.id)
        try:
            audit.record_operator("signin", {"method": "passkey", "passkey": stored.id, "session": audit_id(value),
                                             "expires": session.expires_at, "address": address(request)}, tool="ui")
        except AuditError as exc:
            # ADR-0001 section 10: what cannot be audited does not happen.
            await anyio.to_thread.run_sync(database.sign_out, value)
            print(f"nervus: a passkey sign-in was undone: {exc}", file=sys.stderr, flush=True)
            return JSONResponse(REFUSED_PASSKEY, status_code=500)
        return with_session(JSONResponse({"signed_in": True}), value, session)

    async def passkey_session(request: Request, action: str):
        """The browser's session and form for making a passkey, which needs
        one; or the refusal. JSON for the script, except for a post that is not
        nervus' own page's, refused as every such post is."""
        if not from_site(request):
            return await not_ours(request, "passkeys", ANOTHER_SITE, action=action)
        found = await session_of(request)
        if found is None:
            return JSONResponse({**REFUSED_PASSKEY, "reason": "signed_out"}, status_code=403)
        form = await request.form()
        token = form.get("form_token")
        if not isinstance(token, str) or not hmac.compare_digest(token, form_token(found[0])):
            return await not_ours(request, "passkeys", NO_FORM_TOKEN, action=action)
        return found[0], form

    def not_made(request: Request, reason: str, status: int = 400) -> JSONResponse:
        """A passkey not made: audited as a refusal, and, since this is the
        operator's own session, the reason said to the page."""
        refusal(request, "passkeys", "passkey-make", reason)
        return JSONResponse({**REFUSED_PASSKEY, "reason": reason}, status_code=status)

    async def passkey_make_options(request: Request) -> Response:
        found = await passkey_session(request, "passkey-make")
        if isinstance(found, Response):
            return found
        value, _ = found
        if setup is not None and (await standing_now()).tier is None:
            return not_made(request, "tier_not_chosen")  # ADR-0015 decision A: no form changes anything yet
        try:
            challenge = await anyio.to_thread.run_sync(passkeys.challenge, CREATE, value)
            known = await anyio.to_thread.run_sync(passkeys.credential_ids)
        except DatabaseUnusable as exc:
            print(f"nervus: no passkey challenge could be kept: {exc}", file=sys.stderr, flush=True)
            return not_made(request, "database", 500)
        if challenge is None:
            return busy()
        handle = hashlib.sha256(b"nervus operator for " + site.rp_id.encode()).digest()[:16]
        return JSONResponse({"publicKey": {
            "rp": {"id": site.rp_id, "name": "nervus"},
            "user": {"id": webauthn.b64url(handle), "name": "operator", "displayName": "nervus operator"},
            "challenge": webauthn.b64url(challenge),
            "pubKeyCredParams": [{"type": "public-key", "alg": webauthn.ES256}],
            "timeout": CHALLENGE_SECONDS * 1000,
            "excludeCredentials": [{"type": "public-key", "id": webauthn.b64url(c)} for c in known],
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                       "userVerification": "required"},
            "attestation": "none"}})

    async def passkey_make(request: Request) -> Response:
        found = await passkey_session(request, "passkey-make")
        if isinstance(found, Response):
            return found
        value, form = found
        label = label_of(str(form.get("label") or ""), time.time())
        if label is None:
            return not_made(request, "label")
        try:
            raw = webauthn.from_b64url(form.get("client_data_json"), webauthn.CLIENT_DATA_LIMIT)
            said = webauthn.client_data(raw)
            unfresh = await anyio.to_thread.run_sync(passkeys.use_challenge, said.challenge, CREATE, value)
            if said.type != webauthn.CREATE:
                raise Refused("wrong_type")
            if unfresh is not None:
                raise Refused(unfresh)
            made = webauthn.check_made(said, form.get("attestation_object"), origin=site.origin, rp_id=site.rp_id)
            new_id = await anyio.to_thread.run_sync(passkeys.add, made.credential_id, made.point, made.counter,
                                                    label)
        except Refused as exc:
            return not_made(request, exc.reason)
        except DatabaseUnusable as exc:
            print(f"nervus: a passkey could not be kept: {exc}", file=sys.stderr, flush=True)
            return not_made(request, "database", 500)
        if new_id is None:
            return not_made(request, "already_made")
        try:
            audit.record_operator("passkey-made", {"passkey": new_id, "label": label, "session": audit_id(value),
                                                   "address": address(request)}, tool="ui")
        except AuditError as exc:
            # What cannot be audited does not happen: the passkey is not kept.
            try:
                await anyio.to_thread.run_sync(passkeys.remove, new_id)
            except DatabaseUnusable as again:
                print(f"nervus: WARNING: the passkey {new_id} was kept without its record ({exc}) and could not be "
                      f"taken back ({again}); remove it in the header", file=sys.stderr, flush=True)
            print(f"nervus: a new passkey was not kept: {exc}", file=sys.stderr, flush=True)
            return JSONResponse({**REFUSED_PASSKEY, "reason": "audit"}, status_code=500)
        return JSONResponse({"passkey": new_id, "label": label})

    async def passkey_remove(request: Request) -> Response:
        """Remove, a plain form, asks a second time (ADR-0033 question 2).
        Removing takes access away, so like Sign out it stands without its
        record if that cannot be written, and it is not held back until a tier
        is chosen."""
        if not same_origin(request):
            return await not_ours(request, "passkeys", ANOTHER_SITE, action="remove")
        found = await session_of(request)
        if found is None:
            return page(signed_out(), 403)
        value, session = found
        form = await request.form()
        token = form.get("form_token")
        if not isinstance(token, str) or not hmac.compare_digest(token, form_token(value)):
            return await not_ours(request, "passkeys", NO_FORM_TOKEN, action="remove")
        standing = await standing_now()
        passkey_id = str(form.get("passkey_id") or "")
        listed = {p.id: p for p in (standing.passkeys or ())}
        if not PASSKEY_ID.fullmatch(passkey_id) or passkey_id not in listed:
            refusal(request, "passkeys", "remove", "no such passkey", passkey=passkey_id[:40])
            return RedirectResponse("./", status_code=303)
        if form.get("confirm") != "yes":
            return page(page_passkey_remove(listed[passkey_id], session.expires_at, form_token(value), standing))
        label = await anyio.to_thread.run_sync(passkeys.remove, passkey_id)
        if label is None:
            return RedirectResponse("./", status_code=303)
        try:
            audit.record_operator("passkey-removed", {"passkey": passkey_id, "label": label,
                                                      "address": address(request)}, tool="ui")
        except AuditError as exc:
            print(f"nervus: a passkey's removal was not audited: {exc}", file=sys.stderr, flush=True)
        return page(page_passkey_removed(label, session.expires_at, form_token(value), await standing_now()))

    passkey_routes = [
        Route("/nervus.js", script, methods=["GET"]),
        Route("/passkey-options", passkey_options, methods=["POST"]),
        Route("/passkey-signin", passkey_signin, methods=["POST"]),
        Route("/passkey-make-options", passkey_make_options, methods=["POST"]),
        Route("/passkey-make", passkey_make, methods=["POST"]),
        Route("/passkey-remove", passkey_remove, methods=["POST"]),
    ] if site is not None else []

    return Starlette(
        routes=[
            Route("/", home, methods=["GET"]),
            Route("/signin", signin_page, methods=["GET"]),
            Route("/signin", signin, methods=["POST"]),
            Route("/signout", signout, methods=["POST"]),
            Route("/audit", audit_log, methods=["GET"]),
            Route("/clients", clients, methods=["GET"]),
            Route("/clients", manage, methods=["POST"]),
            Route("/machines", machines_view, methods=["GET"]),
            Route("/machines", manage_machines, methods=["POST"]),
            Route("/enrolling", enrolling_view, methods=["GET"]),
            Route("/backups", backups_view, methods=["GET"]),
            Route("/backups", manage_backups, methods=["POST"]),
            Route("/setup", setup_view, methods=["GET"]),
            Route("/setup", manage_setup, methods=["POST"]),
            Route("/nervus.css", stylesheet, methods=["GET"]),
            *passkey_routes,
        ],
        middleware=[Middleware(_SecurityHeaders, headers=security_headers(site))],
        max_body_size=MAX_BODY_BYTES,
    )


def _backup_made(name: str):
    """When the backup of that name was made, a daily one or one kept from
    before an upgrade; None for any other name."""
    named = backup_kept(name)
    return backup_made_at(name) if named is None else named[0]


def _downloaded(database: Database, name: str) -> None:
    """When a backup was last downloaded, for `status` and this page."""
    with database.transaction() as db:
        db.execute("INSERT INTO backup_event (kind, file, made_at, at) VALUES ('downloaded', ?, ?, ?)",
                   (name, _backup_made(name).timestamp(), time.time()))
