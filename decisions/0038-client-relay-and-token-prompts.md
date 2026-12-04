# ADR-0038: first-class client relay (`nervus-relay`) and scoped macOS Keychain prompts

**Status:** **Accepted 2026-12-04 UTC, at the operator's word** (questions 1 and 2 decided 2026-12-02 and initially Accepted 2026-12-03; Question 3 decided 2026-12-03 and Accepted 2026-12-04 UTC): all five verification items observed across automated tests and live trials on throwaway Debian 13 machines and a Mac (`procedure 078`, `procedure 080`, with Antigravity observed in `procedure 076` and `procedure 079`). Amendments to ADR-0008, ADR-0009, ADR-0024 (question 8), and ADR-0032 are marked there.
*Post-0.7.0 review (2026-12-03) resolved in `procedure 080`:*
1. Verification item 4 had been only partially observed in `procedure 078` (Docker Desktop forbade `full` access, a stand-in `security` script stood in for Keychain, and Python's `mcp.Client` stood in for real apps). `procedure 080` observed a real `full` machine, real macOS login Keychain prompts (`-T ""`, no stand-in), and real Claude Code, Codex, and Cursor apps loading the printed setup and completing authenticated HTTPS handshakes + tool listings through `nervus-relay` without timing out (live `hosts`/`exec` tool calls through `nervus-relay` observed via `mcp.Client` in `procedure 080` and real Antigravity in `procedure 076`/`procedure 079`). Two real-world macOS GUI behaviors were noted: Cursor may respawn an MCP server ~1.4s into startup as settings settle (raising two Keychain prompts on app launch for a `full` token), and macOS Local Network privacy blocks a freshly updated GUI app from reaching a LAN nervus (`Errno 65`) until allowed in System Settings.
2. Raising a machine from `read-only` or `standard` to `full` (or reusing a removed machine's name at `full`) let previously issued silent (`prompt=False`) read-write tokens gain root without a Keychain prompt — **Question 3 added and decided by the operator on 2026-12-03: a**, built and observed live in `procedure 080`.
3. `nervus-relay`'s `_renew` cleared `self.session` before a replacement handshake succeeded, leaving a client permanently stuck on HTTP 400 if a single renewal attempt failed — fixed and observed live across a lockdown-plus-restart cycle in `procedure 080`.
**Date:** 2026-12-03
**Raised by:** post-0.6.0 review of AI client onboarding friction across Claude Code, Codex, Antigravity,
Cursor, and other MCP clients, and of macOS Keychain prompt fatigue for non-root tokens.
**Builds on:** ADR-0008 (client-side trust without touching system trust stores); ADR-0009 decision 5
(amended 2026-11-29: a stdio relay that reads the token from the keystore, keeps it in memory, and talks
to nervus over HTTPS trusting nervus' root alone); ADR-0014 decision F (database additions that stay
compatible with rollback to the previous release); ADR-0021 (nervus' own root CA, saved once on the
client machine); ADR-0030 (one token per client application); ADR-0031 (per-machine read-only vs
read-write token grants); ADR-0032 (one-line laptop setup, one-time token codes, header helper, printed
client commands, macOS/Linux/Windows support).
**Amends (marked there, 2026-12-03 and 2026-12-04):**
- **ADR-0032:**
  - Question 5's client list expands from `Claude Code, Codex, or other` to **Antigravity, Claude Code,
    Codex, Cursor, or another client**.
  - The laptop setup script installs **`nervus-relay`** beside `nervus-headers` (`nervus-headers.ps1` on
    Windows) and, whenever Python 3.9 or newer is available on the laptop, prints **stdio relay** client
    commands by default for every client instead of `NODE_EXTRA_CA_CERTS` / `CODEX_CA_CERTIFICATE` /
    `launchctl setenv` certificate-environment workarounds. When Python 3.9+ is absent, the script falls
    back to the direct-HTTPS `nervus-headers` path for Claude Code, Codex, and other clients.
  - On macOS, a token issued through the Clients page is stored in the login Keychain with per-read
    prompts (`-T ""`) by default **only when the token grants read-write access to a `full` (root)
    machine or a by-hand `hosts.yaml` entry**; read-only and `standard` tokens are stored silently in a
    user-only `0600` file (`~/.config/nervus/token-<name>`), matching Linux. The Clients page offers an
    explicit override (`auto` / `always` / `never`) when issuing a token.
- **ADR-0009 decision 5 (2026-11-29 amendment):** promotes `nervus-relay` from an installation-private
  tool built for one client that lacked a header helper into a public, first-class part of nervus shipped
  to every client machine by the laptop setup line.
- **ADR-0024 question 8 (Question 3, marked there 2026-12-04):** tokens
  still follow a machine's name on removal and routine re-enrollment, except that when a machine becomes
  `full` (raised from `read-only` or `standard`, or a removed name re-added at `full`), any UI-issued
  read-write token that was stored silently (`prompt=False`) is automatically revoked when the `full`
  enrollment commits so no unprompted token silently gains root.
- **ADR-0008 (Context):** while `nervus-relay` does not replace the future OAuth sign-in connector
  (ADR-0006 + ADR-0008), it solves the private-CA trust problem immediately for every stdio-capable MCP
  client using Python's standard library alone, with zero external dependencies and no change to system
  trust stores.
**Written to the policy of ADR-0019:** this record names no system.
**Evidence:** read directly from `src/nervus/laptop.py`, `src/nervus/target/laptop.sh`,
`src/nervus/target/laptop.ps1`, `src/nervus/target/nervus-headers`, `src/nervus/target/nervus-headers.ps1`,
`src/nervus/token_codes.py`, `src/nervus/database.py`, `src/nervus/ui.py`, `src/nervus/pages.py`, and
`docs/clients.md`.

## Context

Onboarding an AI client onto nervus in 0.6.0 has three sharp edges that hit every operator:

1. **Fragile, client-specific TLS environment hacks.** Because nervus uses its own private certificate
   authority (ADR-0021), direct HTTPS from each AI client forces nervus to fight each client's TLS stack
   separately:
   - Claude Code needs `NODE_EXTRA_CA_CERTS` patched into `~/.claude/settings.json` (via `osascript` JXA
     on macOS, `python3` on Linux, or PowerShell on Windows) and collides with any existing corporate CA
     configured there.
   - Codex needs `CODEX_CA_CERTIFICATE` exported in the login shell profile *and*, on macOS for the
     ChatGPT desktop app, `launchctl setenv CODEX_CA_CERTIFICATE ...` followed by a full quit and relaunch
     (which disappears on every reboot or logout).
   - Antigravity and Cursor cannot run a header helper for remote HTTPS servers at all without putting the
     token into settings or facing custom-CA friction, so neither appeared in the Clients page dropdown.
2. **Broken MCP sessions after every nervus restart.** Direct HTTPS clients hold an `Mcp-Session-Id`
   that nervus discards on restart or upgrade. Users must manually reconnect or start a new chat after
   every restart.
3. **macOS Keychain prompt fatigue on non-root tokens.** Under ADR-0032, every macOS token—even a
   strictly `read-only` or unprivileged `standard` token—was placed in the login Keychain with `-T ""`,
   raising a macOS confirmation dialog on every new session and every reconnect. That trained users to
   either dread connecting clients or click "Always Allow" (which defeats the protection for *every*
   item). Meanwhile, Linux stores non-root tokens silently in a `0600` file readable only by the user,
   and Windows stores them silently encrypted with DPAPI for the user's account.

Yet nervus already has a proven solution for problems 1 and 2: **`nervus-relay`**, a ~320-line pure
Python 3 standard-library **stdio-to-HTTPS bridge** (a small local program the AI client launches and
talks to over standard input/output, which in turn talks to nervus over HTTPS). `nervus-relay`:
- pins *this* nervus server's own root certificate file (`--cacert root-<name>.pem`) and trusts no other
  CA—not the OS trust store, not even another nervus' root;
- runs `nervus-headers` (`nervus-headers.ps1` on Windows) once on the first message and holds the token
  solely in its own memory—never in client settings, environment variables, argv, or error output;
- works identically in every stdio-capable MCP client (Antigravity, Claude Code, Codex, Cursor, and
  others) with **zero** `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`, or `launchctl setenv` setup;
- automatically starts a fresh MCP session and retries a single rejected call when nervus returns HTTP
  404 for an expired session (such as after a nervus restart), without ever duplicating calls whose
  outcome is unknown; and
- uses only Python's standard library (Python 3.9+, including macOS' built-in `/usr/bin/python3`).

## Questions

### 1. Which clients should use `nervus-relay` by default?

**Story.** Someone issues a token on nervus' Clients page and pastes the one-line setup command on their
Mac, Linux, or Windows laptop. Previously, Claude Code and Codex talked direct HTTPS (requiring TLS
environment variable workarounds and dropping sessions on nervus restart), while Antigravity and Cursor
had no first-class setup path at all.

- **a. Use `nervus-relay` by default for every client when Python 3.9+ is present, with direct HTTPS as
  fallback when Python 3.9+ is absent.** The Clients page lists **Antigravity**, **Claude Code**,
  **Codex**, **Cursor**, and **Another client**. The laptop setup line installs both `nervus-headers` and
  `nervus-relay`, probes for a working Python 3.9+ interpreter, and prints clean stdio `nervus-relay`
  commands for every client—eliminating `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`, and
  `launchctl setenv` hacks and gaining automatic session renewal across nervus restarts. If no working
  Python 3.9+ is found, Claude Code, Codex, and Other fall back automatically to the existing direct-HTTPS
  `nervus-headers` commands, while Antigravity and Cursor keep the saved files/token and tell the user
  how to finish once Python 3.9+ is installed.
- **b. Use `nervus-relay` only for Antigravity and Cursor**, keeping direct HTTPS (`NODE_EXTRA_CA_CERTS` /
  `CODEX_CA_CERTIFICATE`) for Claude Code and Codex.

*Recommended: a.* **Decided 2026-12-02: a.**

### 2. When should macOS require a Keychain approval prompt on reconnect?

**Story.** On macOS, a Keychain item created with `-T ""` pops up a system dialog every time `security`
reads it. For a token that can reach a `full` (passwordless root) machine, that human-in-the-loop check
is an intentional safeguard (ADR-0009 decision 5). For a `read-only` or unprivileged `standard` token,
however, prompting on every reconnect adds friction without matching the risk—and Linux and Windows
already store those tokens silently per-user.

- **a. Prompt on reconnect by default only for tokens with `full` (root) access; store `read-only` and
  `standard` tokens silently in a user-only `0600` file, with a Clients page override.** When issuing a
  token, the Clients page defaults to **Automatic** (`auto`): macOS prompts via the Keychain (`-T ""`)
  whenever the token grants read-write access to any machine enrolled at `full` or any by-hand
  `hosts.yaml` machine (whose privilege level nervus cannot verify). When every machine the token can
  change is enrolled at `standard`, or the token is `read-only` on all of its machines (including a `full`
  machine), macOS stores the token silently in `~/.config/nervus/token-<name>` (`0600`), identical to
  Linux. The operator can explicitly override this per token to **Always prompt (Keychain)** or **Never
  prompt (user-only file)**. Existing Keychain tokens continue working unchanged.
- **b. Keep Keychain per-reconnect prompts for every macOS token**, regardless of access level.
- **c. Store all macOS UI-issued tokens silently in `0600` files**, never using Keychain prompts.

*Recommended: a.* **Decided 2026-12-02: a.**

### 3. What happens to silently stored tokens when a machine becomes `full`?

*Added 2026-12-03, raised by post-0.7.0 review.* Whether a Mac prompts via Keychain is decided once, when
a token is issued (Question 2). Under ADR-0024 question 8, tokens follow a machine's name. If a machine
is enrolled at `standard` (so a read-write token issued with `macos-prompt=auto` is stored silently in a
plain `0600` file on a Mac) and later raised to `full` — or removed and its name later re-added at `full`
— that token would quietly gain passwordless root without ever prompting in the Keychain. Nervus cannot
move an already-saved file into a Mac's Keychain remotely.

- **a. Automatically revoke affected silent read-write tokens when a machine becomes `full`, warning
  upfront on the confirmation screen; leave machine removal unchanged.** Whenever an enrollment moves a
  machine to `full` from `read-only` or `standard`, or adds a `full` machine under a name that has no
  enrolled row:
  - The Machines confirmation page (ADR-0024 question 8) explicitly lists every UI-issued token that was
    stored without a Mac Keychain prompt (`prompt=False`) and has read-write access to that machine, warns
    that nervus will revoke them once the `full` enrollment finishes, and lists any other machines those
    tokens will also lose access to.
  - Revocation happens atomically inside the same database transaction that saves the machine at `full`, so
    there is zero window where a silent token holds root, and a failed, refused, or cancelled enrollment
    revokes nothing.
  - Every auto-revoked token is recorded in the audit log (`revoke_token` naming the machine and reason)
    and reported in the enrollment result message so the operator knows to issue fresh tokens on Clients.
  - Tokens that are `read-only` on that machine (which stay confined to the read-only account), tokens
    already issued with `prompt=True`, static file tokens, and reinstalls of an already-`full` machine at
    `full` are left untouched. Removing a machine stays governed by ADR-0024 question 8 (no tokens revoked
    on removal, since a removed machine already grants zero access and auto-revoking on removal would break
    multi-machine tokens unnecessarily).
- **b. Also auto-revoke tokens on removal of any `standard` or `full` machine** (amending ADR-0024
  question 8). Cleanest slate on removal, at the cost of breaking multi-machine tokens (ADR-0030) whenever
  one machine is retired.
- **c. Refuse raising or adding a machine at `full` while any silent read-write token names it**, requiring
  the operator to revoke those tokens by hand on Clients first.
- **d. Warn only on the confirmation screen**, leaving silent tokens active with root unless the operator
  revokes them manually.

**Decided 2026-12-03: a.**

## Design

### 1. Public `nervus-relay` (`src/nervus/target/nervus-relay`)

- Promoted from the installation's tested relay script into `src/nervus/target/nervus-relay` so it ships
  inside the nervus package and is embedded into both `laptop.sh` and `laptop.ps1`.
- Pure Python 3.9+ standard library (`argparse`, `base64`, `http.client`, `json`, `re`, `ssl`,
  `subprocess`, `sys`, `threading`, `urllib.parse`), 100% ASCII so it embeds cleanly inside `laptop.ps1`
  (Windows PowerShell 5.1 requires ASCII-only stdout from `curl.exe`, ADR-0032).
- Uses `#!/usr/bin/env python3` as its shebang for direct execution, while client configurations invoke
  the verified absolute Python executable path (`command = "<py>"`, `args = ["<relay>", ...]`) so macOS
  GUI apps (whose minimal `PATH` excludes Homebrew/pyenv) and Windows (which does not use shebangs) work
  uniformly.
- Trusts **only** the single `--cacert` file passed to it (`ssl.create_default_context(cafile=cacert)`).
  The laptop script passes `root-<safe>.pem` (this specific nervus instance's root alone, never a bundle
  of unrelated roots and never the system trust store).
- Invokes the header command once on the first MCP message, caches `{"Authorization": "Bearer ..."}` in
  memory alone, validates the header value, scrubs stdout on parse errors so a token never reaches logs,
  and caches a refusal until the client restarts the server (so a declined Keychain prompt never loops).
- Speaks both MCP Streamable HTTP JSON responses and `text/event-stream` (SSE), supports both
  `Mcp-Session-Id` handshakes and MCP 2026-07-28 `Mcp-Method`/`Mcp-Name`/`MCP-Protocol-Version` headers,
  automatically renews a 404 expired session once (`_renew` replays `initialize` and
  `notifications/initialized` and retries the unread call), preserves `self.session` until the replacement
  `initialize` handshake succeeds (so a failed renewal — whether from a transient drop, double restart, or
  lockdown/switched-off refusal across a restart — leaves the old session ID in place for the next call to
  get HTTP 404 and renew again once nervus recovers, rather than getting permanently stuck sending
  sessionless HTTP 400 requests), never retries a call that might already have executed, and sends
  `DELETE` on clean shutdown.

### 2. Client list, macOS prompt policy, and rollback-safe persistence

- **`src/nervus/token_codes.py`:**
  - `CLIENTS` expands in alphabetical order (with `"other"` last):
    - `"antigravity"`: `"Antigravity"`
    - `"claude-code"`: `"Claude Code"`
    - `"codex"`: `"Codex"`
    - `"cursor"`: `"Cursor"`
    - `"other"`: `"Another client"`
  - `TokenCode` gains `prompt: bool = True`. `TokenCodes.issue(..., prompt: bool = True)` stores the flag
    for the code; `TokenCodes.again(token_id)` copies the previous code's `prompt` value so re-issuing an
    expired line keeps the operator's macOS storage choice.
- **`src/nervus/database.py`:**
  - `SCHEMA_VERSION` stays `1` (ADR-0014 decision F: rolling back to 0.6.0 must still start).
  - A companion table in `ADDED` stores per-code options:
    ```sql
    CREATE TABLE IF NOT EXISTS token_code_options (
        code_id TEXT PRIMARY KEY,
        prompt INTEGER NOT NULL
    );
    ```
  - Rows in `token_code` without a matching `token_code_options` row default to `prompt = True`
    (backward compatible with pre-0.7.0 codes). `Database.revoke_token` deletes matching
    `token_code_options` rows in the same transaction before deleting `token_code` rows.
- **`src/nervus/ui.py` and `src/nervus/pages.py`:**
  - Zero-JS strict CSP preserved (`src/nervus/script.py` stays free of inline scripts).
  - `page_clients` renders all five clients in the client `<select>` and adds a `<select name="macos-prompt">`
    when issuing by line (`by_line=True`):
    - `auto` (default): `Automatic — prompt on reconnect only for full (root) access`
    - `always`: `Always prompt on reconnect (macOS Keychain)`
    - `never`: `Never prompt on reconnect (user-only file)`
  - When `macos-prompt` is `auto` (or omitted, preserving compatibility with older callers/tests), `ui.py`
    computes `prompt` from the token's effective read-write hosts (`rw = set(hosts) - set(readonly)`):
    - `True` if any host in `rw` is enrolled at `level == "full"` OR is a by-hand `hosts.yaml` entry
      (whose level nervus cannot verify);
    - `False` otherwise (every host in `rw` is enrolled at `standard`, or `rw` is empty).
  - Audit records for `issue_token` record `"macos_prompt": prompt` alongside `client_kind`, `hosts`, and
    `read_only`.
  - `page_token_issued` tells the operator plainly whether a Mac running this line will keep the token in
    the login Keychain (prompting on reconnect) or silently in `~/.config/nervus/` (`0600`).

### 3. Backward-compatible `nervus-headers` and updated `laptop.sh` / `laptop.ps1`

- **`src/nervus/target/nervus-headers` (macOS and Linux):**
  - Checks for a non-symlink regular file `${0%/*}/token-$1` **first** on every Unix OS. If present, reads
    the token from that file silently.
  - If that file does not exist and `uname -s` is `Darwin`, falls through to
    `/usr/bin/security find-generic-password -a nervus -s "nervus-$1" -w`.
  - Existing macOS Keychain tokens therefore keep working without any migration, while newly issued
    silent macOS tokens work immediately through the exact same `nervus-headers` binary.
- **`src/nervus/laptop.py`:**
  - `laptop_script(..., prompt: bool = True)` embeds `nervus-relay` alongside `nervus-headers` in both
    Unix (`@@RELAY@@`) and Windows (`$nervusRelay`) scripts, passes `prompt=yes` or `prompt=no` to
    `laptop.sh`, and wires `code.prompt` in `LaptopRoute.script()`.
  - `laptop_powershell` preserves the `text.isascii()` invariant for Windows PowerShell 5.1.
- **`src/nervus/target/laptop.sh` (macOS and Linux):**
  - On macOS, before touching anything:
    - checks that neither the Keychain item `nervus-$name` nor a file `$dir/token-$name` already exists
      (preventing silent shadowing between a Keychain item and a token file of the same name);
    - checks the login Keychain is unlocked **only when `prompt=yes`** (so silent macOS tokens can be set
      up even over an SSH session to a Mac).
  - Installs `$dir/nervus-headers` (`0755`) and `$dir/nervus-relay` (`0755`).
  - Stores the fetched token in the login Keychain with `-T ""` on macOS when `prompt=yes`, or in
    `$dir/token-$name` (`umask 077`, `chmod 0600`) on Linux and on macOS when `prompt=no`.
  - Probes for a working Python 3.9+ interpreter (checking `import sys, ssl, http.client, json; sys.exit(0 if sys.version_info >= (3, 9) else 1)` rather than merely `command -v python3`, because macOS without Xcode CLT ships a stub `/usr/bin/python3` that exits nonzero) and resolves its absolute path.
  - Prints client setup commands (never executing them automatically, ADR-0032 question 6):
    - **When working Python 3.9+ is found:**
      - `claude-code`: single `claude mcp add-json --scope user nervus '{"type":"stdio","command":"<py>","args":[...]}'` command—no `NODE_EXTRA_CA_CERTS` or `osascript` edit.
      - `codex`: appends stdio `[mcp_servers.nervus]` (`command = "<py>"`, `args = [...]`) to `~/.codex/config.toml` (with `codex mcp remove nervus` first if an entry exists)—no `CODEX_CA_CERTIFICATE`, shell profile edit, or `launchctl setenv`.
      - `antigravity`: prints a safe atomic Python one-liner to add `mcpServers.nervus` (`command`, `args`, `"timeoutSeconds": 600`) to `~/.gemini/config/mcp_config.json` without disturbing other servers.
      - `cursor`: prints a safe atomic Python one-liner to add `mcpServers.nervus` (`command`, `args`) to `~/.cursor/mcp.json` without disturbing other servers.
      - `other`: prints the stdio `nervus-relay` command + args, plus the direct HTTPS URL, header helper, and `roots.pem` for clients that use direct HTTPS.
    - **When working Python 3.9+ is NOT found:**
      - `claude-code`, `codex`, `other`: fall back cleanly to the existing direct-HTTPS `nervus-headers` + `NODE_EXTRA_CA_CERTS` / `CODEX_CA_CERTIFICATE` instructions.
      - `antigravity`, `cursor`: tell the user Python 3.9+ is required for `nervus-relay` and print the exact config entry to add once Python 3 is installed (their saved root, helper, relay, and token remain ready on disk).
  - Prints the macOS Keychain "Allow, never Always Allow" hint **only when `$os = mac` and `$prompt = yes`**.
- **`src/nervus/target/laptop.ps1` (Windows):**
  - Installs `$dir\nervus-headers.ps1` and `$dir\nervus-relay.py` alongside the DPAPI-encrypted token file.
  - Probes for a working Python 3.9+ executable (`python`, `python3`, or `py -3`, verifying `ssl, http.client, json` and rejecting Windows' Microsoft Store alias stub) and resolves its real executable path via `sys.executable`.
  - When Python 3.9+ is found, prints clean stdio `nervus-relay.py` commands for `claude-code`, `codex`, `antigravity` (`$HOME\.gemini\config\mcp_config.json`), `cursor` (`$HOME\.cursor\mcp.json`), and `other`. When absent, falls back cleanly just as `laptop.sh` does.

### 4. Auto-revoking silent read-write tokens when a machine becomes `full` (Question 3)

- **Which tokens qualify:** UI-issued tokens (`issued_token` or `assigned_token`) that name the machine,
  are read-write on that machine (`name not in token.readonly`), and whose latest code in `token_code` +
  `token_code_options` has `prompt = 0` (`False`). Tokens without a code row (pre-ADR-0032 or shown-once)
  default to `prompt = True` and are unaffected. Waiting (unused) codes for qualifying tokens are deleted
  in the same revocation so an unused silent line cannot hand over a root token later.
- **When revocation triggers:** only when a machine enrolls at `level == "full"` and either had no prior
  enrolled row (`replaced is None`, reused name) or had a lower prior level (`replaced.level != "full"`,
  raised from `read-only` or `standard`). Reinstalling an already-`full` machine at `full` does not revoke
  any token.
- **Atomic commit (`src/nervus/database.py`, `src/nervus/enrolled_hosts.py`, `src/nervus/host_enrollment.py`):**
  `EnrolledHostStore.add` passes both the new row and the replaced row into its `also(db, row, replaced)`
  transaction hook (backward-compatible with two-argument hooks), or invokes a database helper inside the
  same `BEGIN IMMEDIATE` transaction that writes `enrolled_host` and `machine_account`. If the enrollment
  fails SSH checks or is rolled back, `add` never runs and no token is revoked. After commit,
  `HostEnrollment` audits one `revoke_token` operator record per revoked token (with machine name, code id,
  and reason; as with `remove_machine`, a failed audit write is logged to stderr and never undoes a
  revocation that already removed access), includes `"revoked_tokens"` in the enrollment result audit
  record, and names the revoked tokens in the completion message shown to the operator.
- **Upfront confirmation (`src/nervus/ui.py`, `src/nervus/pages.py`):** whenever `ask_first` is shown for
  a transition to `full` (`row is None` or `row.level != "full"`), it separates affected tokens into those
  that will remain active at `full` and those silent read-write tokens that will be automatically revoked
  on commit, displaying beside each doomed token any other machines it also reaches so the operator sees
  any collateral impact before typing the machine's name.

## Order of Work

Each step is its own commit, built test-first:

1. **This ADR (`decisions/0038-client-relay-and-token-prompts.md`).**
2. **Public `nervus-relay` (`src/nervus/target/nervus-relay`) + unit/integration tests (`tests/test_relay.py`):**
   promote the relay into the package, ensure 100% ASCII and Python 3.9+ compatibility, and test real
   HTTPS JSON + SSE calls, strict CA pinning, single-read header caching and refusal locking, 404 session
   renewal without duplicate execution, MCP 2026-07-28 headers, `DELETE` on close, and CLI stdio loop.
3. **Database, token codes, UI, and pages (`src/nervus/database.py`, `src/nervus/token_codes.py`,
   `src/nervus/ui.py`, `src/nervus/pages.py`) + tests:** add `token_code_options` (keeping
   `SCHEMA_VERSION = 1`), expand `CLIENTS` to all five clients, add `prompt` to `TokenCode`/`TokenCodes`,
   add the `macos-prompt` selector (`auto`/`always`/`never`) and `full`-access detection in `ui.py`, and
   show the macOS storage mode on the token-issued page.
4. **Header helper, laptop scripts, and docs (`src/nervus/target/nervus-headers`,
   `src/nervus/target/laptop.sh`, `src/nervus/target/laptop.ps1`, `src/nervus/laptop.py`,
   `docs/clients.md`) + tests (`tests/test_laptop_script.py`, `tests/test_laptop_route.py`,
   `tests/test_enrollment_docs.py`):** update `nervus-headers` for file-then-Keychain on macOS, embed
   `nervus-relay` and Python 3.9+ detection into `laptop.sh` and `laptop.ps1`, add all five clients'
   stdio relay commands and direct-HTTPS fallback, honor `prompt=yes`/`no` on macOS, and update
   `docs/clients.md`.

## Verification

Before marking this record Accepted:

1. **Relay tests (`tests/test_relay.py`):** passes under both the project venv Python and macOS' built-in
   Python 3.9, verifying JSON and SSE responses, strict `--cacert` pinning (rejecting an untrusted CA),
   one-time token fetch and refusal caching, token scrubbing on helper errors, 404 automatic session
   renewal, recovery on a later call after a failed renewal attempt (including lockdown/refusal across a
   restart), non-duplication on dropped connections, MCP 2026-07-28 headers, and `DELETE` on exit.
2. **Database, enrollment, and UI tests (`tests/test_token_codes.py`, `tests/test_clients.py`,
   `tests/test_pages.py`, `tests/test_ui*.py`, `tests/test_host_enrollment.py`):** `SCHEMA_VERSION` remains
   `1`; `revoke_token` cleans `token_code_options`; `auto` sets `prompt=True` for `full` or by-hand
   read-write grants and `prompt=False` for `read-only` and `standard` enrolled grants; `always` and `never`
   overrides work; `again()` preserves `prompt`; all five clients appear and validate cleanly; strict CSP
   (zero inline JS) still passes; and Question 3 holds — confirmation warns upfront with collateral hosts,
   enrolling at `full` from `read-only`/`standard`/removed-name atomically revokes and audits qualifying
   silent read-write tokens, while leaving read-only grants, `prompt=True` tokens, `full -> full`
   reinstalls, and failed/refused enrollments untouched.
3. **Laptop script and helper tests (`tests/test_laptop_script.py`, `tests/test_laptop_route.py`):**
   - `nervus-headers` on macOS reads a `0600` token file when present and falls back to Keychain when
     absent (preserving existing Keychain tokens).
   - `laptop.sh` on macOS stores `prompt=yes` in Keychain (`-T ""`) and `prompt=no` in `0600` file
     (even when Keychain is locked), refuses if either already exists, and prints the Allow hint only
     when `prompt=yes`.
   - `laptop.sh` and `laptop.ps1` install `nervus-relay`, detect working Python 3.9+ (ignoring broken
     stubs), print valid stdio commands for all five clients (with zero `NODE_EXTRA_CA_CERTS` /
     `CODEX_CA_CERTIFICATE` / `launchctl setenv`), and fall back cleanly to direct HTTPS when Python 3
     is absent.
   - Cut-partway safety, ASCII-only PowerShell output, and zero token leaks in argv/stdout/stderr all
     still hold.
4. **Real client trials:** against a real nervus able to enroll a `full` machine (not Docker Desktop),
   enroll a machine at `standard`, issue a `standard` token (`macos-prompt=auto`) and confirm it connects
   silently via `nervus-relay` across a nervus restart without prompting; raise that machine to `full` and
   confirm the silent read-write token is warned about upfront, automatically revoked on commit, and
   audited; issue a `full` token (`macos-prompt=auto`) through the real macOS login Keychain (no stand-in
   `security`), and verify real **Claude Code**, **Codex**, and **Cursor** applications each load the
   printed setup, trigger one real Keychain prompt on relay start without timing out, and complete a live
   call. (Real Antigravity + Keychain prompting already observed in `procedure 076` and `procedure 079`.)
5. **Full suite and leak check:** `pytest -n auto` passes with zero failures, and both
   `secrets/preview-map.yaml` and `gitleaks` report no leaks.
