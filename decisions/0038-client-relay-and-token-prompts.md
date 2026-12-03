# ADR-0038: first-class client relay (`nervus-relay`) and scoped macOS Keychain prompts

**Status:** **Accepted 2026-12-03, at the operator's word** ("i accep the adrs"): verification items 1 to
5 observed in automated tests and live against 0.7.0 in Docker Desktop on a Mac and a throwaway Debian 13
machine (procedure 078). Its amendments to ADR-0008, ADR-0009, and ADR-0032 are marked there. **Decided
by the operator on 2026-12-02** (question 1: a; question 2: a).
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
**Amends (marked there, 2026-12-03):**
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
  `notifications/initialized` and retries the unread call), never retries a call that might already have
  executed, and sends `DELETE` on clean shutdown.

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
   renewal, non-duplication on dropped connections, MCP 2026-07-28 headers, and `DELETE` on exit.
2. **Database and UI tests (`tests/test_token_codes.py`, `tests/test_clients.py`, `tests/test_pages.py`,
   `tests/test_ui*.py`):** `SCHEMA_VERSION` remains `1`; `revoke_token` cleans `token_code_options`;
   `auto` sets `prompt=True` for `full` or by-hand read-write grants and `prompt=False` for `read-only`
   and `standard` enrolled grants; `always` and `never` overrides work; `again()` preserves `prompt`;
   all five clients appear and validate cleanly; strict CSP (zero inline JS) still passes.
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
4. **Real client trials:** issue a `standard` token and a `full` token from nervus' Clients page, run
   the one-line setup on a Mac, confirm the `standard` token connects silently via `nervus-relay` across
   a nervus restart without prompting, and confirm the `full` token prompts once per relay start via the
   Keychain.
5. **Full suite and leak check:** `pytest -n auto` passes with zero failures, and both
   `secrets/preview-map.yaml` and `gitleaks` report no leaks.
