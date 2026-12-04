# ADR-0037: push enrollment over SSH in Connect, and Docker Desktop on this computer alone

**Status:** **Accepted 2026-12-03, at the operator's word** ("i accep the adrs"): verification items 1 to
6 observed in automated tests and on a throwaway Debian 13 machine and Docker Desktop on a Mac
(procedure 078). Its amendments to ADR-0026 and ADR-0036 are marked there. **Amended 2026-12-04**
(single root process over one SSH channel, root-owned script upload, and self-rollback on dropped
connection) — **2026-12-04 amendment Accepted 2026-12-04, at the operator's word**: verified by 434
automated tests across `sh`, `dash`, and `bash` and live against Debian OpenSSH + `sudo` (`Defaults
use_pty`, no `curl`) in procedure 082. **Decided by the operator on 2026-12-02** (question 1: a;
question 2: a).
**Date:** 2026-12-02
**Raised by:** post-0.6.0 review of first-run friction in Docker Desktop (Mac and Windows) and of how Connect
(`src/nervus/host_login.py`) sets up target machines.
**Builds on:** ADR-0024 (host enrollment script, one-time codes, SSH check, machine-id guard); ADR-0026
(adding a machine from nervus' page with an admin login given once); ADR-0031 (two accounts per machine,
undo on refusal, taking old accounts off only once nervus accepts); ADR-0034 (the container image,
`setup --desktop`, `setup --new-address`); ADR-0035 (port checking where Docker opens them); ADR-0036 (why
Docker Desktop moved to the home network when Connect needed a callback, and the macOS Local Network hint
for outbound SSH).
**Amends (marked there, 2026-12-03):**
- **ADR-0026:** Connect no longer runs `curl` on the target machine to fetch the script or post the report,
  and no longer installs `curl` on the target (superseding question 10). It pushes the script and receives
  the report over the admin SSH connection it already opened.
- **ADR-0036:** Docker Desktop returns to opening nervus' ports on this computer alone (`127.0.0.1`, the
  loopback address) by default instead of the computer's home-network address. The `--offer` flag and the
  Mac/Windows IP-detection commands in the release lines are retired. `--desktop --address <address>` and
  `setup --new-address <address>` remain available when the operator deliberately wants nervus reachable on
  the local network. ADR-0036's macOS Local Network hint (`MAC_REFUSES`) stays, because outbound SSH from
  Docker Desktop on a Mac still triggers macOS' Local Network prompt on first use.
**Evidence:** read directly from `src/nervus/host_login.py`, `src/nervus/host_enrollment.py`,
`src/nervus/container_setup.py`, `src/nervus/pages.py`, `src/nervus/ui.py`, `tools/release-archive`,
`compose.yaml`, and `docs/install.md`.

## Context

In 0.6.0, both ways of adding a Linux machine to nervus required the target machine to call *back* into
nervus over HTTPS:

1. **Advanced (the manual one-liner, ADR-0024):** the owner pastes `curl … | sudo sh` on the target
   machine, which fetches the enrollment script from nervus and POSTs its report back to nervus.
2. **Connect (admin login from the web UI, ADR-0026):** nervus already opens an outbound SSH connection to
   the target machine and becomes root there—but then installs `curl` (if missing) and runs `curl` on the
   target to fetch the script back from nervus and POST the report back to nervus.

That reverse callback in **Connect** created two distinct problems:

1. **Docker Desktop on Mac and Windows was forced onto the laptop's home-network IP (ADR-0036).** Because
   a target machine could not call back to `127.0.0.1` ("this computer alone", the loopback address only
   this computer can reach), `setup --desktop` had to refuse `127.0.0.1` and bind Docker to the laptop's
   LAN IP instead. That brought fragile OS-specific IP-sniffing snippets (`--offer`) into the Mac and
   Windows install and restore lines, caused nervus to stop starting whenever a laptop changed Wi-Fi or
   received a new DHCP address until the owner ran `setup --new-address`, and triggered Windows Firewall
   prompts just to try nervus locally.
2. **Unnecessary network and package requirements on target machines.** Even when nervus can SSH out to a
   machine across a firewall, VPN, or segmented network, Connect failed unless the target could reach back
   to nervus' port *and* had `curl` (or `apt-get` to install `curl`, leaving non-Debian minimal machines
   without `curl` unable to enroll via Connect).

Meanwhile, nervus already owns the full outbound SSH connection during Connect. Sending the enrollment
script directly over that SSH connection eliminates the reverse callback and the target `curl` dependency
entirely—and once Connect works without a callback, Docker Desktop on a Mac or Windows laptop works out
of the box on `127.0.0.1`.

## Questions

### 1. How Connect runs enrollment on the target machine

**Story.** Someone opens nervus' Machines page, clicks **Connect**, verifies the SSH host key fingerprint,
and enters an admin login. Today nervus logs in over SSH, installs `curl`, and tells the target to call
back to nervus over HTTPS. If the target is on another subnet, lacks `curl` on a non-Debian distro, or
nervus runs on `127.0.0.1` in Docker Desktop, Connect fails even though nervus is already logged in as
root on the target.

- **a. Push directly over the open SSH connection, in one single root process (amended 2026-12-04):**
  nervus starts root (`sudo -S` or `root` shell) first over the open SSH connection with a tiny inline
  bootstrap, streams the enrollment script directly to a `root`-owned `0700` temporary folder so the
  non-root admin account never owns or touches the file, runs setup as root to configure the accounts
  and print the report back on standard output, keeps that same root process alive waiting on a dedicated
  descriptor while nervus verifies the machine over SSH and commits it in nervus' database, and then sends
  `commit` (to clean up old accounts) or `undo` (to roll back every change). If the SSH connection drops
  (EOF or `SIGHUP`) or a bounded wait watchdog expires before `commit` arrives, the root process on the
  target rolls itself back automatically without needing nervus to reconnect. No `curl` on the target, no
  reverse HTTP callback. The manual **Advanced** one-liner stays as it is for key-only machines when
  nervus listens on a network address.
  *(Originally built in 0.7.0 as a non-root upload followed by two separate root commands; amended
  2026-12-04 after review identified two regressions from 0.6.0: root executed a temporary script owned by
  the non-root admin user, and a dropped SSH connection after Phase 1 exited left newly created accounts
  behind with nothing in nervus' UI.)*
- **b. Keep the reverse `curl` callback in Connect.**

*Recommended: a.* **Decided 2026-12-02: a.**

### 2. Where Docker Desktop listens by default once Connect pushes over SSH

**Story.** Someone on a Mac or Windows laptop runs the Docker Desktop install line to try nervus, opens
the web UI, clicks **Connect**, and adds their Linux machines—then connects their AI client running on
that same laptop. If Docker Desktop binds to `127.0.0.1`, nervus never breaks when the laptop changes
Wi-Fi or gets a new IP, never triggers Windows Firewall, and needs no IP-sniffing code in the install
line. Anyone who deliberately wants AI clients on *other* computers or the manual **Advanced** line on
key-only machines can still pass `--address <address>` or run `setup --new-address <address>`.

- **a. This computer alone (`127.0.0.1`) by default:** `setup --desktop` opens nervus' ports on
  `127.0.0.1` with no address prompt and no `--offer` flag; `--desktop --address <address>` and
  `setup --new-address <address>` remain available for LAN reachability (and `127.0.0.1` is accepted by
  both).
- **b. Keep binding Docker Desktop to the home-network IP by default**, and change only Connect.

*Recommended: a.* **Decided 2026-12-02: a.**

## Design

### Direct push enrollment in `host_enrollment.py` and `host_login.py`

1. **Same script, same security guarantees, two modes.**
   `enroll_script(..., direct=False)` keeps the existing manual `curl | sudo sh` script unchanged for the
   **Advanced** flow and for `READONLY_ACCOUNT` on `hosts.yaml` machines. With `direct=True` (used only by
   Connect):
   - The script requires no `curl` binary and makes no HTTP request (`url` and `pin` are empty).
   - For `full` access, instead of hashing `${url##*/}:$machine_id`, nervus passes a per-run random hex
     salt (`own_salt`) alongside `own_hash(own_salt, own_machine_id)`, keeping nervus' own machine id
     undisclosed on the target (ADR-0024 decision 6).
   - A per-run random hex `marker` frames machine-readable protocol lines over the single SSH channel so
     stray output or unread `sudo` stdin cannot be mistaken for protocol data:
     - Target -> nervus: `nervus-direct-ready <marker>`, then `nervus-direct-begin <marker>` … report
       lines … `nervus-direct-end <marker>`
     - Nervus -> target: `nervus-direct-script-begin <marker>` … script body …
       `nervus-direct-script-end <marker>`, then `nervus-direct-commit <marker>` or
       `nervus-direct-undo <marker>`
   - Keeps the existing outer `{ ... }` grouping and `nervus_enroll </dev/null` guard with no separate
     subcommand modes.

2. **Root-owned bootstrap and script streaming without SFTP (amended 2026-12-04).**
   After authenticating to the target (pinned to the shown SSH host key) and verifying root or `sudo`,
   `LoginEnrollment` opens one root command (`sudo -S -p '' sh -c '<bootstrap>'` or `sh -c '<bootstrap>'`
   when already root). No password, one-time enrollment code, or enrollment script appears on any SSH
   command line:
   - As `root`, the bootstrap sets `umask 077`, creates a private `0700` directory in `/tmp`
     (`mktemp -d /tmp/nervus-enroll-run.XXXXXX`, never trusting caller `TMPDIR`), moves stdin to file
     descriptor 9 (`exec 9<&0 </dev/null`), prints `nervus-direct-ready <marker>`, skips any unread line
     (such as a password when `sudo` had `NOPASSWD` or a cached timestamp) until
     `nervus-direct-script-begin <marker>`, writes the script to `$d/script` (`root:root`, mode `0600`)
     up to `nervus-direct-script-end <marker>`, and executes `sh "$s" </dev/null` in the foreground.
   - Because `root` creates and owns both `$d` (`0700`) and `$s` (`0600`) inside sticky `/tmp`, no
     unprivileged process running as the admin account can read, overwrite, or swap the script before or
     during execution.
   - Traps on `EXIT`, `HUP`, `INT`, and `TERM` remove `$d` once the foreground script exits (and POSIX
     foreground trap deferral ensures a `SIGHUP`/`SIGTERM` lets the script finish `undo()` before `$d` is
     deleted).

3. **Single-process execution with automatic rollback on disconnect (amended 2026-12-04).**
   - **Setup inside `sh "$s" </dev/null`:** runs the exact same pre-flight checks, backups into root-owned
     `$keep`, account creation/reuse, `tmux`, `sudoers`, `bwrap`/`readonly-shell`/AppArmor setup,
     `authorized_keys`, `sshd` check, and report assembly as the HTTP script (`apt-get` and `su` close
     `9<&-` so no child touches the control pipe). It then emits `nervus-direct-begin <marker>`, the
     report, and `nervus-direct-end <marker>` while keeping `changing=yes` and its `HUP`/`INT`/`TERM`
     rollback traps armed.
   - **Verification and commit inside nervus (`HostEnrollment.report_direct`):** `LoginEnrollment` reads
     the framed report (bounded to `REPORT_BYTES`) while the target root process stays alive waiting on
     fd 9, and calls `HostEnrollment.report_direct(code_value, report_body, before_commit=...)`.
     `report_direct` runs the exact same `_enroll(...)` checks (`MACHINE_ID`, `own_machine_id` at `full`,
     `pinned_keys`, `login.host_key in keys`, SSH login verification as read-write and read-only accounts)
     and invokes `before_commit()` inside the database transaction immediately before committing: if the
     admin SSH channel has already closed or exited, `report_direct` refuses and commits nothing.
   - **Decision and automatic rollback on the target:**
     - While waiting at `IFS= read -r decision <&9`, a bounded POSIX watchdog (`NERVUS_DIRECT_WAIT`,
       default 120 seconds) stands ready to send `SIGTERM` to the shell in case a silent blackhole network
       drop delivers neither TCP EOF nor `SIGHUP`.
     - If the script receives `nervus-direct-commit <marker>`: it cancels the watchdog, disarms `changing`
       and signal traps, runs `clean_off` to take nervus' lines and sudoers files off `$off` accounts
       (ADR-0031 question 11), deletes `$keep` and `$patterns`, and exits 0.
     - If the script receives `nervus-direct-undo <marker>`, hits EOF on fd 9 because the SSH connection
       dropped, receives `SIGHUP`/`INT`/`TERM`, or times out via the watchdog: it cancels the watchdog,
       runs `undo()` on the target machine itself (restoring every backed-up file and deleting accounts
       created in this run, ADR-0031 question 12), deletes `$keep` and `$patterns`, and exits non-zero.
   - **Stdin isolation:** `exec 9<&0 </dev/null` and `sh "$s" </dev/null` ensure nothing `sudo` leaves
     unread—nor any protocol line—ever reaches fd 0 of the script or any command it runs.

4. **What does not change in Connect.**
   - HTTPS is still required on nervus for enrollment (`can_enroll` still checks `pin is not None`), so an
     operator never submits a target machine's admin password to a plain-HTTP nervus.
   - Host key pinning before authentication, password-only / keyboard-interactive authentication (never
     offering nervus' own keys), password scrubbing across all output/logs/audit records, lockdown checks,
     audit-before-connect, and one-time code cancellation on every exit path all stay identical.
   - Because Connect no longer fetches over HTTP from the target, `ONE_ADDRESS` ("Docker opens nervus'
     ports on one address alone…") is no longer appended to Connect failures; `MAC_REFUSES` stays on
     outbound SSH connection failures in Docker Desktop.

5. **Machines page wording when nervus listens on `127.0.0.1`.**
   - On the Machines page, **Connect** stays the primary action and works directly on `127.0.0.1` (its
     address field is already required).
   - If the operator opens **Advanced: a line to run on the machine yourself** while nervus is published
     on a loopback address (`127.0.0.1`), the notice tells them clearly that other machines cannot fetch
     the line on `127.0.0.1`, points them to **Connect** on the Machines page instead, and keeps the
     `setup --new-address <address>` instructions for when they specifically need a manual line (for
     example, on a key-only machine that refuses password logins).

### Docker Desktop on `127.0.0.1` in `container_setup.py`, `tools/release-archive`, and `docs/install.md`

1. **`setup --desktop` defaults to `127.0.0.1` ("this computer alone").**
   - Running `docker compose run --rm setup --desktop` (or with `--restore <file>`) chooses `127.0.0.1`
     with no address prompt and no `--offer` option.
   - `--desktop --address <address>` still works for any valid non-wildcard address (either `127.0.0.1` or
     a LAN address), and `--desktop --this-computer` is accepted as an explicit synonym for `127.0.0.1`.
   - `setup --new-address <address>` in Docker Desktop accepts both `127.0.0.1` and LAN addresses, so an
     operator can switch between local-only and LAN-reachable cleanly at any time.
   - `--offer` is removed from `container_setup.py` (no longer needed once default setup does not sniff a
     LAN IP).
   - Port availability checking on `127.0.0.1` inside Docker Desktop continues to probe via
     `host.docker.internal` (already implemented in `container_setup.py`), stepping around taken ports just
     as ADR-0035 specifies.
   - Setup output explains cleanly that nervus opens its ports on this computer alone (`127.0.0.1`), that
     **Connect** adds Linux machines over SSH without needing them to reach back to this computer, and how
     to switch to a home-network address later (`setup --new-address <address>`) if another computer's AI
     client or the manual **Advanced** line needs to reach nervus.
2. **Simpler Mac and Windows install and restore lines.**
   - `tools/release-archive` removes `FIND_MAC`, `FIND_WINDOWS`, and `--offer=...` from the Mac and Windows
     Docker Desktop install lines. Both become straight `docker compose run --rm setup --desktop`.
   - `docs/install.md` and `compose.yaml` comments are updated to match: simpler Mac and Windows install
     and restore lines, no Windows Firewall step needed for the default `127.0.0.1` install, and a concise
     note explaining `--desktop --address <address>` / `--new-address <address>` for LAN reachability.

## Order of Work

Each step is its own commit, built test-first:

1. **This ADR (`decisions/0037-push-enrollment-and-docker-desktop-loopback.md`).**
2. **Direct push mode in `src/nervus/host_enrollment.py`** (+ tests in `tests/test_host_enrollment_script.py`,
   `tests/test_host_enrollment_route.py`, `tests/test_enrollment_accounts.py`): `enroll_script(..., direct=True)`
   supporting `setup`, `commit <keep>`, and `undo <keep>`, plus `HostEnrollment.build_direct_script(...)` and
   `HostEnrollment.report_direct(...)`.
3. **Push over SSH in `src/nervus/host_login.py`, `src/nervus/ui.py`, `src/nervus/pages.py`, and
   `src/nervus/__main__.py`** (+ tests in `tests/test_host_login.py`, `tests/test_ui_machines_login.py`,
   `tests/test_ui_machines.py`, `tests/test_main.py`): wire `HostEnrollment` into `LoginEnrollment`, upload
   and run two-phase direct enrollment over the open SSH connection, verify commit and undo paths, drop
   `_CURL_FIRST` and `ONE_ADDRESS` from Connect, and update Machines/Advanced loopback wording.
4. **Docker Desktop loopback default in `src/nervus/container_setup.py`, `src/nervus/container.py`,
   `compose.yaml`, `tools/release-archive`, and `docs/install.md`** (+ tests in
   `tests/test_container_setup.py`, `tests/test_release_archive.py`, `tests/test_install_doc.py`,
   `tests/test_first_run_docs.py`): default `--desktop` to `127.0.0.1`, remove `--offer` and IP-sniffing
   snippets, allow `127.0.0.1` and LAN addresses in `--desktop --address` and `--new-address`, and update
   docs to match.

## Verification

Before marking this record Accepted:

1. **Direct script tests (`test_host_enrollment_script.py`):** runs with no `curl` on `PATH` and emits
   the framed report while waiting on fd 9; `nervus-direct-commit <marker>` takes nervus' lines and
   sudoers off `$off` accounts and removes `$keep`; `nervus-direct-undo <marker>`, **EOF on fd 9**,
   **`SIGHUP`/`SIGTERM`**, and **watchdog timeout (`NERVUS_DIRECT_WAIT`)** each put back pre-existing
   keys/sudoers/bwrap/shell, delete newly created accounts, and remove `$keep`; `full` refuses nervus'
   own machine id via `own_salt`/`own_hash` before changing anything; failures during setup roll back
   immediately.
2. **Direct report tests (`test_host_enrollment_route.py`):** `report_direct` enforces the same checks as
   HTTP `report` (`MACHINE_ID`, `own_machine_id` at `full`, `login.host_key in keys`, SSH verification of
   read-write and read-only accounts, atomic one-time code spend, audit records), and a failing
   `before_commit` check aborts before committing to SQLite.
3. **Connect end-to-end tests (`test_host_login.py`, `test_ui_machines_login.py`):** Connect succeeds on a
   target with no `curl` and no `apt-get`, creates the temp folder (`0700`) and script (`0600`) inside
   the single `sudo` (or root) session with no non-root file upload, handles both password and `NOPASSWD`
   `sudo` without leaking the password, sends `commit` on accept and `undo` on refusal/error/timeout,
   rolls back automatically on a dropped SSH connection mid-`report_direct` without committing to SQLite,
   removes the temporary folder on every exit path, never puts any code or password on an SSH command
   line, and scrubs the password from every output.
4. **Container setup, release archive, and docs tests (`test_container_setup.py`, `test_release_archive.py`,
   `test_install_doc.py`):** `setup --desktop` defaults to `127.0.0.1` with no prompt and checks ports via
   `host.docker.internal`; `--desktop --address <lan-ip>` and `--new-address` work for both `127.0.0.1`
   and LAN addresses; Mac and Windows release lines contain no IP-sniffing or `--offer`.
5. **Real Docker Desktop trial (Mac) and real Linux `sudo` trial (2026-12-04 amendment):** start nervus in
   Docker Desktop on `127.0.0.1` using the new Mac install line, sign in, add a Linux machine over
   **Connect** (verifying no inbound access back to the Mac is used), verify rollback on a refused
   Connect, and confirm an AI client on the Mac can reach the enrolled machine through nervus (observed
   in procedure 078). For the 2026-12-04 amendment: verify on a real Debian target with `sudo` (`Defaults
   use_pty`) that Connect creates only a `root:root` `0700`/`0600` temp script, succeeds end-to-end, and
   that severing the admin SSH connection while `report_direct` runs causes the target to roll back newly
   created accounts and leave zero temporary files while nervus adds nothing.
6. **Full suite and leak check:** `pytest -n auto` passes with zero failures, and both `secrets/preview-map.yaml`
   and `gitleaks` report no leaks.
