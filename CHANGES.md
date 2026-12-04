# Changes

What each release of nervus changes, for someone running it. One section per release, newest
first. A release is one export of the preview; its number is `version` in `pyproject.toml`, which
`nervus-ctl status` and the web UI show. Each section's first line is the day its release was
exported; until then it says "Not yet exported.", and what is still being built. Then come three
heads: what you will see, what each client must do, and what the upgrade does on nervus'
machine. An ADR named beside a change is the decision record behind it, in `decisions/`.

## 0.7.2

Exported 2026-12-04.

**What you will see:**

- **Connect creates and runs its temporary script as `root`, never as the non-root admin user**
  (ADR-0037, amended 2026-12-04). Previously in `0.7.0` and `0.7.1`, Connect uploaded its setup
  script to `/tmp` as the non-root admin account you typed and then ran that file as `root` via
  `sudo`, which left a window where a hostile program running under that admin account could tamper
  with the script and gain `root` without the password. Connect now escalates to `root` first in a
  single session, creates a `root`-owned `0700` folder in `/tmp` (ignoring caller `TMPDIR`), and
  streams the script into a `0600` file inside it over the open SSH channel, so the non-root admin
  account can never read or modify the file.
- **Connect rolls back automatically if the SSH connection drops mid-enrollment** (ADR-0037,
  amended 2026-12-04). Instead of exiting after setup and opening a second `sudo` command later,
  the single `root` process stays alive on the target waiting on a dedicated pipe (`fd 9`) while
  nervus verifies the accounts over SSH. If nervus refuses, the SSH connection drops (EOF or
  `SIGHUP`, even when stderr closes and raises `SIGPIPE`), or a 120-second safety watchdog expires,
  the target rolls itself back automatically—restoring pre-existing files and deleting any newly
  created accounts and temporary folders—without needing nervus to reconnect. Nervus also checks
  that the admin SSH connection is still open inside the database transaction immediately before
  committing, so a mid-check disconnect never leaves half-added accounts or a mismatched record.

**What each client must do:** nothing. Existing clients, tokens, and enrolled machines keep working
unchanged.

**What the upgrade does:** for a nervus installed by `install.sh`, run `sudo ./install.sh --upgrade`
from this release's folder. For Docker, replace `compose.yaml` with this release's copy and run
`docker compose pull && docker compose up -d --wait`. No database schema changes (`SCHEMA_VERSION`
stays `1`), so rolling back to `0.7.1`, `0.7.0`, or `0.6.0` still starts cleanly.

## 0.7.1

Exported 2026-12-04.

**What you will see:**

- **Silent macOS tokens are automatically revoked when a machine becomes `full`** (ADR-0038
  question 3). Raising a machine from `read-only` or `standard` to `full`—or adding a `full`
  machine under a previously removed name—now warns upfront on the Machines confirmation screen
  which read-write tokens were issued without a macOS Keychain prompt (`prompt=no`) and lists any
  other machines each of those tokens will also lose. Once the `full` enrollment commits, nervus
  atomically revokes those tokens (and any unused waiting setup lines) in the same database
  transaction and records each revocation in the audit log, so no silently stored token ever gains
  unprompted root. Read-only grants, Keychain-prompted tokens, `full`-to-`full` reinstalls, failed
  enrollments, and machine removals are left untouched.
- **`nervus-relay` recovers automatically after a failed session renewal** (ADR-0038). Previously,
  when nervus restarted and ended an old MCP session, `nervus-relay` cleared its session ID before
  opening the replacement session; if that one attempt failed (for example, during a transient drop
  or a restart while locked down or switched off), every later call sent no session ID and failed
  until the client was restarted. `nervus-relay` now keeps the old session ID until the replacement
  handshake succeeds (and restores it if `notifications/initialized` fails), so the next call
  renews cleanly once nervus answers again.
- **Release notes lead with changes**, placing each release's changes at the top of the GitHub
  release page ahead of the install and upgrade commands, and the `0.7.0` change notes below are
  corrected to match what actually shipped.

**What each client must do:** nothing. Existing clients and tokens keep working unchanged. To get
the `nervus-relay` failed-renewal fix on a laptop that already ran a `0.7.0` setup line, issue a
new token on the Clients page and run its line (or copy `src/nervus/target/nervus-relay` over
`~/.config/nervus/nervus-relay`).

**What the upgrade does:** for a nervus installed by `install.sh`, run `sudo ./install.sh --upgrade`
from this release's folder. For Docker, replace `compose.yaml` with this release's copy and run
`docker compose pull && docker compose up -d --wait`. No database schema changes (`SCHEMA_VERSION`
stays `1`), so rolling back to `0.7.0` or `0.6.0` still starts cleanly.

## 0.7.0

Exported 2026-12-03.

**What you will see:**

- **Connect pushes enrollment directly over SSH — no `curl` or reverse HTTP callback** (ADR-0037).
  Adding a Linux machine through **Connect** now uploads the enrollment script and reads its report
  directly over the open SSH connection in two phases (`setup`, then `commit` on accept or `undo` on
  refusal or timeout). Target machines no longer need `curl` installed and no longer need a network
  path back to nervus' port. The manual **Advanced** one-liner remains available for key-only
  machines when nervus listens on a network address.
- **Docker Desktop listens on this computer alone (`127.0.0.1`) by default** (ADR-0037). Because
  Connect no longer needs a reverse callback, `setup --desktop` on a Mac or Windows now defaults to
  `127.0.0.1` with no address prompt, no OS-specific IP-sniffing commands (`--offer` retired), and
  no Windows Firewall prompt. Moving Wi-Fi networks or getting a new DHCP lease no longer stops
  nervus from starting. `--desktop --address <address>` and `setup --new-address <address>` stay
  available whenever you deliberately want nervus reachable on the local network.
- **First-class `nervus-relay` client bridge for five AI clients** (ADR-0038). The Clients page now
  lists **Antigravity**, **Claude Code**, **Codex**, **Cursor**, and **Another client**. The
  one-line laptop setup installs `nervus-relay` beside `nervus-headers` (`nervus-relay.py` beside
  `nervus-headers.ps1` on Windows). Whenever a working Python 3.9 or newer is on `PATH` (including
  macOS' built-in `/usr/bin/python3`), every client uses `nervus-relay` over stdio—pinning only this
  nervus server's root certificate, eliminating `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`, and
  `launchctl setenv` hacks, and automatically renewing the MCP session after a nervus restart. When
  Python 3.9+ is absent, Claude Code, Codex, and other clients fall back automatically to direct
  HTTPS.
- **Scoped macOS Keychain prompts** (ADR-0038). On a Mac, issuing a token on the Clients page now
  defaults to **Automatic**: tokens that grant read-write access to a `full` (root) machine or a
  hand-configured `hosts.yaml` machine stay in the login Keychain (`-T ""`, prompting before each
  reconnect), while `read-only` and `standard` tokens store silently in `~/.config/nervus/token-<name>`
  (`0600`), matching Linux. An explicit override on the Clients page (**Always** / **Never**) lets
  you force either mode for any token. Existing Keychain tokens keep working untouched.
- **Safer background jobs and cleaner MCP tool surface:** `job` now refuses an unknown `job_id`
  with an error (in `status`, `logs`, and `kill`) instead of silently reporting `running: false` or
  `killed: true`, and caps uncapped `logs` reads at 32 KiB by default (matching `exec`, with
  `total_bytes`, `returned_bytes`, and `truncated`). Tokens that cannot reach a Proxmox host
  read-write no longer see the `proxmox` tool in their tool list (direct calls are still refused and
  audited). Tool parameters now carry descriptions, tools carry read-only/mutating MCP annotations,
  and nervus reports its release version in MCP server info with self-contained instructions.

**What each client must do:** nothing. Existing direct-HTTPS clients and macOS Keychain tokens keep
working unchanged. To move an existing client onto `nervus-relay` (or silent macOS storage for a
non-root token), issue a new token on the Clients page and run its line.

**What the upgrade does:** for a nervus installed by `install.sh`, run `sudo ./install.sh --upgrade`
from this release's folder. For Docker, replace `compose.yaml` with this release's copy and run
`docker compose pull && docker compose up -d --wait`. Adds one companion table (`token_code_options`)
without changing the database schema version (`1`), so rolling back to `0.6.0` still starts cleanly.

## 0.6.0

Exported 2026-11-30.

**What you will see:**

- **nervus comes as a container image too** (ADR-0034), another way onto the same release, in place
  of the guide's steps 1 and 2 ("In Docker: the container image"). GitHub makes it at each release,
  for Intel/AMD and 64-bit ARM, from the release's own tree, and keeps it in its registry. The
  release page gives its line: for Linux with Docker, with and without `sudo`, and for Docker Desktop
  on a Mac and on Windows. The line makes the folder `nervus` in your home folder, downloads the
  release and checks its SHA-256 as the install line does, takes the release's `compose.yaml` alone
  out of it, makes nervus' storage, runs setup once in the terminal, and starts nervus.
- **On Linux it needs Docker Engine 28 or later**, from Docker's own packages: before 28, other
  machines on the network could reach a container past ports opened on one address alone. The line
  asks Docker its version first, and stops below 28 before anything is downloaded or written.
- **In Docker Desktop, on a Mac or Windows, nervus is reached on the computer's home network**
  (ADR-0036), at tier 3, the person's everyday computer. The release page's line finds the
  computer's address on its home network and hands it to setup, which asks no address: it takes that
  one and names it in its plan, where clients on the computer and on others on its network reach
  nervus, and so do the machines added. Never on this computer alone, 127.0.0.1, where no machine
  could reach nervus to be added. With no address found, setup makes nothing, and says to connect
  the computer and paste the line again; another address is given with `--address`. On a Mac, macOS
  may ask, the first time nervus reaches a machine, whether Docker may find devices on local
  networks: setup, the guide and nervus' own refusal say to allow it, and that a machine's line run
  meanwhile must be made again. nervus stays on that address: away from the home network it cannot
  be reached; back there with the same address nothing needs moving, and if clients cannot reach it,
  `docker compose up -d --force-recreate --wait` starts it again. Only when the home network gives
  the computer a new address does `setup --new-address` move it, or where it was set up on the wrong
  one of the computer's addresses, and each client that reaches nervus by its address is then given
  the new one, so nervus there is better on a computer that stays put; the guide says what Docker
  Desktop says when nervus is started without its address, and to have the router keep the
  computer's address. The guide gives each Docker command for a Mac and for Windows PowerShell, a
  restore among them. Windows' firewall may ask once: allow private networks, with the home network
  set to Private in Windows' settings. Since nervus there cannot tell which computer it runs on, it
  gives no machine full access; read-only works.
- **The web UI says, beside a machine's line, where the line reaches nervus**: at nervus' address as
  it is at that moment, so that a line made after nervus moves names the new one, or by nervus'
  name. In the container image it says that Docker opens nervus' ports on that one address alone,
  and that nervus must be moved where the machine cannot reach it there; on this computer alone, as
  on Linux it may be, that the line works on the machine nervus runs on and on no other, and how
  nervus is moved. In Docker Desktop a machine's line needs the machine's address given, since
  nervus there sees every caller at Docker's own address; the page asks for it.
- On Linux, **setup** asks, as the installer does, which address and names your clients will use, and has
  Docker open nervus' ports on that one address alone. It shows the recovery key once, at its
  terminal, which Docker does not log, and writes the settings beside the compose file, so nothing is
  edited by hand. Started before setup, nervus refuses, saying to run it. `setup --restore` brings a
  backup back on a fresh machine; `setup --new-address` moves nervus to its machine's new address,
  every client keeping the root it saved.
- **Backups** go into the folder `backups` beside `compose.yaml`, the daily one made by a second small
  container with no network. nervus' storage is a Docker volume made outside Compose, so
  `docker compose down -v` removes neither.
- **Upgrades are Docker's own two commands**, in the release page's upgrade line. As it starts on a
  new release, nervus makes a backup by itself, and does not start without one; Docker's health check
  says whether the new release came up, and the page gives the line that runs the release before
  again. A backup kept before a release stays until nervus is seen up on a later upgrade.
- **nervus' two ports, 8000 and 8443, can be others** (ADR-0035), in the image and from the installer.
  Setup and the installer check both before their plan, and ask nothing where they are free. Where
  another program holds one, they say which and offer the first free port after it, Enter taking it,
  before anything is made; a restore starts from the ports the backup's nervus was on, which its
  clients use, asking for the recovery key once, before its plan, to read them; `setup --new-address`
  checks them on the new address. `--client-port` and `--ui-port` give them in the
  command. Every line and link nervus gives names the ports chosen, and upgrades keep them. Later,
  `setup --ports` in Docker, or `sudo ./install.sh --ports` for the installer, moves nervus to other
  ports, checking they are free; each client then changes the port in nervus' address, and nervus'
  certificate stays as it is.

**What each client must do:** nothing.

**What the upgrade does:** for a nervus the installer installed, `sudo ./install.sh --upgrade`, from
this release's folder, as before. Nothing in nervus' database changes, so going back still starts.
In Docker this is the first release, so there is nothing to upgrade.

## 0.5.0

Exported 2026-11-28.

**What you will see:**

- **A new look for the web UI** (ADR-0033 questions 6 and 8): dark, with "nervus" and its release at
  the top left and the pages as tabs beside it: Overview, Audit log, Clients, Machines, Backups and
  Setup. Each tab is still its own page at its own address. Every text colour keeps a contrast of
  4.5:1 against its background, and nothing is loaded from elsewhere.
- **An Overview, the page you land on** (question 7): the machines nervus reaches, its client tokens
  and how many are switched off, today's calls and refusals, and the last backup, each read when the
  page opens; and lockdown, said plainly when it is on.
- **Sign in with a passkey** (questions 2 to 5): once signed in by a link, open **Passkeys** at the
  top of any page and make one; from then on, the signed-out page's **Sign in with a passkey** signs
  you in with one touch, for 12 hours, as a link does. Several may be kept, each named, with when it
  was last used, and Remove, which asks once more. The link stays, and is the way back in. Passkeys
  are offered only where `--ui-url` names nervus by a DNS name over HTTPS, and need a browser that
  trusts nervus' root (below). Every refused passkey sign-in is in the audit log with its reason.
- **The page carries one script**, nervus' own, for the passkey button (question 3). The page's
  security policy allows that one file at nervus' own address, and the tag that loads it carries its
  fingerprint. Every page works as before with scripts turned off.
- **`tools/nervus-trust` and the laptop's line print the command that has your browsers trust
  nervus' root**, and the command that undoes it (question 1). They run neither. On a Mac it trusts
  the root for websites alone, in your login keychain.
- nervus' messages and pages write "nervus'" for the possessive throughout.

**What each client must do:** nothing. To sign in with a passkey, each computer you sign in from
runs, once, the browser command `tools/nervus-trust` or the laptop's line prints.

**What the upgrade does:** `sudo ./install.sh --upgrade`, from this release's folder. Two tables are
added to nervus' database, for passkeys and their challenges, whose version stays 1, so going back
still starts; the release before offers no passkey, and its link works as ever.

## 0.4.0

Exported 2026-11-25.

**What you will see:**

- **nervus installs from its release page** (ADR-0032 questions 1 and 2). The page gives one line
  that downloads the release, checks its SHA-256 against the one written in the line, unpacks it into
  a folder of its own and runs the installer from there; a file that is not the one the page names is
  refused before anything is unpacked or run. Nothing is cloned. The same line ending `--upgrade`
  upgrades a nervus installed from an earlier release. A clone still works, as before.
- **The installer asks which address and names your clients will use** (question 3), listing the
  machine's own, when `--address` is not given; `--address` and `--name` still skip the question. It
  ends by printing nervus' key, as `sha256//…`, which the Machines and Clients pages show above each
  line they give, for you to check there.
- **A client's computer is set up by one line from the Clients page** (questions 4, 5, 6 and 11):
  issuing a token asks which client it is for (Claude Code, Codex, or another by name), then shows
  nervus' key and two lines, one for macOS and Linux and one for Windows PowerShell, to run on the
  computer the client runs on, as yourself. The line saves nervus' root where `tools/nervus-trust`
  saves it, puts a small helper there, fetches the token once by a one-time code that works for 15
  minutes, keeps it where only you can read it (the macOS keychain, a file only you can read on Linux,
  a file Windows encrypts for your account), and prints the commands that tell your client to use
  nervus, which you run. **The token is never shown**: not on the page, in a clipboard, in a
  command's arguments, or in your client's environment. A line that expires unused can be made again
  for its token; whatever runs a line first gets the token, so if yours says its code was used and
  you did not run it, revoke the token.
- **Codex reads its token through the same helper** (`http_headers_helper`), seen working against a
  nervus on the network, not only on `localhost` (verification 8), so it no longer needs an
  environment variable.
- **A machine is added by one line**, `curl … | sudo sh`, in place of two (question 7), the script it
  runs shown beneath it on the Machines page. Nothing in either script runs until all of it has
  arrived, so a download cut partway changes nothing.

**What each client must do:** nothing. A client set up before keeps working unchanged: the same
address, root and token. A new client is set up by the line.

**What the upgrade does:** `sudo ./install.sh --upgrade`, from this release's folder, which the
release page's upgrade line downloads and checks. One table is added to nervus' database, for the
one-time codes, whose version stays 1, so going back still starts; a token whose line was never used
lets no one in on the release before, as on this one.

## 0.3.0

Exported 2026-11-20.

**What you will see:**

- **A client can be read-only on a machine other clients change** (ADR-0031). A machine added at
  standard or full now gets two accounts of nervus': the read-write one, `nervusagent`, at the
  level you chose, and a read-only one, `nervusagent-readonly`, which the machine's kernel keeps
  read-only, as a read-only machine's account is. At read-only, the read-only account alone. The
  Machines page fills in both names and lets you give others, asking first, since an account that
  is there already keeps nothing of its own SSH keys. Where the read-only account's sandbox cannot
  start, a machine at standard or full is added read-write alone, saying why.
- **Issuing a token asks, for each machine with both accounts, whether the token is on it, and if
  so read-only or read-write**, nothing chosen for you. nervus chooses the account from that; the
  client has no say, and the machine refuses what the account may not do. A read-only client may
  `exec`, `exec_bg`, `job`, `get` and `export`; `put` and uploads are refused there, and, where it is
  read-only on the Proxmox host, the `proxmox` tool and a VM by its id. Each refusal is in the audit
  log with its reason.
- **`hosts` gives the level a client has on each machine**: `read-only`, the machine's own, or
  `read-write` for a machine described by hand. The clients page shows where each token is
  read-only, the Machines page each machine's accounts, and the audit page the level each call ran
  at. The machine's own log names the account: `Accepted publickey for nervusagent-readonly`.
- **A machine described by hand can be given a read-only account** from the Machines page, by two
  lines run on it as root; nothing else there changes.
- **An add that nervus refuses, or that stops part way, leaves the machine as it was** (ADR-0031
  question 12): every account's SSH keys and sudo file, nervus' read-only shell and its copy of
  bubblewrap are put back, and the accounts it made are deleted. So a failed attempt to change a
  machine's level leaves nervus the access it had. The packages it installed stay.
- **Removing a machine deletes only the accounts nervus made there** (questions 9 and 13), those of
  names the machine had before included. An account that was there before nervus keeps itself, its
  home and its own keys, and loses only nervus' line and sudo file; so does `agent` on a machine
  added before this release.
- **The names the page gives are never root or one of the machine's system accounts**: none below
  `UID_MIN`, nor above `UID_MAX` up to 65535, `nobody` among them.
- **`~/.nervus` is made its account's alone** wherever nervus uses it; before, `mkdir -p` left it as
  the account's umask made it, `775` on some machines.
- `nervus-ctl status` and `lock --kill-work` list and stop jobs under a machine's read-only account
  too, as `<machine> (<account>)`.

**What each client must do:** nothing. A token issued before keeps reaching what it reached, as
before; a token read-only somewhere is a new token, issued in the web UI.

**What the upgrade does:** `sudo ./install.sh --upgrade`, from this release's copy on nervus'
machine, as `docs/install.md`, "Upgrading", says. Three tables are added to nervus' database, whose
version stays 1, so going back still starts: a release before this one refuses a token read-only
anywhere as unknown, rather than read it as read-write everywhere. Machines added before keep their
one account, `agent`, until you add them again; a read-only assignment there is refused until then.

## 0.2.2

Exported 2026-11-19.

**What you will see:**

- `nervus-ctl status` lists, and `nervus-ctl lock --kill-work` stops, the jobs on every machine
  nervus reaches. Before, they looked only at the machines in `hosts.yaml`, so a job on a machine
  added from the web UI, or in a VM used by its id, was neither listed nor stopped by the off
  switch. A VM is shown as `vmid 104`; a machine that does not answer within ten seconds is named
  as not read (ADR-0003).
- The README's three diagrams leave room at their right for GitHub's own zoom and pan buttons,
  which covered part of each on a desktop screen. On a narrow one they may still sit over the
  diagram, which those buttons then move.

**What each client must do:** nothing.

**What the upgrade does:** `sudo ./install.sh --upgrade`, from this release's copy on nervus'
machine, as `docs/install.md`, "Upgrading", says.

## 0.2.1

Exported 2026-11-16.

**What you will see:**

- The README says how nervus works, with three diagrams: where everything sits, one call from
  start to finish, and the steps of getting started.
- An install on a machine with no Python: the installer asks first whether it may install Python,
  then shows its plan as on any machine. Before, it told such a machine that its address was not
  an IP address (ADR-0023).
- The libraries nervus runs on are the ones this release was tested with. `requirements.lock`
  names every one at an exact version, with a fingerprint of each file, and the installer checks
  each file it fetches against it; a file that differs stops the install (ADR-0029).
- The backup made before an upgrade is kept until the next upgrade, whatever the daily keeping
  removes meanwhile. The upgrade's last line gives the name it is kept under, to check it by, and the
  Backups page and `nervus-ctl status` show which it is (ADR-0029, ADR-0027).
- Adding a machine by an admin login works on a machine that has no `curl`: nervus installs it,
  and says so among its steps. Before, it said the machine could not reach nervus (ADR-0026).
- More in the audit log: every form the web UI refuses, with what was asked and why; and an
  upgrade, or going back, that ends with nervus down (ADR-0012, ADR-0029).
- The audit page's Host column and filter find a call made to a VM by its id, as `vmid 104`, and
  with it a machine's enrollment and what you did to that machine in the web UI (ADR-0013).
- Going back after an upgrade that did not come up checks nervus on the ports of the release it
  returns to, so a release that moved nervus' ports cannot have a good one called down (ADR-0029).
- With a Proxmox host: `tools/proxmox-template` gives the VMs cloned from its template the host's
  own processor model, on which newer programs run; and the `proxmox` tool tells every client what
  a clone takes from its template (ADR-0017).

**What each client must do:** nothing in its configuration. A session that was open across the
upgrade works as before; restart it to be shown the `proxmox` tool's new description.

**What the upgrade does:** `sudo ./install.sh --upgrade`, from this release's copy on nervus'
machine, as `docs/install.md`, "Upgrading", says. It builds this release with its libraries from
`requirements.lock`, which needs the package index, as an install does; keeps the backup it makes
until the next upgrade; and leaves your address, keys, tokens and data as they are. A VM template
built by an earlier release keeps the processor model it was built with: on the Proxmox host, as
root, `qm set <its id> --cpu host` gives its later clones the host's own.

## 0.2.0

Exported 2026-11-15.

**What you will see:**

- Uploads: a file sent from a client's own computer into a machine or a VM, checked by SHA-256
  (ADR-0020).
- HTTPS that Claude Code and Codex trust: each client machine saves nervus' root once, with
  `tools/nervus-trust`, after comparing one fingerprint (ADR-0021).
- VMs used by their id in any tool, enrolled by nervus on the first call (ADR-0022).
- The installer, `install.sh`, which installs nervus with one command on its machine (ADR-0023).
- Machines added from the web UI, by an admin login given once (ADR-0026) or two lines run on the
  machine (ADR-0024), at the level you choose: read-only, standard or full.
- First-run setup: before anything else, the web UI asks where nervus runs, its tier, and shows it
  at the top of every page, with a warning when nervus listens on an address that looks public
  (ADR-0015).
- A short-lived certificate for each call, so each machine's own log names the client behind every
  login (ADR-0025).
- A backup of nervus once a day that only you can open, with the recovery key the installer prints
  once; restored with one command (ADR-0027).
- The release number, in `nervus-ctl status` and the web UI (ADR-0029).
- Upgrading from this release on, with one command from a newer copy, which goes back by itself if
  the new release does not come up: `docs/install.md`, "Upgrading" (ADR-0029).

**What each client must do:** 0.2.0 is installed afresh, so connect each client anew, from
`docs/clients.md`: a new token from the web UI, and nervus' root saved once on each client
machine.

**What the upgrade does:** 0.1.0 had no installer, so there is nothing to upgrade from: install
0.2.0 afresh, from `docs/install.md`.

## 0.1.0

Exported 2026-10-17.

**What you will see:** the tools `hosts`, `exec`, `exec_bg`, `job`, `put`, `get`, `export` and
`proxmox`; the web UI with sign-in; the off switch; client tokens issued from the UI; downloads
(ADR-0016); and VMs made from a template on Proxmox (ADR-0017).

**What each client must do:** connect from `docs/clients.md`, over plain HTTP on a network you
control, since most clients did not yet trust nervus' own certificate.

**What the upgrade does:** nothing: it was the first release, installed by hand from
`docs/install.md`.
