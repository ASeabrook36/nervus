# ADR-0034: nervus as a container image, beside the release download

**Status:** Proposed 2026-11-28. **Decided by the operator on 2026-11-28**, in a Claude Code session.
Questions 1 to 4 were first put without saying what other projects do. The operator asked for that
before deciding ("I'd rather get up to speed with what the standards are around this sort of thing
than defer doing that work if it's not a huge amount more effort"; "I don't know what best practice
is"), and each was put again with it, as written below. Question 1 as first put overstated the
registry's cost: it said the image would be pushed with a GitHub credential of the operator's, and
the usual way needs none. The answers: **question 1, b**, GitHub's registry, as the operator first
leaned; **questions 2 to 4 as recommended**; **question 5**, put again with what Docker users do, its
recommendation changed from the draft's upgrade script to Docker's own commands made safe, and decided
so; **question 6 as recommended**; **question 7, c**, all three trials before the release, not as
recommended; **question 9**, raised by question 7's answer, as recommended. **Every question is
answered.** The record stays Proposed until its verification is observed. **Built 2026-11-29**
(procedure 074) and tried on a throwaway VM with images built from the tree; what the build chose
within these decisions is under "As built", below, for the operator's word.
**Date:** 2026-11-28
**Asked for by:** ADR-0005 decision 1 (2026-09-12), "packaged as a container image with a compose
file"; confirmed by the operator on 2026-11-15 as the third of the three projects before nervus is
published more widely; kept "for now … beside the release download" (ADR-0032 question 9,
2026-11-24); next in the order once ADR-0033 was done (its question 9). On 2026-11-28 the operator
asked whether a session had everything it needed to build it on its own. It had the machines and
the tools but not the design, which three records leave to the image itself. These questions are
that design.
**Builds on:** ADR-0005 decision 1 and verification 2 and 5; ADR-0015 question C (the public-address
check) and G; ADR-0023 (the tiers, and the image's row: "1 or 3, by where it runs", no service
manager inside); ADR-0024 question 6 (nervus' own machine, known by its machine id); ADR-0027
(backups: question 3, where; 4, how often; 5, restore; 6, what nervus refuses at start); ADR-0028
(nervus' own log); ADR-0029 (upgrades, and its "Not chosen": "that image would bring an upgrade of its
own"); ADR-0032 (question 1, the release download; 2, its one line; 3, the address asked; 8 and 12, a
Mac's and a Windows computer's "try it on this computer" waiting for the image; 9, beside the
download; 11, the Windows laptop's trial).
**Amends, once Accepted, each to be marked there:** ADR-0005 verification 5 (question 8); ADR-0023
question 2 a, which left the image out of the preview; ADR-0027 question 3 a, for the image only:
its backups go to a folder on the machine, not nervus' state folder (question 4).
**Evidence:** read from the records and the code in this session (`install.sh`, `deploy/`,
`src/nervus/ctl.py`, `__main__.py`, `host_enrollment.py`, `backup.py`, `database.py`,
`tools/release-archive`), read-only; nothing is tried yet. The repository has no Dockerfile or
compose file. What other projects do was taken from their documentation by search, the same day:
Immich's backups, Synapse's `generate` step, Docker's documentation on published ports and firewalls,
GitHub's on publishing images from its build machines, and advisories on MCP servers reached through
a browser. Verification below says what a trial must show.
**Written to the policy of ADR-0019:** this record names no system.

## Context

### What the installer does that a container has to do another way

`install.sh` installs nervus onto a Linux machine with systemd and does everything that machine
needs (its header; ADR-0023, ADR-0027, ADR-0029, ADR-0032). A container has no service manager, sees
only Docker's private network, and is replaced whole at an upgrade, so most of it changes:

| what the installer does | why it does not carry over | question |
|---|---|---|
| asks which of the machine's addresses and names clients use, and puts them in nervus' certificate | inside a container nervus sees only Docker's private network | 2 |
| makes nervus' keys and the recovery key, and prints the recovery key's private half once, at the terminal | a container's first start prints into Docker's log, which keeps it | 2 |
| nervus listens on the machine's addresses, and warns at start and on every page if one is public (ADR-0015 C) | Docker opens the ports; nervus sees only private addresses, so it never warns | 3 |
| a systemd timer makes the daily backup, into nervus' state folder | no timer inside; the state folder is a Docker volume, which one command removes | 4 |
| `--upgrade` builds beside, backs up, switches, judges nervus up, and goes back by itself if not (ADR-0029) | the container is replaced whole; nothing outside it judges or goes back | 5 |
| installs on Debian or Ubuntu, Intel/AMD or ARM, with `apt-get` | Docker runs on more: Mac, Windows, Podman, any chip its images come in | 6 |
| refuses full access to the machine nervus runs on, by comparing machine ids (ADR-0024 question 6) | the container's own id is not the machine's | settled already |
| systemd's limits on the service (no new privileges, the system read-only, and the rest) | Docker's own limits do that work | settled already |
| `nervus-ctl`, as root on nervus' machine, reading nervus' settings from the systemd unit | run through Docker; there is no unit | settled already |

### Three hazards of Docker itself

- **`docker compose down -v`**, a common tidying command, deletes the compose file's volumes: with
  nervus that is its keys, its database, its audit log and any backup kept beside them, in one flag.
- **Docker opens a published port on every address of the machine** unless told one, and on Linux
  its rules come before the machine's own firewall, so a firewall rule closing the port does not.
- **Compose names its storage after the folder it is run from** unless the compose file names it.
  Every release unpacks into a folder named for itself (ADR-0032 question 2), so without a fixed name
  a new release would find empty storage and start as a new nervus.

Who can run `docker` on a machine is root there (Docker's own documentation; ADR-0031's evidence),
so Docker does not change ADR-0023's tiers: on a separate computer it is tier 1, in Docker Desktop on
the everyday computer tier 3.

## Questions

### 1. Where a person gets the image

**Story, as put again.** Almost every self-hosted project publishes its image to GitHub's or Docker's
registry, and people paste a compose file that names it. The usual way is that GitHub's own build
machines make the image, for both kinds of chip, each time a release is published, using a
short-lived token GitHub gives that one run, so no credential of the operator's is involved. What it
adds: one build file in the public repository, which has none today; a one-time setting on GitHub's
page to make the image public; and trusting GitHub's machines to build it from the release.

- a. Built on the person's machine from the release download, which carries the image's recipe (a
  Dockerfile) and the compose file. Nothing new is published; a minute or two the first time; less
  usual for Docker users.
- **b. Pulled from GitHub's registry, built by GitHub at each release for both chips.** The release
  download stays, and the image is made from the same tree.
- c. Both, from the first release.

*As first put*, the question said b needed a GitHub credential of the operator's that can write to
the registry, kept on the Mac, and recommended a. That was the cost of pushing by hand, not of the
usual way. **Decided 2026-11-28: b** ("GitHub's registry"), the operator having first leaned that way
"because it seems like it's more the standard".

What the image's tag proves is what the archive's hash proves (ADR-0032 question 1): it is the one
the release names. Someone who controls the repository's account could change either.

### 2. The first start: nervus' address, its keys, and the recovery key

**Story.** A person runs `docker compose up`. nervus starts, makes its keys and the recovery key
every backup is locked to, and prints the recovery key once, as the installer does, but into Docker's
log, which keeps it as long as the container exists and shows it to anyone who can run `docker`. And
seeing only Docker's private network, nervus cannot offer the machine's addresses as the installer
does, so its certificate names an address no client uses. Both are problems.

**What others do.** Settings such as a server's address almost always live in a small `.env` file
beside the compose file (Immich, Authentik). Keys are commonly made by a one-time run before the
first start: Synapse, the Matrix chat server, has a `generate` step that makes its settings and
signing key; Mastodon has an interactive setup run in the terminal. Showing a first secret in the
container's log, as Jenkins does, is the well-known weak spot.

- **a. A one-time setup run, in a terminal, as part of the release page's one line, before nervus
  first starts.** It asks which address and names clients and machines will use, from what the line
  tells it of the machine, as the installer asks when not told (ADR-0032 question 3); writes them
  into the `.env` file the compose file reads, so no one edits it by hand; makes nervus' keys; shows
  the recovery key at that terminal only, from a container removed when it ends, so nothing keeps
  the output; and prints the root's fingerprint and a sign-in link. Then nervus starts. Started
  before setup, nervus refuses, saying to run it.
- b. The person writes the address into `.env` themselves; nervus makes everything at its first start
  and shows the recovery key once on its first web page.
- c. Keys at the first start, from an address in a settings file; the recovery key made later by a
  command, with no backup until then.

*Recommended: a.* It is the installer's own order in Docker's terms, and a line that must be edited
before it is pasted is the step people get wrong (ADR-0032 question 3). The same file sets the open
ports (question 3) and carries through upgrades. **Decided 2026-11-28: a** ("One-time setup run").
It changes ADR-0005 verification 5's first half (question 8).

### 3. Which of the machine's addresses Docker opens

**Story.** A friend runs the image on a rented server with a public address. Docker opens nervus'
two ports on every address the server has, the public one included, and the server's firewall does
not close them. nervus, seeing only Docker's private network, shows no public-address banner. That is
a problem: nervus is on the internet and says nothing, which ADR-0015 exists to prevent.

**What others do.** Most compose files open their ports on every address, Docker's default, and
Docker's own documentation says those ports get past the machine's firewall (`ufw`). Security guides
say to open a port only on 127.0.0.1, the machine itself, or on one chosen address. MCP's guidance
for local servers says the same, to listen on the machine's own address and not every one, because a
web page can otherwise trick a browser into reaching the server (DNS rebinding; each official MCP
library has had an advisory for it). nervus holds the keys to every machine it reaches.

- **a. nervus' ports are opened only on the address chosen at setup, and nervus checks that address
  as ADR-0015 checks the addresses it listens on:** a public one gets the banner on every page and
  the warning at every start, and a declared range quiets it as today. "Try it on this computer" opens
  them on this computer's own loopback address.
- b. Docker's default, every address; nervus' pages say that from inside a container it cannot tell
  whether it is reachable from the internet, and the docs say how to limit the ports.

*Recommended: a*, the hardened practice. The cost: if the machine's address changes, nervus is
unreachable until setup is run again, but its certificate names the old address, so clients would
refuse it anyway. **Decided 2026-11-28: a** ("Only the setup address").

### 4. Backups

**Story.** A friend tidies Docker with `docker compose down -v`. It deletes the storage holding
nervus' keys and database, and if the backups are kept there too, every backup with them. Separately,
nothing in a container plays the systemd timer that makes today's daily backup, so none is made. Both
are problems.

**What others do.** Many self-hosted apps leave backups to the person. The ones that build them in
write them to a folder on the machine: Immich makes a database backup every day at 2:00 into a
backups folder on the host and keeps 14; Nextcloud's all-in-one image backs up to a host folder the
person chooses. A small second container that runs a backup on a schedule is the usual way to add
one. A folder on the machine, unlike Docker's own storage, is untouched by `docker compose down -v`.

- **a. Backups go to a folder on the machine, outside Docker's storage, where the person can see and
  copy them; a second small container from the same image makes the daily one**, kept as ADR-0027
  question 4 keeps them. A backup by hand, and the one before an upgrade, as today, run through
  Docker. nervus' own storage stays a named Docker volume. Setup prints where the folder is.
- b. Backups in nervus' own volume, as the installer keeps them, with the daily one made by nervus'
  own process: new code in the service, and lost with the data by `down -v`.
- c. Backups only when asked, or on the person's own schedule.

*Recommended: a.* No new code in the service, and ADR-0027 question 3 a's rule holds: getting a copy
off the machine is the person's, and a folder they can see makes that easy. The docs say, as they do
for tiers 2 and 3, that a backup on the same computer does not survive that computer. **Decided
2026-11-28: a** ("Host folder + helper").

### 5. Upgrades, and going back

**Story.** A friend upgrades, and the new release does not come up: Docker starts it again and again,
and nervus is down. Today `install.sh --upgrade` notices within a minute and puts the release before
back by itself (ADR-0029 question 7).

**What others do.** In Docker the standard upgrade is two commands, `docker compose pull` then
`docker compose up -d`, and going back means naming the previous version. No common compose setup
goes back by itself, and Docker users run those two commands whatever a project ships.

- **a. Docker's own commands, made safe by three things that hold however the person upgrades:**
  Docker judges nervus up as ADR-0029 question 7 judges it (its health check), so the upgrade says at
  once when nervus is not; nervus makes a backup by itself when it starts on a release other than the
  one that last ran, before anything else uses its database, kept as the backup before an upgrade is
  kept (ADR-0027 question 4, as amended); and the release page gives the line that goes back.
- b. A nervus upgrade command, a small script in the release, that does the installer's steps around
  Docker and goes back by itself if nervus is not up. It keeps the installer's promise, but only for
  people who use it in place of Docker's own commands.

*As first drafted*, this question recommended b, the installer's promise kept by a script. Put again
with what Docker users do, it recommended a: a script that most of them would not run protects no
one, and the three safety nets hold for every way of upgrading. Going back once the database's
version has moved on would need a restore; that has not yet arisen, since the database is still at
version 1, as first made (`src/nervus/database.py`). **Decided 2026-11-28: a** ("Docker's way, made
safe").

### 6. Which machines the image is for

**Story.** One friend has a Raspberry Pi, one a Mac with Docker Desktop, one runs Podman, Docker's
main alternative, and one has a Proxmox host. Each asks whether the image is for them.

**What others do.** Projects usually publish for both 64-bit chip families (Intel/AMD, and ARM, which
covers a Raspberry Pi 4 or 5 and Apple Silicon Macs), support Docker Desktop on Mac and Windows, and
call Podman community-supported.

- **a. Linux with Docker on Intel/AMD and 64-bit ARM; and Docker Desktop on a Mac or Windows
  computer, as "try it on this computer", tier 3** (ADR-0032 questions 8 and 12). Podman is said to
  be untried. A Proxmox host's VMs stay the installer's: the image does not create VMs.
- b. Linux with Docker on Intel/AMD only; a Mac, Windows and ARM later.

*Recommended: a.* Docker Desktop is what ADR-0032 questions 8 and 12 waited for. A nervus that creates
VMs needs the Proxmox host's root scripts and settings, which the installer's `--proxmox` handles.
**Decided 2026-11-28: a** ("Both chips + Desktop").

### 7. Which trials the release waits for

**Story.** The image works on the one machine it was tried on, and fails on the first friend's,
because that friend's machine is the other kind of chip, or Docker Desktop. GitHub's build can check
that the image starts on each chip; a trial from nothing shows much more. Some trials need the
operator present.

- a. Two before the release: a throwaway Linux VM, from nothing, for ADR-0005 verification 2 and 5,
  timed, run by the session alone; and the operator's Mac in Docker Desktop, the ARM chip and tier 3.
  Windows at the visit ADR-0032's Windows laptop trial already owes, after the release.
- b. The VM alone.
- **c. The VM, the operator's Mac and a Windows computer, all before the release.**

*Recommended: a*, so that the release would not wait on the Windows computer. **Decided 2026-11-28:
c** ("VM, Mac and Windows"). The Windows trial can be the same visit as ADR-0032's Windows laptop
trial. Whether later releases' trials take all three is not decided here.

### 8. ADR-0005's verification, and when it is Accepted

**Story.** ADR-0005 has waited on the image since 2026-09-12. Its item 5 says nervus "started with an
empty volume while hosts are enrolled refuses to start". In the image, the list of enrolled machines
lives in that volume: an empty volume is a nervus that has never run, and nothing can tell otherwise.
As written, the item can never be observed, and the record can never be Accepted.

- **a. Reworded: setup on an empty volume makes nervus' keys, and nervus started before setup
  refuses; started on its database without its keys, it refuses, naming what is missing** (ADR-0027
  question 6's check, which built what the item was after, seen in the image). ADR-0005 is Accepted
  at the operator's word once items 2 and 5 are seen with the image.
- b. Kept as written, with the audit log in storage of its own, so an empty data volume beside a log
  that shows nervus has run refuses to start (ADR-0027 question 6's third case).

*Recommended: a.* It asks the image to show the refusals nervus already makes, and asks nothing new of
the storage. **Decided 2026-11-28: a** ("Reword to what's built").

### 9. How the trials get the image before the release

*Raised by question 7's answer, and put the same day.*

**Story.** The Windows computer needs to download the image to try it, and with a registry the image
is made only when a release is published, so before the release there is nothing to download. The
session can build it itself on the VM and on the operator's Mac, but not on Windows.

- **a. A release candidate:** exported as usual, but published on GitHub marked as a pre-release, so
  GitHub's build makes its image for both chips; tried on the VM, the Mac and Windows; then the
  release proper. It tries exactly what people will download. The cost: a public pre-release friends
  could see, clearly marked.
- b. Built from the tree on the VM and the Mac by the session; for Windows, a file the operator loads;
  GitHub's own image checked from outside after the release.

*Recommended: a.* **Decided 2026-11-28: a** ("A release candidate").

## Settled already

What earlier records decided, kept true in the image; nothing here is new, and each is in the
verification:

- **nervus' own machine:** the compose file gives nervus the machine's id, read-only, so ADR-0024
  question 6 a's refusal of full access to the machine nervus runs on holds. Without it, nervus would
  find no id and refuse full access to every machine (`own_machine_id`, which reads
  `/etc/machine-id`), or find one the image brought and allow full access to its own machine.
- **Restoring a backup:** setup takes a backup in place of making keys, as `install.sh --restore`
  does, with nervus stopped meanwhile (ADR-0027 question 5).
- **The service's limits:** nervus does not run as root inside the container; the image's files are
  read-only; every Linux capability is dropped and no new privileges can be gained; only nervus'
  storage, its backups folder and a scratch folder are writable. nervus is never given Docker's
  socket.
- **`nervus-ctl`** is run through Docker, `docker compose exec nervus nervus-ctl …`. Whoever can run
  `docker` there is root on the machine, ADR-0003's operator. It reads nervus' settings from the
  systemd unit and its drop-ins (`ctl.py`, `--unit`), and refuses settings given as environment
  variables; the image carries a file of the unit's shape for it to read.
- **nervus' own log** is Docker's log, under ADR-0028's rule as it stands; question 2 keeps the
  recovery key and the sign-in link out of it.
- **The storage's name** is fixed in the compose file, so every release finds the same storage.
- **The tiers** are declared at first-run setup as today (ADR-0015).
- **The first installation** stays on the installer; the image is not deployed to it.

## Not chosen

- **Building the image on the person's machine** (question 1 a): less usual, and slower the first
  time; the registry was the operator's choice once its cost was put right.
- **The recovery key on a web page, or made later** (question 2 b, c).
- **Every address of the machine** (question 3 b): the common default, and the one that puts nervus
  on the internet unannounced.
- **Backups beside nervus' data** (question 4 b), or none made by nervus (4 c).
- **An upgrade script that goes back by itself** (question 5 b): it would protect only those who ran it.
- **Intel/AMD only** (question 6 b).
- **Fewer trials before the release** (question 7 a, b).
- **ADR-0005 item 5 kept, with the audit log stored apart** (question 8 b).
- **Trial images built on each machine** (question 9 b).

## Not settled here

- A second registry, such as Docker's own.
- Signing the image, or proof of how it was built: as for the release download, not settled
  (ADR-0032 question 1).
- Upgrades by themselves, such as an automatic image updater: ADR-0029's "Not chosen" stands.
- Going back once a release has moved the database's version on: the release that first moves it
  settles that, for the installer and the image alike.
- Podman's own differences, until a friend tries it; 32-bit ARM.
- Whether later releases' trials take all three machines (question 7).
- Kubernetes, and other ways of running containers.

## Consequences

1. **For a friend who runs Docker:** the release page gains a second line beside the installer's:
   download the release, check it, unpack it, run setup once in the terminal, start. Two ways onto the
   same release. Upgrading is Docker's own two commands; going back, one line on the release page.
2. **For a Mac or Windows computer:** "try it on this computer" opens, in Docker Desktop, at tier 3
   (ADR-0032 questions 8 and 12).
3. **For the operator, at each release:** GitHub's build makes the image when the release is
   published, for both chips; the first time, one setting on GitHub's page makes it public. This
   release goes out first as a candidate, tried on the VM, the Mac and a Windows computer.
4. **For nervus' code:** a setup run; a refusal to start before setup; the public-address check reading
   the address chosen at setup; a backup at start on a new release; and the image's own files: the
   recipe, the compose file, the unit-shaped settings file, the health check, and the public
   repository's first build file for GitHub.
5. **Trust:** the image is built by GitHub's machines from the release's tree. Someone who controls the
   repository's account could change the image as they could change the archive.
6. **Records:** ADR-0005 verification 5 reworded; ADR-0023 question 2 a's exclusion of the image ends,
   and `docs/install.md`'s "no container image yet" goes; ADR-0027 question 3 a's folder differs for
   the image. Each marked there once this record is Accepted.

## Order of work

1. This record, decided.
2. The image's recipe: a pinned Debian-based Python image, the release's libraries by their hashes,
   `age` and `ssh-keygen`; nervus' own account; the unit-shaped settings file; the health check that
   judges nervus up as ADR-0029 question 7 does.
3. Setup: the address and names asked, `.env` written, the keys made, the recovery key shown at the
   terminal only, the fingerprint and a sign-in link printed; a backup restored in place of new keys;
   refused on storage already set up.
4. nervus' start in the image: refusing before setup; the public-address check on the setup address; a
   backup when the release has changed.
5. The compose file: its fixed name; the image by release; the ports on the setup address alone; the
   machine id, read-only; the backups folder; the daily backup's helper; the limits; no Docker socket.
6. Tests for each, each first seen to fail; and tests of the compose file's shape (ports, socket,
   limits) that run without Docker.
7. GitHub's build file for the public repository: both chips, on a release or pre-release published,
   its steps pinned by commit; checked by the export's own checks.
8. The docs: `docs/install.md`'s Docker way; the release page's Docker lines, made by
   `tools/release-archive`.
9. A first trial on a throwaway Linux VM with images built from the tree, by the session alone, to find
   faults before anything is published.
10. An independent review; landed in `main`.
11. The release candidate, by procedure: exported, pushed by the operator, published as a pre-release;
    the VM's trial, timed (ADR-0005 items 2 and 5); the operator's Mac in Docker Desktop; a Windows
    computer in Docker Desktop.
12. The release proper, by procedure; then this record and ADR-0005 Accepted at the operator's word.

## Verification

1. **On a Linux machine that has never seen nervus**, from the release candidate's page: the line, the
   setup run, first-run setup, one host enrolled read-only, and a command run from Claude Code, end to
   end and timed, with no file edited by hand (ADR-0005 item 2).
2. **Setup on empty storage makes nervus' keys; nervus started before setup refuses**, saying to run
   it; **started on its database without its keys, it refuses**, naming what is missing (ADR-0005
   item 5, as question 8 rewords it).
3. **The recovery key is shown at setup's terminal and nowhere else:** not in Docker's log for either
   container, nor in any file but the public half nervus keeps.
4. **nervus' ports answer on the setup address and nowhere else** on the machine, seen from another
   machine; a public address chosen at setup brings the banner and the warning (in tests).
5. **`docker compose down -v` leaves every backup in its folder**; the helper makes the daily backup,
   kept as ADR-0027 question 4 keeps them; and a backup from that folder, restored by setup on a fresh
   machine, brings nervus back as ADR-0027 proves a restore.
6. **An upgrade by `docker compose pull` and `up -d`** makes a backup at the new release's start; a
   release made not to come up is reported by the health check; the release page's line goes back.
7. **Full access to the machine nervus runs on is refused**, with the reason; read-only there is
   allowed (ADR-0024 question 6).
8. **Inside the container** nervus is not root, cannot write the image's files, holds no capability,
   and has no Docker socket.
9. **The candidate's image from GitHub's registry runs** on the Linux VM (Intel/AMD), on the operator's
   Mac in Docker Desktop (ARM, tier 3), and on a Windows computer in Docker Desktop, each before the
   release.

## As built (2026-11-29), and the operator's word

Built by procedure 074. These are the choices the build made within the decisions above, each named
here because a later reader could not tell it from the questions alone. **The operator's word, 2026-11-29:**
items 1 to 4, 6 to 9, 11 and 12 stand as built ("As built"); item 5 changed to keep the backup as the
installer does ("Keep it, as the installer"); item 10 checked by the release page's Linux lines ("Refuse
older Docker"). Each was put with a recommendation, and each answer was the one recommended. Items 5 and 10
read as changed; procedure 075 builds the changes.

1. **nervus' storage is made outside Compose** (`docker volume create nervus-data`, one command more in
   the line, and `external` in the compose file), so that `docker compose down -v`, the first of the
   three hazards, cannot remove it either, as it cannot the backups (question 4: "nervus' own storage
   stays a named Docker volume"). Only `docker volume rm` removes it.
2. **Setup takes one address**, since Docker opens nervus' ports on one (question 3), and as many names
   as clients use. It leaves out of the machine's addresses those of Docker's own interfaces, which no
   client reaches nervus at.
3. **`setup --new-address`** is question 3's "setup run again" for a machine whose address changed: the
   address added to nervus' certificate from the same issuer, the ports and sign-in links moved, nothing
   else changed. Setup is otherwise refused on storage set up.
4. **In Docker Desktop nervus gives no machine full access.** A Mac or a Windows computer has no machine
   id for the compose file to give it, and ADR-0024 question 6's rule where none can be read is to refuse
   full access everywhere; read-only works. `.env` mounts an empty file in its place there.
5. **A release change without its backup does not start**, saying why and how to go back, as an upgrade
   by the installer does not begin without one (ADR-0029). The backup kept for a release is the one made
   before it first ran, kept when it starts again. **A backup kept for another release stays until nervus
   is seen up on an upgrade**, its health check passing on a release of a higher number or the same
   one; then those go, and the upgrade is recorded as up, as the installer removes them once the new
   release is up: at the next look of the container that makes the daily backups, five minutes after
   it starts and hourly after, since a health check that did more could outlast Docker's time for it. Going back removes none. So after a release that failed, a going back, and another
   release that fails too, the backup made before the first failure remains, the one a restore needs if
   that release harmed nervus' records. Built, a change to a third release removed it as that release
   started, before it was seen up; raised by the build's second review, and changed at the operator's
   word.
6. **The release candidate is the release's own tag**, `v<number>`, published as a pre-release; the
   release proper is the same release with "pre-release" unticked, so the image tried is the one
   published. A candidate that fails its trials is deleted and published again, which builds again and
   replaces the image of that number.
7. **The image's registry path is not written in the tree**, as the release download's address is not:
   the release page's line writes it into `.env`, from the same remote `tools/release-archive` reads.
8. **The line keeps nervus in `~/nervus`** (`$HOME\nervus` on Windows), with `compose.yaml`, `.env` and
   the backups, from one release to the next, taking the release's `compose.yaml` alone out of the
   checked archive; the compose file names its release's image by default, and `NERVUS_VERSION` names
   another, which is how the release before is run again.
9. **nervus-ctl while nervus does not start** runs in a `ctl` service whose output Docker does not log, as
   setup's is not: it can print the recovery key or a sign-in link. While nervus runs, `docker compose exec`.
10. **Docker Engine 28 or later, checked.** Before it, other machines on the network could route to a
    container's own address, past ports opened on one address alone (Docker's Engine 28 notes). The
    release page's Linux lines, install and upgrade, ask Docker its version before anything is
    downloaded or written, and stop below 28, saying how to get Docker's own packages; where Docker does
    not answer, they stop with what it said. Docker Desktop's lines are not checked: its containers are
    in a virtual machine of its own, on that computer alone (tier 3), which the hole is not in. Built,
    the guide and the compose file said it and nothing checked; changed at the operator's word.
11. **nervus' log is kept in Docker's rotating store**, five files of 10 MB: the health check answers
    twice a minute.
12. **GitHub's build names by digest** the two images its borrowed steps run, the ARM emulator and the
    builder, as well as each step by its commit.
