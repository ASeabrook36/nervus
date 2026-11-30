# ADR-0035: Choosing nervus' ports, when one is taken

**Status:** Proposed 2026-11-29. **Decided by the operator on 2026-11-29**, in a Claude Code session,
the same day the question arose. Question 1 was first put as three ways to meet a taken port; the
operator asked first whether it was most likely on a person's own computer, and, told, chose the way not
recommended: people choose. Questions 2 to 6 were then put, each answered as recommended but question 4,
answered "the installer too". **Every question is answered.** The record stays Proposed until its
verification is observed. **Built 2026-11-29**, the order of work's steps 2 to 4, and tried by tests;
what the build chose within these decisions is under "As built", below. **The operator's word on it,
2026-11-29:** items 1 to 9 and 12 stand as built ("As built"); item 10 changed, a restore starting from
the backup's ports ("The backup's ports"); item 11 changed, `setup --new-address` checking the ports on
the new address ("Check them too"). Both changes were built the same day, with the fixes of an
independent review of the build; how item 10 reads the backup before its plan, put to the operator
after a second review, stands as built ("As built").
**Date:** 2026-11-29
**Raised by:** the release candidate's trial of 0.6.0 (procedure 077). On a computer it was tried on in
Docker Desktop, another program the person runs every day held port 8000, nervus' client port. The
page's line ran setup, which made nervus' keys and showed the recovery key; then Docker refused to
open the port, in its own words ("ports are not available … address already in use"), and nervus never
started. Nothing in nervus' words said which port, or what to do, and nothing let nervus use another.
**Builds on:** ADR-0012 decision 1 (the web UI on a port of its own, beside MCP's); ADR-0032 questions 2
and 3 (the release's one line, and the address it asks for); ADR-0034 questions 2 and 3 (the image's
setup, and the one address Docker opens nervus' ports on), and its setup's `--new-address`; ADR-0029
(the installer's upgrades, which keep what the installation chose); ADR-0027 question 5 (a restore).
**Amends, once Accepted, each to be marked there:** ADR-0034 question 3, whose two ports were fixed;
the installer's two fixed ports (`install.sh`, ADR-0032 question 3's install).
**Evidence:** procedure 077's trial; read from the code in this session (`compose.yaml`,
`deploy/nervus.service`, `deploy/container/nervus.service`, `install.sh`, `src/nervus/container_setup.py`,
`container.py`, `__main__.py`, `laptop.py`, `host_enrollment.py`, `ui.py`): nervus listens on the ports its
command line names, 8000 for clients and 8443 for the web UI, and writes the client port into every line
it gives (a machine's, a laptop's) and the web UI's into every sign-in link. In Docker Desktop, a program
in a container reaches the computer's own ports at `host.docker.internal`; tried in procedure 077, it
found the taken port and the free one.

## Context

nervus has two ports, one for its clients and machines (8000) and one for its web UI (8443). Neither
can be changed by the person: the image's compose file opens those two, and the installer's settings
name them. Where another program holds either, nervus cannot start, and the person learns it only from
Docker's or systemd's words, after setup has made everything.

How often: most on a person's own computer, in Docker Desktop, where 8000 is the default of many
programs people run while they work; sometimes on a home Docker server, where a manager of containers
may hold 8000 in its standard install; rarely on a machine or VM of nervus' own, the installer's.

A client reaches nervus at an address that carries the port, and every line nervus gives carries it:
a port is part of nervus' address as its IP address or name is.

## Questions

### 1. What nervus does about a taken port

**Story.** A friend pastes the Mac line on a laptop that already runs another program on port 8000.
Setup makes nervus' keys and shows the recovery key; then the line stops with Docker's own "address
already in use", and nervus never starts. Nothing says which port, or what to do.

- a. Check first, stop clearly: setup checks both ports before its plan and, if one is taken, stops
  before making anything, naming the port and saying to stop the program using it. The ports stay.
- **b. Let people choose ports:** setup takes other ports when one is taken, and every line and
  address nervus gives carries them.
- c. Check now, as a; choosing ports considered for a later release.

*Recommended: a.* Small, and testable the same day. **Decided 2026-11-29: b** ("Let people choose
ports"), after asking whether it was most likely on a person's own computer: mostly, but also on a home
Docker server.

### 2. When the person chooses

**Story.** Sam pastes the Mac line, and port 8000 is held by a program Sam runs every day.

- **a. Only when taken:** setup checks both ports before its plan. Free, nothing is asked, and most
  people never see it. Taken, setup says so and offers the first free port after it, Enter taking it,
  before anything is made. A restore checks and asks the same way. Each port can also be given on
  setup's command line, by someone who knows in advance, or where nobody is there to answer.
- b. Always asked, Enter taking 8000 and 8443.
- c. Command line only: a taken port stops setup, naming the port and how to give another.

*Recommended: a.* **Decided 2026-11-29: a** ("Only when taken").

### 3. Changing the ports after setup, in the image

**Story.** Months later, Sam's other program needs port 8000 back, or Sam wants nervus on other ports.

- **a. Like a new address:** one setup command moves nervus to new ports, checking they are free, as
  `setup --new-address` moves it to a new address. It says each client must change the port in nervus'
  address.
- b. Only at setup: other ports mean setting nervus up again, from a backup.

*Recommended: a.* **Decided 2026-11-29: a** ("Like a new address").

### 4. The installer

**Story.** The installer puts nervus on a computer of its own, or a VM made for it, where another
program on 8000 or 8443 is rare. Its ports are fixed too.

- a. The image alone; the guide says the installer's two ports must be free.
- **b. The installer too:** `install.sh` checks, and lets people choose, as the image's setup does: at
  install and at a restore.

*Recommended: a.* **Decided 2026-11-29: b** ("The installer too").

### 5. Changing the installer's ports after installing

**Story.** Alex installed nervus on a machine of its own, and later puts another service there that
needs port 8000. The installer has no command to move an installed nervus, not even to a new address.

- **a. A command for it:** `sudo ./install.sh --ports` moves an installed nervus to new ports, checking
  they are free, and says each client must change the port in nervus' address, as the image's setup
  does. Ports only: a new address for the installer stays as it is.
- b. At install only: changing them later means installing again from a backup.

*Recommended: a.* **Decided 2026-11-29: a** ("A command for it").

### 6. Which release

The change is to setup and the installer, so to the download and the image.

- **a. In 0.6.0, published again:** the candidate deleted and published again with it, as ADR-0034's
  "As built" item 6 provides, and tried again.
- b. In 0.6.1: 0.6.0 released as it is, its page saying the two ports must be free.

*Recommended: a.* **Decided 2026-11-29: a** ("In 0.6.0, published again").

## Settled already

- **The defaults stay 8000 and 8443.** A person whose ports are free sees nothing new, and every
  record, guide and client set up before reads as it did.
- **An upgrade keeps the ports chosen**, as it keeps the address: an upgrade asks nothing (ADR-0029,
  ADR-0034 question 5). An installation from before this record has 8000 and 8443, and keeps them.
- **A port is part of nervus' address.** Moving nervus to new ports is, for its clients, what moving it
  to a new address is: each changes nervus' address in its configuration. Its certificate does not
  change: a certificate names addresses and names, not ports. Machines enrolled keep working: nothing
  a machine keeps names nervus' ports, and where nervus gives a machine its address at a call, as the
  installer's Proxmox VMs fetch an upload from it, it gives the one with the port chosen.
- **The two ports differ**, and each is one a program not run as root may open (1024 to 65535), as
  nervus is never run as root.

## Order of work

1. This record.
2. The image: setup's check, its question when a port is taken, the two ports given on its command
   line, a restore the same; the move to new ports; the compose file opening the ports chosen; nervus
   naming the ports chosen in every line and link it gives.
3. The installer: the same check, question and command line at install and restore; `--ports`.
4. The guide, the release page and `CHANGES.md`'s 0.6.0 section.
5. 0.6.0's candidate again, by procedure: exported, the pre-release deleted and published again by the
   operator, GitHub's image built again; tried again (procedure 077).

## Verification

1. **In Docker Desktop, with another program on port 8000:** the release page's line asks for another
   port before anything is made, offers a free one, and nervus comes up on it; a client set up from the
   web UI's line reaches nervus there.
2. **On Linux, in Docker, with another program on port 8000:** the same, on the address chosen at setup.
3. **Both ports given on setup's command line** are used without a question; a taken one given there
   stops setup before anything is made, naming it.
4. **The image's move to new ports:** nervus answers on the new ones and not the old, its lines and
   sign-in links name the new ones, and it says what clients must change.
5. **The installer, with another program on port 8000:** the install asks and installs on the port
   chosen; `install.sh --ports` moves it, with the same checks.
6. **An upgrade keeps the ports chosen**, in the image and the installer.
7. **Nothing changes for free ports:** setup and the installer ask nothing new, and nervus listens on
   8000 and 8443, as before.

## As built (2026-11-29), and the operator's word

Built by the order of work's steps 2 to 4, test first, each test seen to fail before the change; step 5,
the candidate again and its trial, is not yet done. These are the choices the build made within the
decisions above and ADR-0034's, each named here because a later reader could not tell it from the
questions alone. **The operator's word, 2026-11-29:** items 1 to 9 and 12 stand as built ("As built");
item 10 changed to start a restore from the backup's ports ("The backup's ports"); item 11 changed to
check the ports at a new address ("Check them too"). Items 10 and 11 read as changed, and as built; how
item 10 reads the backup before the plan, the key asked for once and handed on, and `age` installed first
where it is missing, is the build's, within that word; put to the operator the same day, it stands
("As built"). An
independent review of the build found faults within items 4 and 8 and in what a move says, fixed the same
day and read into them below; a second review's, the same day, into item 10.

1. **The options' names are `--client-port <port>` and `--ui-port <port>`**, the same in setup and
   `install.sh`, at an install, a restore and a move. **The image's move is `setup --ports`**, beside
   `--new-address`, named as question 5 names the installer's, `install.sh --ports`, so that one word moves
   nervus' ports either way. Each move takes the ports by those two options, or, with neither, asks for
   each, Enter keeping the port nervus is on; with `--yes` and neither, it stops, as there is no one to
   answer.
2. **Whether a port is taken is asked as the program that opens it would find it**, by a small tool of
   the standard library alone, `tools/port-free`, which the installer runs with the machine's own Python
   before nervus is installed: it opens the port with the setting nervus' server and Docker both use
   (`SO_REUSEADDR`), and closes it at once. The installer asks on every address, `0.0.0.0`, where nervus
   listens; setup asks on the one address Docker opens the ports on, from the machine's own network. **In
   Docker Desktop setup asks by connecting to `host.docker.internal`**, where a program on the computer
   answers: tried in this build from setup's own network in Docker Desktop on a Mac, the name was known,
   the port another program held answered and a free one refused.
3. **Where it cannot tell, it says so and goes on with the port**, naming how to move nervus later should
   Docker or nervus then find it taken (`setup --ports`, `install.sh --ports`), rather than stopping: such
   as `host.docker.internal` unknown to a Docker that is not Docker Desktop, or an address the machine does
   not have. Stopping there would leave a person no way through.
4. **"The first free port after it"** is looked for in the thousand ports above the one taken, nervus'
   other port left out, and for ten seconds at most, stopping at the first port it cannot tell: where
   `host.docker.internal` drops connections rather than refusing them, each try waits, and the review
   found the search outlasting setup's time for it, which then took a port found taken for one it could
   not tell. A port found taken is always said taken, at once. A port typed in is checked as the one offered: a port, from 1024 to 65535, not
   nervus' other, and free, or asked again, saying why.
5. **A port given as the other's own is refused unless the other is given too**: `--client-port 8443`
   alone stops, saying to give `--ui-port` as well, rather than moving the web UI by itself.
6. **In the image, nervus listens on the ports chosen inside its container too**, rather than on 8000
   and 8443 there with Docker mapping others onto them: setup writes them into the drop-in as
   `--bind-port` and `--ui-port`, among the installation's own flags each release's start keeps, and into
   `.env` as `NERVUS_CLIENT_PORT` and `NERVUS_UI_PORT`, from which the compose file opens the same port on
   both sides. So every line, link and check nervus makes from its own settings names them with no new
   setting, its health check included. Setup always writes both, free or not; a drop-in from before this
   record names none of its own, and its next start writes 8000 and 8443 there, the ports it was on.
7. **In the installer, the drop-in names a port only where it is not the unit's own.** With both free the
   drop-in is as before, byte for byte (verification 7); and a release that moves its own ports, which the
   installer's going back already provides for (`ports_of`), still moves an installation that chose none,
   while one that chose its ports keeps them through `--upgrade` and `--back`.
8. **A move checks only the ports nervus is not on now**: the one it holds it gives up as it moves. It
   moves the sign-in links' port where they named the web UI's before, keeping their name, which passkeys
   are made for, and, in the installer, the port in `--upload-pull-url`, where Proxmox VMs fetch uploads,
   where it named the client port before. The image's move says to run `docker compose up -d --wait`, not
   `docker compose restart`, which keeps the ports Docker opened before while nervus listens on the new
   ones inside, where its health check, asked there, calls it up.
9. **`install.sh --ports` restarts nervus and checks it answers on the new ports**, as an upgrade judges
   it (`tools/check-up`); where it does not, it puts the drop-in before back, restarts, and says so, or
   that nervus is down. It makes no backup and writes no record in the audit log, as `--proxmox`, the
   installer's other change to an installed nervus, does not. **The image's `setup --ports`**, as
   `--new-address`, changes the drop-in and `.env`, and leaves `docker compose up -d --wait` to open the
   new ports; it knows Docker Desktop by `.env`'s machine-id line, which `setup --desktop` alone writes.
10. **A restore starts from the ports the backup's nervus was on**, which its clients use (changed at the
    operator's word): as the drop-in the backup holds gives them, a backup from before this record naming
    none of its own, so 8000 and 8443; checked here as at setup, another asked for only where one is taken;
    `--client-port` and `--ui-port` given at the restore still win. To read them before the plan, the
    backup is opened then, with the recovery key, asked for once and handed on to the restore itself: in
    the image within setup; by the installer through a pipe, to `tools/backup-ports`, of the standard
    library and `age` alone since nervus is not yet installed, and to `nervus-ctl restore --identity-fd`,
    never in a file, an argument or the environment. The installer reads the key as nervus-ctl reads it,
    with the machine's own Python: at a terminal by `getpass`, which throws away whatever else was typed or
    pasted there as it puts the terminal back; a second review found that bash's own `read -s`, first
    built, left a pasted block's key line for the person's shell once the installer stopped. A wrong key
    stops the restore before anything is made. Where the machine has no `age`, the installer installs it
    at a yes of its own, as it does Python, just before it opens the backup, so that every other refusal
    has its chance first. A restore's last words say a port is not the backup's only where one differs,
    and why: given on the command line, or the backup's taken there, and how to move back to it.
11. **`setup --new-address` checks the ports on the new address** before changing anything (changed at the
    operator's word), and where one is taken there asks for another as setup does, from the ports nervus
    is on: the same options, `--client-port` and `--ui-port`, and the same `--yes` rule. In Docker Desktop
    the ports nervus is on are not asked about: nervus itself answers on them there.
12. **`--upgrade`, `--back` and `--proxmox` refuse `--client-port` and `--ui-port`**: each keeps the
    installation's ports; `--proxmox` gives VMs the client port the installation is on.
