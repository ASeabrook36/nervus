# nervus — an early preview

nervus gives AI agents (Antigravity, Claude Code, Codex, Cursor, and other MCP clients) a way to
do real work on your own machines over SSH, without handing any of them an SSH key. It runs as one
small service on a machine of its own and holds the only key. Each client gets its own token, with
a list of the machines it may reach, and every call is written to an audit log before it runs and
after: who ran what, where, and how it ended.

**This is an early preview, public so that anyone can try it and say how they get on with it.** It
runs every day on its author's own machines. Expect rough edges, and please say where you hit them
(below).

## What it does

| tool | |
|---|---|
| `hosts` | the machines this client may reach |
| `exec` | run a command; bounded output, the full output kept on the machine |
| `exec_bg` | start a job that survives the client disconnecting and nervus restarting |
| `job` | a job's status and logs, or stop it |
| `put` / `get` | move a file between nervus and a machine |
| `export` | save a file from a machine or a VM onto the client's own computer, checked by SHA-256 |
| `proxmox` | the Proxmox API, if you have a Proxmox host: make, use and destroy VMs |

**Nothing of nervus' runs on the machines it reaches.** It logs in over SSH, as accounts it makes
there when a machine is added, with what the machine's level needs (`tmux` for background jobs,
`bubblewrap` to keep a read-only account read-only, `sudo` at full). No program of its own stays
running there. That is a choice, argued in ADR-0005: every connection also lands in the machine's
own SSH log, a second record nervus cannot edit.

**The boundary is the machine's, not a filter in nervus.** nervus does not inspect commands
(ADR-0001 s5); what a client can do is what the account it reaches can do. A web UI lets you
switch any client off at once, or all of them, and read the audit log (ADR-0003, ADR-0013,
ADR-0014).

## Getting started

Two ways to run nervus, both using one line from the **[latest release](../../releases/latest)**—nothing to clone:

* **On a separate Linux box on your network (recommended, tier 1).** A small always-on machine of its own: a Proxmox container or VM, a mini PC, or a Raspberry Pi / single-board computer. Install it straight onto Linux with systemd, or run the **container image** on Docker Engine 28+. Nothing on your everyday computer can get into nervus there (`docs/install.md`, "Where nervus may run").
* **Try it on your everyday computer (less safe).**
  * **Mac or Windows:** run the **container image in Docker Desktop** (tier 3, on this computer alone—`127.0.0.1`—by default, or on your home network with `--address`; gives no machine full access—read-only and standard work). Windows Docker Desktop passes its tests and has not yet been tried on a real Windows computer.
  * **Linux:** the same systemd install line installs nervus under its own account (tier 2), or run the container image in Docker.

```mermaid
%%{init: {"flowchart": {"diagramPadding": 200, "wrappingWidth": 400, "padding": 20}}}%%
flowchart LR
    s1["Install it:<br/>one line from<br/>a release"] --> s2["Sign in,<br/>say where<br/>it runs"]
    s2 --> s3["Add machines:<br/>read-only,<br/>standard or full"]
    s3 --> s4["Each client:<br/>a token, and<br/>one line on<br/>its computer"]
    s4 --> s5["Check your<br/>recovery key<br/>opens a backup"]
    s5 --> s6(["Agents work;<br/>you read<br/>the audit log"])
```

1. **Install it:** paste the Linux or Docker line from the **[latest release](../../releases/latest)**, or follow **`docs/install.md`** (written to be followed step by step by you or your AI agent).
2. **Connect your clients:** issue each client a token on nervus' Clients page, and run the one-line setup command it gives on your Mac, Linux, or Windows computer (**`docs/clients.md`**).
3. **Working in this repository with Claude Code:** copy `.mcp.json.example` to `.mcp.json` and put nervus' name in it. It reads the token from `NERVUS_CLAUDE_CODE`, and Claude Code trusts nervus once `NODE_EXTRA_CA_CERTS` names its root (`docs/clients.md`, "Trust nervus' certificate"). A client set up by the line from the Clients page needs none of this: it has nervus in every project.

## How it works

**Where everything sits.** Your agents never hold an SSH key. Each has a token of its own; nervus holds
the one key, checks what each token may reach, and writes every call down.

```mermaid
%%{init: {"flowchart": {"diagramPadding": 200, "wrappingWidth": 400, "padding": 20}}}%%
flowchart LR
    subgraph clients["Where your agents run"]
        c1["Antigravity"]
        c2["Claude Code"]
        c3["Codex"]
        c4["Cursor"]
    end
    you(["You, in a browser"])
    n["nervus,<br/>on a small machine of its own:<br/>checks each token,<br/>holds the only SSH key,<br/>writes every call<br/>to its audit log"]
    subgraph fleet["Your machines"]
        m1["A server"]
        m2["Another server"]
        px["A Proxmox host and its VMs,<br/>if you have one"]
    end

    c1 -- "a token of its own,<br/>via nervus-relay over HTTPS" --> n
    c2 --> n
    c3 --> n
    c4 --> n
    you -- "web UI: off switch,<br/>audit log, clients, machines" --> n
    n -- "SSH, as an account<br/>the machine gave it" --> m1
    n --> m2
    n --> px
```

**One call, start to finish.**

```mermaid
%%{init: {"sequence": {"diagramMarginX": 230}}}%%
sequenceDiagram
    autonumber
    participant A as Your agent
    participant N as nervus
    participant L as Audit log
    participant M as One of your machines
    A->>N: Run this command on that machine (with its token)
    Note over N: Refused here if the client is switched off<br/>or the machine is not on its list
    N->>L: Who, what and where, written before anything runs
    N->>M: Logs in over SSH with a certificate that names the client
    M-->>N: Exit code and output
    N->>L: How it ended
    N-->>A: Exit code and bounded output
    Note over M: The machine's own SSH log is a second record,<br/>which nervus cannot edit
```

## What works, and what does not yet

**Works:** everything in the table, running as a **container image** on Linux (Docker Engine 28+, Intel/AMD and 64-bit ARM) or in Docker Desktop on a Mac on `127.0.0.1` by default (ADR-0034, ADR-0037), a backup of nervus once a day that only you can open, restored with
one command (ADR-0027; shown by tests and on throwaway machines), the web UI with passkey or link sign-in (ADR-0033) and first-run setup (ADR-0015), the off
switch, client tokens issued from the UI, downloads and uploads (ADR-0016, ADR-0020), VMs made from a template on Proxmox and
used by their id, enrolled by nervus on the first call (ADR-0022), machines added from the web UI
by an admin login given once, or with one line run on them (Connect pushes directly over SSH with no `curl` or callback required, ADR-0026, ADR-0037), at the level their owner chooses:
read-only, standard or full (ADR-0024), a client read-only on a machine other clients may change, chosen
for each machine as its token is issued (ADR-0031), nervus installed by one line from a release, checked by its SHA-256, with
nothing cloned (ADR-0032), each client's computer (macOS or Linux) set up by one line from nervus' web UI—installing `nervus-relay` (a zero-dependency Python 3.9+ stdio-to-HTTPS bridge for Antigravity, Claude Code, Codex, Cursor, and other MCP clients that pins this nervus' root alone, removes TLS environment-variable workarounds, and automatically renews sessions across nervus restarts, with direct-HTTPS fallback when Python 3 is absent) and keeping tokens where only you can read them, with macOS Keychain per-reconnect prompts scoped by default to `full` (root) tokens (ADR-0021, ADR-0032, ADR-0038), and upgrading to a newer release with one line, which keeps everything of yours and goes
back by itself if the new release does not come up (ADR-0029; shown by tests and on throwaway machines).

**Not yet:**
- **Windows has not yet been tried on a real Windows computer.** Both the Windows Docker Desktop line and the Windows client setup line (`docs/clients.md`) are built and pass their tests (including PowerShell parsing and execution checks), but neither has been run on real Windows yet. If you try either, please say how it went (Feedback, below).
- **Podman is not tried** for the container image (`docs/install.md` covers Docker Engine 28+ and Docker Desktop).
- **Cursor's generated `~/.cursor/mcp.json` entry passes automated and live `nervus-relay` tests**, but has not yet been clicked through inside the Cursor desktop app itself; and OAuth client sign-in (ADR-0006, ADR-0008) is later work.
- **The machines nervus reaches must be Linux.** A Mac or Windows target is not covered yet. Read-only is tried on
  Debian 13, Ubuntu 24.04 and Ubuntu 26.04, not yet on Ubuntu's other releases.

## What nervus does not defend against

nervus gives you containment and accountability, not prevention: each client reaches only the
machines its token names, at the level each machine allows; you can switch any client off at once;
and every call is in the audit log. It does not defend against:

- **Programs running as you on a computer where a client runs:** they can read the token that client
  uses.
- **Whoever runs this nervus:** anyone with root on its machine can read its key and tokens,
  rewrite its audit log, and see a password you type to add a machine.
- **A client with full access to the machine underneath nervus:** if nervus runs there as a VM or
  container, that client can stop nervus and rewrite its audit log. nervus refuses full access to
  its own machine, but cannot tell which machine hosts it, so the Machines page asks you.
- **Someone at an unlocked computer where a client runs, or where you are signed in to nervus' web
  UI.**
- **What you ask for:** an agent with full access to a machine can do anything you could there,
  destroying it included. nervus records it; it does not prevent it.
- **A machine attacking its own data.**
- **Losing the recovery key, or giving it away.** nervus' backups hold its keys, locked to a
  recovery key only you hold: whoever has that key and a backup can open every secret nervus has, and
  without it no backup can be opened, nervus' own included.
- **A compromised nervus, by restoring it.** A backup brings back the same keys, and so whatever an
  attacker took with them; recovering from that is new keys, and every machine and client enrolled
  again.
- **Separate people.** One nervus is one trust domain: there are no user accounts, so everyone who
  can sign in to its web UI reads every client's audit log, issues and revokes every token, and adds
  every machine. People sharing a nervus share all of it; give each person their own.

**What keeps the record of which client did what.** nervus writes each call to its audit log
before anything reaches a machine, so a command cannot remove the record of itself, an attempt to
tamper with logs included. No client can read or write that log, and no client is given root on
nervus' own machine. This holds with nothing set up anywhere else. A copy of the log elsewhere
guards against whoever runs nervus, not against clients; and a copy on a machine a client has full
access to is not a copy. Each machine's own log also names the client behind every login, written by
the machine itself, but a client with full access there can edit it afterwards.

**Reaching nervus from the internet is not supported.** Never forward a port on your router to
nervus; to reach it from outside, use an overlay network such as Tailscale or WireGuard. nervus warns
on every page of its web UI when it listens on an address that looks public, but it cannot see a
forwarded port.

nervus' setup page says the same, before you choose where it runs (its tier: `docs/install.md`,
"Where nervus may run").

## What an agent can do to you

The ordinary case, not the worst one: your agent reads something someone else wrote (an issue, a
pull request, a web page, a package's README) and that text tells it to run a command through
nervus. Agents follow such text more often than anyone would like. nervus does not filter commands,
since a filter is easy to talk around (ADR-0001 s5, ADR-0007 decision 1). What bounds the damage is
where the agent's token reaches, and at what level: the machine's own level, and, where clients may
change the machine, whether you made the token read-only or read-write there (ADR-0031):

- On a **read-only** machine, or one its token is read-only on, it can read whatever nervus' account there can read, and run
  programs, but the machine's own kernel refuses any change outside nervus' folder `~/.nervus`,
  whatever nervus is told. Read-only stops changes, not reading: what that account can read, the
  agent can send anywhere the machine can reach.
- On a **standard** machine, read-write, it can change what nervus' account owns there, and
  nothing that needs root.
- On a **full** machine, read-write, it can do anything you could as root, wiping the machine included.
- Machines its token does not name are out of its reach.

When it happens, switch that client off in the web UI at once; the audit log shows what it ran,
where and when, and each machine's own SSH log holds a second record nervus cannot edit. So give each
client the fewest machines at the lowest level its work needs: read-only unless it must change
something. A machine can be standard or full for the clients that work on it and still read-only
for the rest: each token is read-only or read-write on each machine.

## Reading this repository

| | |
|---|---|
| `decisions/` | Why nervus is the way it is: one record per decision, with the options that were not chosen. Start at ADR-0001. |
| `docs/` | How to install it and connect clients. |
| `src/nervus/` | The service. |
| `tests/` | Tests against real SSH, real tmux, real SFTP and a real MCP client. |
| `deploy/` | The systemd unit. |
| `tools/` | Scripts that set things up or check them; each says at its top what it does and who runs it. |
| `research/` | Research notes: prior art, and a plan for gathering feedback from the agents that use nervus. Not decisions. |

**A few things refer to what is not here.** The decision records cite "procedure NNN" and
"deployment note NNNN": records of how the author's own installation was built, kept private
because they describe the author's machines. ADR-0002 and ADR-0004 are stubs for the same reason.
Commit ids in the records point to that private history too, and will not resolve here. What a
record decided is always in the record itself.

**`AGENTS.md` and `CLAUDE.md` are the rules for any agent working on nervus.**
An agent you run inside this repository will load them and follow them too: one step at a time,
reading a machine before acting on it, and stopping to ask when a design question comes up.

## Feedback

Open an issue in this repository: what you tried, what you expected, and what happened. Rough
edges, confusing steps and "I gave up here" are all exactly what this preview is for.

**A security problem is the exception.** Report it privately, from this repository's Security tab
("Report a vulnerability"), so that it reaches the author before it reaches everyone.

## License

nervus is released under the Apache License, Version 2.0: see `LICENSE`. `NOTICE` carries the
copyright line, which stays with every copy passed on.
