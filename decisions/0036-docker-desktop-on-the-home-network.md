# ADR-0036: nervus in Docker Desktop, reachable on the home network

**Status:** Proposed 2026-11-30. **Decided by the operator on 2026-11-30**, in a Claude Code session,
the night the question arose. Question 1 was put first, alone; questions 2 to 4 were then put
together. Each was answered as recommended. **Every question is answered.** The record stays Proposed
until its verification is observed. **Built 2026-11-30**, the order of work's steps 2 to 4, and tried by
tests; what the build chose is under "As built".
**Date:** 2026-11-30
**Raised by:** the release candidate's second trial of 0.6.0 (procedure 077 section 19). In Docker
Desktop on a Mac, setup and nervus worked: the line stepped around a taken port, nervus came up, and
the web UI was signed in to at tier 3. Then nervus refused to issue Claude Code a token, "a token needs
at least one host", and no machine could be added: a machine is added by running its line on it, and
that line fetches its script from nervus and asks nervus to add it, at the address nervus was set up
on, which in Docker Desktop is 127.0.0.1, on any other computer that computer itself. The Mac is no
machine for nervus, which reaches Linux machines. So in Docker Desktop nervus came up and could do
nothing.
**Builds on:** ADR-0034 (the container image): question 3 (nervus' ports opened on one address alone,
chosen at setup) and its setup's `--desktop` and `--new-address`, and "As built" item 4 (no full access
in Docker Desktop, which has no machine id); ADR-0035 (the ports checked where Docker opens them, and
asked for where one is taken); ADR-0032 question 3 (the address question); ADR-0015 (the tiers, and the
banner for a public address).
**Amends, once Accepted, to be marked there:** ADR-0034 question 3's "'Try it on this computer' opens
them on this computer's own loopback address", for Docker Desktop; and ADR-0035 "As built" item 11's
sentence "In Docker Desktop the ports nervus is on are not asked about: nervus itself answers on them
there" ("As built" item 7, below).
**Evidence:** procedure 077 sections 17 and 19, and read from the code in this session (`compose.yaml`,
`src/nervus/container_setup.py`, `database.py`, `host_enrollment.py`, `tools/release-archive`,
`docs/install.md`). On the Mac of that trial, Docker Desktop opened a port of a throwaway container on
the Mac's own home-network address, and a VM on that network reached it; nervus' own port, opened on
127.0.0.1, the VM could not reach. Opened on an address the computer does not have, Docker Desktop
refuses, in its own words: "ports are not available: exposing port TCP <address>:<port> … bind: can't
assign requested address".

## Context

nervus does its work on machines: a token names the machines its client may reach, and a token needs
at least one. Every machine is added by running a line on it that reaches nervus, at nervus' address,
on its client port. So nervus is of use only where some machine can reach it.

On Linux, setup asks which of the machine's own addresses clients and machines will use, and Docker
opens nervus' ports there; `--this-computer` opens them on 127.0.0.1, where the machine nervus runs on
can still be added to itself, read-only. In Docker Desktop, on a Mac or a Windows computer, the line
runs `setup --desktop`, which opens them on 127.0.0.1 alone, and asks nothing: no other computer can
reach nervus, and the computer itself, not being Linux, is no machine for nervus. On Windows, Docker
Desktop is the only way nervus runs at all; on a Mac it is the easy one.

Inside Docker Desktop, setup sees Docker's own network, not the computer's: it cannot list the
computer's addresses as it lists a Linux machine's.

## Questions

### 1. Which release

**Story.** Someone on a Windows computer pastes the page's line to try nervus. It is up in under a
minute; they sign in and go to add their home server, whose line fails: nervus answers only to the
computer it runs on. Without a machine nervus gives Claude Code no token, and there is nothing to use
it for. That is a problem: the page offers Docker Desktop, and it cannot be used.

- **a. Mend it in 0.6.0:** setup in Docker Desktop lets nervus be reached on the computer's address on
  the home network; this record first, then the build, its review, the export, the candidate published
  again, and tried again.
- b. Say so now, mend it later: 0.6.0 keeps "this computer alone", and setup and the page say plainly
  that in Docker Desktop nervus cannot yet be used with a machine.
- c. Leave 0.6.0 as it is, and mend it in the next release.

*Recommended: a.* **Decided 2026-11-30: a** ("Mend it in 0.6.0").

### 2. What setup offers, and what Enter takes

**Story.** Someone on a Mac pastes the line, and setup asks where their clients and machines will
reach nervus: this computer alone, or this computer's address on the home network. Most want the
second; the first is good only for a look at the web UI. If Enter takes the first, whoever presses
Enter gets a nervus they cannot use, question 1's problem again.

- **a. The home network first:** setup lists the computer's home-network address first, Enter taking
  it, and "this computer alone" second.
- b. This computer alone first, Enter taking it; the home network typed as the second.
- c. The home network alone, no question; "this computer alone" goes, in Docker Desktop.

*Recommended: a.* **Decided 2026-11-30: a** ("The home network").

### 3. Who finds the computer's address

**Story.** On Linux, setup lists the machine's own addresses and the person picks a number. Inside
Docker Desktop, setup sees only Docker's own addresses, so on its own it has nothing right to list. The
pasted line runs on the computer itself, and can find the address there.

- **a. The line finds it:** the Mac and Windows lines find the computer's home-network address and
  hand it to setup, which lists it as the first choice. Another address can still be typed.
- b. The person types it: setup asks for the address and says where to find it (a Mac's Wi-Fi
  settings, Windows' `ipconfig`). The lines stay as they are.

*Recommended: a.* **Decided 2026-11-30: a** ("The line finds it").

### 4. When the computer's address changes

**Story.** Someone runs nervus on a laptop at home, then opens the laptop in a café, or the router
hands the computer a new address. nervus does not start, and the only words are Docker's: "ports are
not available … can't assign requested address". That is a problem, of the kind ADR-0035 met with a
taken port. Opening nervus on every address the computer has would keep it working anywhere, and let
anyone on the café's network reach it.

- **a. It stays put, and the guide says how to move it:** nervus opens on the one address it was set
  up on, and never on a network it was not set up for. The guide gives Docker's words, the one command
  that moves nervus to the computer's new address, and the advice to have the router keep the
  computer's address.
- b. Every address the computer has: nervus works on any network, and is reachable from any network
  the computer joins.

*Recommended: a.* **Decided 2026-11-30: a** ("Stays put, guide says how").

## Settled already

- **One address**, as ADR-0034 question 3 decided: Docker Desktop's choice is between two single
  addresses, the home network's and 127.0.0.1, not every address.
- **The address is checked as on Linux:** a public one brings ADR-0015's banner on every page and its
  warning at every start, and a declared range quiets it. nervus' two ports are checked there and asked
  for where one is taken (ADR-0035).
- **No machine gets full access in Docker Desktop** (ADR-0034 "As built" item 4): the computer still
  has no machine id to give nervus. Read-only works, and so does read-write on a machine that is not
  nervus' own. It stays tier 3, the person's everyday computer.
- **"This computer alone", chosen, says what it means:** that no other machine can reach nervus, so
  none can be added, and nervus can be looked at but not used with a machine until it is moved.
- **Moving between them is `setup --new-address`**, as it moves nervus on Linux: to the computer's new
  address, to its home-network address from 127.0.0.1, or back. Clients change nervus' address in
  their settings; machines added need nothing they keep, but must reach nervus at its new address.
- **Linux is unchanged:** its setup lists the machine's own addresses as before, and `--this-computer`
  stays 127.0.0.1, where the machine itself can be added.
- **Windows' own firewall** may ask, the first time, whether Docker Desktop may be reached from the
  network; the guide says to allow it on private networks alone. Seen at the Windows visit.

## Order of work

1. This record.
2. The image's setup in Docker Desktop: the question, the address the line gives listed first, Enter
   taking it, "this computer alone" second; typed addresses and names as on Linux; the plan's words for
   each; a restore the same; `--new-address` in Docker Desktop.
3. The Mac and Windows lines: the computer's home-network address found and handed to setup.
4. The guide (the address in Docker Desktop, and what to do when it changes), the release page and
   `CHANGES.md`'s 0.6.0 section.
5. 0.6.0's candidate again, by procedure: exported, the pre-release deleted and published again by the
   operator, GitHub's image built again; tried again (procedure 077).

## Verification

1. **In Docker Desktop on a Mac,** the page's line lists the computer's home-network address first,
   Enter taking it; a machine on that network is added read-only; and a client set up from the web UI's
   line runs a command on it, end to end (ADR-0034 verification 1 there, and ADR-0035 verification 1's
   last part).
2. **"This computer alone", chosen,** opens nervus on 127.0.0.1 alone, and setup says no machine can be
   added.
3. **`setup --new-address`** moves a Docker Desktop nervus between the two, and its lines and sign-in
   links follow.
4. **The guide's words for a changed address** are Docker's own, as procedure 077 saw them.
5. **On a Windows computer in Docker Desktop**, at its visit: the line lists the address, and a machine
   is added.
6. **Nothing changes on Linux:** setup asks as before (in tests, and in procedure 077's Linux lines).

## As built (2026-11-30)

Built by the order of work's steps 2 to 4, test first, each test seen to fail before the change; step 5,
the candidate again and its trial, is not yet done. These are the choices the build made within the
decisions above, each named here because a later reader could not tell it from the questions alone. An
independent review of the build found faults within items 2, 3, 4, 7 and 8 and in the guide's commands,
fixed the same day, test first, and read into them below, with item 10; a second review, of those fixes,
found faults within items 3, 4, 8, 9 and 10 and in nervus' own words, fixed and read in the same way. A
third review, of the second's fixes, found faults within items 3, 8 and 10 and in nervus' and setup's
own words, fixed and read in the same way.

1. **The line hands setup the address as `--offer <address>`, beside `--desktop`.** Setup lists it
   first, Enter taking it; `--address` would take it without a question. The lines write it
   `--offer=<address>`, so that where nothing was found the empty value is still an argument: Windows
   PowerShell 5 drops an empty argument to a program, and setup would then see `--offer` with nothing
   after it. `--offer` without `--desktop` is refused. Setup run by hand with `--desktop` alone has been
   handed nothing, and says so.
2. **On a Mac the address is that of the default route's interface:** `route -n get default` names the
   interface, and `ipconfig getifaddr` gives its IPv4 address. The errors of both are thrown away, and
   `|| true` follows `ipconfig`, the command whose exit the line would otherwise stop at, so that where
   no address is found, no default route or none on its interface, the line goes on and hands setup
   nothing. Setup then says that the line that ran setup found none where it looks, an IPv4 address on a
   connected network adapter that the computer's default route uses: not that the computer is on no
   network, since the line has just downloaded the release, nor that it was the release page's line,
   since the guide's restore line finds it too. Its variable is `nervus_address`, which neither zsh nor
   bash gives a meaning of its own, and no colon follows it. Tried by tests in zsh, started without the
   person's own settings, and in bash, with `route`, `ipconfig` and `docker` stood in for, a found
   address and none; and on a Mac, in both shells, its own `route` and `ipconfig` finding its address. A
   VPN that takes the default route gives its own address, which setup then lists as the home network's;
   the person types the home network's in its place.
3. **On Windows it is the IPv4 address of the interface the default route uses**, as on a Mac: of the
   IPv4 default routes (`Get-NetRoute -DestinationPrefix '0.0.0.0/0'`), the one with the lowest metric,
   its route's and its interface's together, as Windows chooses among them, whose adapter is connected
   (`Get-NetIPConfiguration`), errors silenced; with none, nothing is handed on. What it assumes of
   Windows: each route `Get-NetRoute` gives has `InterfaceIndex` and `RouteMetric`; the interface's
   metric is the `InterfaceMetric` of its IPv4 settings (`Get-NetIPInterface -InterfaceIndex <it>
   -AddressFamily IPv4`), the first of them should Windows give more than one (built, two would have
   failed the sum and sorted that route first: the third review), not read off the route, which the
   second review found may not carry one; and `Get-NetIPConfiguration -InterfaceIndex <it>` gives
   `NetAdapter.Status` and `IPv4Address.IPAddress`. Where a metric cannot be read, it counts as nothing
   in the sum; an adapter with no `NetAdapter`, as a VPN's connection may be, is passed over, and if it
   holds the only default route nothing is handed on. Built first as the first connected adapter listed
   with a default gateway, which the review found offered a VPN's address, listed first, or the wrong
   one of Ethernet and Wi-Fi on two networks, as the home network's. What a test shows, in PowerShell 7
   on a Mac, against stand-ins for those commands that give what is assumed above and no more, and a
   native program in docker's place, passing arguments as Windows PowerShell 5 does and as 7 does: with
   Ethernet and Wi-Fi both connected, both route metric 0, Ethernet's interface metric the lower and
   Wi-Fi listed first, a VPN's interface metric the lowest, and a disconnected adapter's sum the lowest,
   and the VPN's interface given twice, the line takes Ethernet's address; sorted by either metric alone
   it takes another, so the test tells the sum from each. Not yet on Windows, nor in Windows PowerShell
   5 itself (verification 5, at the Windows visit).
4. **The question in Docker Desktop** numbers the found address 1, Enter taking it, and this computer
   alone, 127.0.0.1, 2. An address and names typed are taken as on Linux, one address and any names;
   127.0.0.1 typed is this computer alone, as 2 is. No other loopback address will do there, typed,
   given with `--address` or with `--new-address`, since setup's check of nervus' ports there, at
   `host.docker.internal`, is built for 127.0.0.1 alone, and setup says so. That holds on Windows, which
   has every address of 127.0.0.0/8, as on a Mac, which has no other (tried on a Mac: 127.0.0.2 cannot
   be assigned), and for `::1`. Built, 127.0.0.2 was taken (found by the review); the reason first
   given, that Docker Desktop opens ports only on an address the computer has, is untrue on Windows (the
   second review). A restore asks it in a restore's words, one name at most, as on Linux. The hostname
   setup sees there is Docker Desktop's virtual machine's, not the computer's, so it is not listed, and,
   unlike on Linux, no name is asked for in its place. A found address that will not do as nervus'
   address, such as a link-local one where the computer got none from its router, is not offered, and
   setup says what was found and why not. Where none is offered, this computer alone is 1, Enter taking
   it, and setup says why and where the computer shows its address, to be typed.
5. **`--desktop` alone now asks**, and no longer means 127.0.0.1 by itself: `--desktop --this-computer`
   is this computer alone, and `--desktop --address <address> [--name <name>]` an address given, each
   asking nothing. The two options were exclusive before; `--this-computer` keeps its meaning on Linux.
6. **With `--yes` and no address given, setup in Docker Desktop stops**, naming the address the line
   found and the two options that would give an address, before anything is made, and at a restore
   before the recovery key is asked for. As on Linux, and as with a port taken (ADR-0035 "As built" item
   1), `--yes` answers no question for the person: taking the found address would put nervus on a
   network no one chose.
7. **In Docker Desktop the ports are checked at the address chosen, by connecting to it from Docker
   Desktop's own virtual machine:** for this computer alone at `host.docker.internal`, where the
   computer's own loopback answers, as ADR-0035 "As built" item 2 built it; for another address at that
   address, where the computer answers for an address of its own. `tools/port-free` is unchanged: its
   `--connect` takes an address as it takes a name. So a program the computer runs on its loopback alone
   no longer counts as holding a port at its home-network address, where Docker Desktop opens nervus'
   and the two do not meet; one listening on every address still does. Not yet tried in Docker Desktop:
   the trial (the order of work's step 5) is to see a port taken at the home-network address found
   there. Where a connection is neither answered nor refused, as behind a firewall that drops it, setup
   says it could not tell and goes on (ADR-0035 "As built" item 3). Setup says a port is taken "on this
   computer" for 127.0.0.1, as before, and "on <address>" for another. **At `setup --new-address` in
   Docker Desktop the ports nervus is on are checked too**, at the new address. ADR-0035 "As built" item
   11 left them out there because nervus itself answered on them, which held while every Docker Desktop
   check went to `host.docker.internal`; a check now goes to the new address, where nervus, opened on
   its old one, does not answer. Built, they were still left out, and a port taken at the new address
   went unseen until `up` failed, against the operator's word on that item, "Check them too" (found by
   the review). This record amends that item's Docker Desktop sentence.
8. **What each choice says**, in setup's plan, its last words and a move: the home network's address,
   that other computers there reach nervus and the machines it reaches there can be added, and that
   nervus stays on it: away from home it cannot be reached; back home with the same address nothing
   needs moving, and if clients cannot reach it, `docker compose up -d --force-recreate --wait` starts
   it again; only if the home network gives the computer a new address does `setup --new-address` move
   it. At the end: away from home, clients and machines cannot reach it; back home with the same address
   nothing needs moving, and if clients cannot reach nervus, that one command, the same in every shell
   and alone on its line, starts it again, whether it was not started meanwhile or still runs but cannot
   be reached; started while the computer lacks that address, it does not start, Docker Desktop saying
   why at `docker compose up`, on a Mac in the words procedure 077 saw, Windows' not yet seen, and after
   a restart it is simply not started; the move, only when the home network gives the computer a new
   address; and the router. Built, it said Docker Desktop "does not start nervus" (the review: more than
   is known, since nervus running when the address changes may stay up, unreachable, untried), then that
   Docker Desktop refuses "saying" those words at a restart too, as on Windows, and read as a move to
   whatever network the computer is on, which question 4 decided against (the second review); then that
   back home it "works again", untrue after a restart away from home, since Docker does not retry a
   start that failed, and untried for a nervus left running while the computer was away, whose port
   Docker Desktop may not listen on again; and `docker compose up -d --wait` does nothing to a container
   that runs (the third review). That case, a nervus left running away from home and back, stays
   untried, and so does the command in it: recreating the container is what should make Docker Desktop
   open its ports again. Setup's words for it are ASCII, "away from home" where they said "café", for a
   Windows PowerShell 5.1 console whose code page is not UTF-8 (the third review). This computer alone:
   that no other machine can reach nervus, so none can be added, its steps for machines and clients
   replaced by how to move it; an address typed: that Docker Desktop opens the ports only on an address
   the computer has. Each command setup gives in Docker Desktop is a line of its own, never two joined
   by `&&`, which Windows PowerShell 5 cannot run. The new words are Docker Desktop's alone: on Linux,
   setup's question, plan and last words are as they were. Some refusals' words changed, on Linux too:
   `--this-computer` given with `--address`, which named `--desktop` beside it; and those that say how
   setup is run, which give Docker Desktop's way beside Linux's (item 10).
9. **The guide's move is the one command, `setup --new-address <address>`**, with where the computer
   shows its new address (a Mac's Wi-Fi settings; Windows' `ipconfig`, the adapter on the home network,
   Wi-Fi or Ethernet, not a VPN's, where it first said the adapter with a default gateway, the heuristic
   item 3 left), not a line that finds it as the install line does; and only when the home network gives
   the computer a new address, never to another network. Docker's words in the guide are the Mac's, as
   procedure 077 saw them, with the address and port as placeholders; Windows' have not been seen, and
   the guide says so. Windows' firewall: allow Docker Desktop on private networks, and, since Windows
   marks a network it has just joined Public, set the home network to Private if Windows has it as
   Public; built, "private networks alone", which could shut out the home network itself (found by the
   review). To be seen at the Windows visit, and the guide and the release page say it is yet to be
   seen.
10. **Every Docker command the guide gives is given as it runs on a Mac and in Windows PowerShell 5**,
    which comes with Windows (found by the review: the guide's restore had no `--desktop`, so setup took
    Linux's way inside Docker Desktop's virtual machine and nervus did not start; and the restore, the
    upgrade, the way back and a move were bash's alone). A restore in Docker Desktop finds the address
    as the Docker line does, by the release page's own fragments, and runs `setup --restore <backup>
    --desktop --offer=…`; Windows has a PowerShell form of each, with `;` and `$LASTEXITCODE` in place
    of `&&`, and `$env:NERVUS_VERSION` for the way back, removed in a `finally` however the command
    ends, Ctrl+C included, so that no later line in that window runs the release before (the second
    review). nervus' own words give each shell's form on a line of its own, never joined: joined by `;`,
    pasted whole, zsh went back and then started the failing release again, and bash stopped at a syntax
    error (the second review); Linux's line is the one it was. nervus' and nervus-ctl's words that give
    setup's command, before setup and for a restore, give Linux's alone on its line and Docker Desktop's
    way beside it, the release page's line again or the guide's Docker Desktop restore line, and so do
    setup's own refusals when its storage, its backups folder or the compose file's folder is not
    mounted, or it is not run as root; nervus' refusal to start a new release with no recovery key gives
    its command alone on its line, the way back after it (the third review); the compose file's comments
    say which forms hold on Linux or a Mac and that the guide gives Windows'. Tests run each where it is
    run, against a docker program that writes down each argument it is given, setup's own parser reading
    what setup gets: the Mac's in zsh and bash, Windows' in PowerShell 7 passing arguments as 5 does and
    as 7 does, each inline `docker …` command in all of them; and they hold Windows' to what Windows
    PowerShell 5 runs, with no `&&`, `||`, ternary `? :`, `??` or `?.`; the look fills the placeholders
    with values that hold no quote and leaves out strings by PowerShell's own rules, and is itself tried
    against each of those planted between any two statements of each Windows block: built, it went out
    of step at the apostrophe in a placeholder and read little of the Windows install line (the third
    review). A PowerShell run keeps the block's own result before its look that no `NERVUS_VERSION` is
    left: built, that look's status hid a block whose last statement failed (the third review). And they
    stop PowerShell's way back part way, by a docker that throws, to see the setting still go; Ctrl+C
    itself, on Windows, is untried.
