# ADR-0036: nervus in Docker Desktop, reachable on the home network

**Status:** Proposed 2026-11-30. **Decided by the operator on 2026-11-30**, in a Claude Code session,
the night the question arose. Question 1 was put first, alone; questions 2 to 4 were then put
together. Each was answered as recommended. **Every question is answered.** The record stays Proposed
until its verification is observed. **Built 2026-11-30**, the order of work's steps 2 to 4, and tried by
tests; what the build chose is under "As built".
**Question 2 decided again, 2026-11-30,** by the operator, after the candidate's third trial (procedure
077 sections 23 and 24): c, no question, in place of a. What was seen, what was weighed and what
follows are under "Decided again, after the third trial"; the order of work's steps 6 to 9 build it.
**Observed 2026-11-30** on the fourth candidate (procedure 077 sections 28 and 29): verifications 1 to
3 and 7 to 10 on a Mac, a Mac refusing Docker its network among them, and 6 on Linux; 4 at the third
trial (section 23). 5, a Windows computer, waits for its visit, and with it this record's acceptance,
at the operator's word.
**Amended 2026-12-03 by ADR-0037** (Accepted, procedure 078): because Connect now pushes over SSH with no
reverse callback, Docker Desktop returns to opening nervus' ports on `127.0.0.1` ("this computer alone")
by default, and `--offer` and the Mac/Windows LAN IP-detection snippets in the release lines are retired;
`--desktop --address <address>`, `setup --new-address <address>`, and the macOS Local Network hint stay.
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

*Recommended: a.* **Decided 2026-11-30: a** ("The home network"). **Decided again the same day: c**, after
the third trial; the recommendation of a was this record's error, as "Decided again" says.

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

## Decided again, after the third trial (2026-11-30)

**What the trial saw** (procedure 077 section 23). In Docker Desktop on a Mac the line listed the
computer's address first, Enter took it, a machine was added and a client ran a command on it, end to
end. Two things this record had not foreseen:

- **On "this computer alone" the web UI still made a machine's line,** naming 127.0.0.1, which on the
  machine it is run on is that machine itself. Nothing said so.
- **A Mac asks, the first time Docker reaches another computer on the network, "Allow "Docker" to find
  devices on local networks?",** and refuses Docker until someone answers. nervus' first login to a
  machine was refused meanwhile, and nervus said the machine had no SSH. The line's code was spent, so
  a new line was needed, and nothing nervus, setup or the guide said named the Mac's question.

**Story.** Someone on a Mac pastes the line and is asked: this computer's address on its home network,
or this computer alone? They are trying nervus on one computer, so they choose the second. nervus comes
up and they sign in. Then nothing can be done with it: no machine can be added, a token needs a machine,
and the page hands them a line that cannot work. That is a problem: setup offered a choice one of whose
answers leads nowhere, and asked the person to know that beforehand.

**Why it leads nowhere there, and not on Linux.** A machine being added reaches nervus where clients do:
its line fetches its script from nervus' client port, and Docker opens that port on the one address
setup chose. On Linux, on this computer alone, the machine nervus runs on can still be added to itself.
In Docker Desktop the computer is no machine for nervus, so nothing can. "This computer alone" was meant
to say where clients are, never to shut out the machines nervus is for; as nervus is built, in Docker
Desktop it did both. Recommending answer a, which kept that choice, was this record's error.

**The decision: c.** In Docker Desktop nervus is set up as it is on a server: on the computer's address
on its network, the one the line found, with no question. "This computer alone" goes there, at setup
and as a place to move nervus to. A token is what keeps a client on another computer from using nervus,
there as on every installation.

**Weighed and set aside:** a port of their own for machines being added, so that on a person's own
computer clients could be kept to that computer while machines are still added. It would serve only
nervus on a person's everyday computer, which the guide already calls the lesser way to run it, at the
cost of a third port to choose, open and explain. Nothing decided here stands in its way later. Also
seen on the way, and built on by nothing here: a machine nervus logs in to sees the computer's address,
though nervus inside Docker Desktop does not (procedure 077 section 24).

**The operator's condition: wherever a person could stumble, nervus, setup and the guide say what is
happening and what to do.** Each of these is a place:

1. **Where nervus will be.** Setup's plan names the address the line found and says who reaches nervus
   there: clients on this computer and on others on its network, and the machines added. The person
   reads it before typing yes.
2. **The line found the wrong address,** as on a computer on two networks, or behind a VPN. The plan
   shows it; answering no changes nothing; and the plan and the guide give the one command that takes
   the right address, typed. Answered yes, nervus is on an address its machines cannot reach, and is
   moved to the right one: the plan, setup's last words, the guide and the web UI say so.
3. **The line found no address,** or one that will not do. Setup stops before anything is made, says
   what was found, that the computer must be on its network when nervus is set up, and to paste the
   line again once it is; and gives the command that takes an address typed.
4. **The computer's address changes.** nervus stops answering until one command is run, and each client
   that reaches nervus by its address is given the new one. Setup's plan says, before yes, that nervus
   stays on its address, what moves it, and, of a laptop that moves between networks, plainly, that
   nervus is better on a computer that stays put; its last words and the guide say that too, and what
   a move costs its clients, as question 4 decided.
5. **The Mac's question about Docker.** Setup's last words on the way to the first machine, and the
   guide, say that a Mac will ask, and to allow it. Where nervus in Docker Desktop cannot reach a
   machine's SSH while adding it, its refusal says what a Mac may have asked, where the Mac keeps that
   setting, and what to do then: add the machine again, by a new line where a line already run is
   spent. A restored nervus has its machines already and meets the question at a client's command,
   whose failure carries no such words; setup's last words at a restore, and the guide, say what that
   looks like.
6. **Beside every line the web UI gives for a machine:** the address of nervus' it names, that it is
   nervus' address now, and that a line made after nervus moves names the new one; where the line names
   nervus by a name, that the machine must be able to look the name up. In the container image, that
   nervus answers on that one address alone, and is moved where the machine cannot reach it there.
   In the container image, where nervus is on this computer alone, as on Linux it still may be, that
   the line works on the machine nervus runs on and no other, and how nervus is moved.
7. **"This computer alone" asked for in Docker Desktop,** by `--this-computer`, by 127.0.0.1 given, or
   as a place to move to: refused, saying why, and what to give.
8. **A machine's line made with no address for the machine.** Elsewhere nervus takes the address the
   line's report comes from. In Docker Desktop every caller reaches nervus from Docker's own address
   (read in the trial's nervus' own audit log, procedure 077 section 25), so there is none to take: the
   page asks for the machine's address there, and makes no line without it, saying why. Found while
   the build was reviewed, and within the operator's condition.

Linux is as it was: its question, `--this-computer`, and the machine itself added there.

## Settled already

Three of these were changed by "Decided again", above, and each says so.

- **One address**, as ADR-0034 question 3 decided: Docker Desktop's choice is between two single
  addresses, the home network's and 127.0.0.1, not every address. *Decided again:* one address still,
  and in Docker Desktop no choice: the computer's on its network.
- **The address is checked as on Linux:** a public one brings ADR-0015's banner on every page and its
  warning at every start, and a declared range quiets it. nervus' two ports are checked there and asked
  for where one is taken (ADR-0035).
- **No machine gets full access in Docker Desktop** (ADR-0034 "As built" item 4): the computer still
  has no machine id to give nervus. Read-only works, and so does read-write on a machine that is not
  nervus' own. It stays tier 3, the person's everyday computer.
- **"This computer alone", chosen, says what it means:** that no other machine can reach nervus, so
  none can be added, and nervus can be looked at but not used with a machine until it is moved.
  *Decided again:* it cannot be chosen in Docker Desktop.
- **Moving between them is `setup --new-address`**, as it moves nervus on Linux: to the computer's new
  address, to its home-network address from 127.0.0.1, or back. *Decided again:* in Docker Desktop, to
  the computer's new address alone, never to 127.0.0.1. Clients change nervus' address in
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

After the third trial, for "Decided again":

6. This record's change.
7. Setup in Docker Desktop: no address question, the found address in the plan; stopped where none was
   found; "this computer alone" refused there, at setup and at a move; the plan's and the last words.
   nervus: its refusal's words where it cannot reach a machine's SSH in Docker Desktop, and the words
   beside a machine's line.
8. The guide, the release page and `CHANGES.md`'s 0.6.0 section.
9. 0.6.0's candidate a fourth time, as step 5; tried again.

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

Verifications 1 and 3 were seen at the third trial (procedure 077 section 23), as they then stood; 2 was
seen by a move alone. "Decided again" changes 1, 2 and 3 and adds 7 to 10:

1. *Changed:* the page's line asks no address question; its plan names the computer's address and who
   reaches nervus there; the rest as before.
2. *Replaced:* **"this computer alone" is refused in Docker Desktop**, by `--this-computer` and by
   127.0.0.1 given, each saying why and what to give, nothing made.
3. *Changed:* `setup --new-address 127.0.0.1` is refused in Docker Desktop, nothing changed; a move to
   an address of the computer's is as seen.
7. **With no address found,** setup in Docker Desktop stops before anything is made, and says to
   connect the computer to its network and paste the line again.
8. **With a Mac refusing Docker its network,** a machine's line fails with words that name the Mac's
   question and where its setting is, and say a new line is needed; allowed, a new line adds it.
9. **Beside a machine's line,** the web UI names nervus' address and says it is nervus' address now.
10. **In Docker Desktop a machine's line is not made without the machine's address,** the page saying
    why; with it, the machine is added.

## As built (2026-11-30)

Built by the order of work's steps 2 to 4, test first, each test seen to fail before the change; step 5,
the candidate again and its trial, is not yet done. These are the choices the build made within the
decisions above, each named here because a later reader could not tell it from the questions alone. An
independent review of the build found faults within items 2, 3, 4, 7 and 8 and in the guide's commands,
fixed the same day, test first, and read into them below, with item 10; a second review, of those fixes,
found faults within items 3, 4, 8, 9 and 10 and in nervus' own words, fixed and read in the same way. A
third review, of the second's fixes, found faults within items 3, 8 and 10 and in nervus' and setup's
own words, fixed and read in the same way.

Items 4 and 5, and what items 1, 2, 6 and 8 say of the question, of an address typed in its place and
of "this computer alone" in Docker Desktop, were built for question 2's first answer; "Decided again"
replaced them, and items 11 to 19 say what was built in their place (2026-11-30, the order of work's
steps 7 and 8). An independent review of that second build found nothing that breaks setup, a restore,
a move or the ports, and nothing changed on Linux, which it compared word for word; it found one place
still without guidance, a wrong address accepted with yes, words that were untrue or misleading in
five places, setup's plan and a restore among them, and tests that did not hold what they claimed.
Fixed the same day, test first, and read into items 11 to 18 below, with item 19, found on the way. A
second review, of those fixes, found a connection that could not be made left out where the machine's
name has more than one address, two places still without the words they needed, the release page out
of step with the rest, and a test that did not reach the form a running nervus shows; fixed and read
in the same way.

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
11. **Setup in Docker Desktop asks no address.** `--desktop --offer=<address>` takes the address the
    line found. The plan, read before yes, says that it is this computer's address on its home network
    as the line found it; who reaches nervus there, in the operator's words, "Clients on this computer
    and on others on your network reach nervus there, and so do the machines you add"; that if it is
    not the address the machines can reach, as on a computer on two networks or on a VPN, the person
    types no and runs setup with the right one, the two commands each alone on its line; and that
    nervus stays on it, as item 8 said, moved only when the home network gives the computer a new
    address or when this turns out to be the wrong one of its addresses, and that nervus is better on a
    computer that stays on one network. The lines are as they were: `--offer` still hands the address
    over, and no line changed. Names are given with `--name`, beside `--address`; none is asked for.
    An address given with `--address` is the person's own, the one the line found or another: the plan
    does not then say to type no (built, it did, where the two were the same and `--yes` left no one to
    type: the review). The two commands setup gives inside its prose, the one that starts nervus again
    and `setup --new-address`, are kept whole on one line, which a test holds; every other command it
    gives is alone on its line.
12. **Every loopback address is refused in Docker Desktop**, 127.0.0.1 among them: `--this-computer`
    with `--desktop`, `--address` and `--new-address`, each with the one reason, that no machine could
    reach nervus there to be added and the computer is not one nervus reaches, and with what to give.
    Item 4's reason for refusing the other loopback addresses, the port check built for 127.0.0.1
    alone, carries nothing now. That check's way for 127.0.0.1 in Docker Desktop, at
    `host.docker.internal` (item 7; ADR-0035 "As built" item 2), is left in place, reached only by
    `setup --ports` on a nervus a candidate set up there; no release did.
13. **With no address offered, setup stops before anything is made**, and at a restore before the
    recovery key is asked for: where the line found none, where it found one that will not do, a
    loopback address among them, and where setup was run by hand with `--desktop` alone. It says why
    none, that nothing was made, that the computer must be on its home network when nervus is set up,
    to connect it and run the line again, and, if it is connected, the two commands that give its
    address, each alone on its line. With `--yes` it says the same. With `--yes` and an address
    offered it still stops, as item 6 built it: without `--yes` the plan shows the address and yes is
    the person's word for it; with `--yes` no one reads the plan.
14. **A restore asks no address either,** and the command its plan and its refusal give is a restore's,
    naming the backup. Where the computer's address is not one the backup's nervus had, its last words
    already give the command that adds it to the certificate. A restore asked for the name the backup's
    nervus had, which sign-in links and passkeys use, and nothing changes that name after setup; with
    nothing asked, its plan says that sign-in links will use the address and that a name is given with
    the address, the command carrying `--name`, to be left out where the backup's nervus had none
    (built, a name was not offered at all: the review). Setup does not read the name from the backup.
15. **A Mac's question about Docker.** Setup's last words in Docker Desktop say, after the step that
    adds machines: that on a Mac, the first time nervus reaches a machine, macOS may ask "Allow
    "Docker" to find devices on local networks?"; to allow it; what fails meanwhile and what nervus
    says then, by Connect or by a line; to add the machine again, by a new line where one was run,
    since a line works once; and where the Mac keeps the answer. Setup cannot tell a Mac from Windows
    there, so the words say "On a Mac", and are written in ASCII. At a restore the words are a restored
    nervus': it has its machines, and meets the question at a client's command, which fails with the
    connection's own error; that failure is not yet seen, and nervus adds nothing to it.
    **nervus' own refusal** adds its words where it runs in Docker Desktop and could make no
    connection to a machine's SSH at all, refused, unanswered or unroutable, told by the error's type
    or its number; not where something answered that was not SSH, where a name did not resolve, or
    where nervus could not read a file of its own (built, every such error brought them, and by a
    line a name that did not resolve sent the person to the Mac: the review). A name with more than
    one address counts, each tried and failed, which asyncio gives as one error with no number (left
    out by that fix: the second review). Of all these only a refused connection has been seen from a
    Mac that refuses Docker; an unanswered or unroutable one is taken for the same, so a server that
    stalls, or a machine given by an IPv6 address from a container that has none, brings the words
    too, which say only that the Mac "may" be refusing. The check of a read-only account for a machine
    described by hand carries the words as well (the second review). In Docker Desktop is told
    as `setup --desktop` leaves it: Docker opens
    nervus' ports (`--published-on`) and there is no machine id to read. By a machine's line the words
    end "make a new line on nervus' Machines page: this one is used"; by an admin login, "add the
    machine again". Tried by tests; on a Mac that refuses Docker its network, not yet (verification 8).
16. **Beside a machine's line the web UI says** that the line reaches nervus at the address named,
    nervus' address now, and that a line made after nervus moves names the new one and this one would
    no longer find nervus; where nervus has a name, its lines name it, and the page says in its place
    that the machine must be able to look the name up and that it must lead to nervus (built, it said
    of a name what holds of an address alone: the review). In the container image, where Docker opens
    nervus' ports on one address, the page says so, and that nervus must be moved where the machine
    cannot reach it there, in place of the older words that another address could be put in the line,
    untrue there. Where that one address is a loopback one, it says that nervus is on this computer
    alone, that the line works on the machine nervus runs on and on no other, and the two commands
    that move nervus. This is told by the address Docker opens the ports on, never by the address the
    browser used (built, a nervus looked at through a tunnel at `localhost` was told to move: the
    review). The line is still made there: on Linux the machine nervus runs on can be added to itself,
    as "Settled already" keeps. By Connect, where the machine could not reach nervus, the outcome adds
    the same in the container image: that Docker opens nervus' ports on one address alone and nervus
    is moved where the machine cannot reach it (the second review: the way offered first said nothing
    of it).
17. **What a move costs, said plainly:** setup's last words and the guide say that each client that
    reaches nervus by its address must then be given the new one, and that nervus is better on a
    computer that stays on one network than on a laptop carried between them.
18. **The guide** gives the command that takes an address typed, for a Mac and for Windows PowerShell,
    each run by the tests in zsh, bash and PowerShell as the guide's other commands are (item 10);
    what setup does with none found; that this computer alone is refused; the Mac's question, where
    setup is described and again where machines are added; and that a restore takes the address the
    line found. The release page's words for its Docker Desktop lines and `CHANGES.md` say the same.
    After the review: what follows a wrong address accepted, and that a move is its cure; the name at
    a restore; and that on Linux the same move takes nervus from this computer alone, which the
    second build's guide had stopped saying.
19. **In Docker Desktop a machine's line needs the machine's address.** nervus there sees every caller
    at Docker's own address, so a report says nothing of where its machine is: the web UI asks for the
    address in its form's words, and refuses to make a line without one; and should a code without an
    address reach nervus there all the same, nervus enrolls nothing and logs in nowhere, saying why.
    Elsewhere the address may be left blank, as before. That refusal comes at the report, after the
    script has changed the machine, which the script then puts back; no release makes such a code,
    the page refusing first. A Linux machine with no machine id for the compose file to mount would be
    taken for Docker Desktop, here as in item 15; none that Docker's own packages support lacks one.

**Stated, not seen,** for the trial and the Windows visit: a Mac that refuses Docker its network, and
nervus' words then (verification 8); what a client's command says there after a restore; whether
Docker Desktop on Windows shows every caller at Docker's own address, which the code takes to be so,
safe either way; and, as before this change, setup's own "ok" lines for nervus' keys end in an
ellipsis that is not ASCII, in a Windows PowerShell 5.1 console too.
