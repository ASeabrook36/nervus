# Installing nervus

**This is an early preview.** One line, from the repository's latest release page, downloads
nervus, checks it, and runs its installer on nervus' machine; or, where Docker runs, sets up its
container image ("In Docker: the container image", after step 2); then, in its web UI, you choose where it runs, give it the machines it reaches, and
set up each client's computer with one line more (ADR-0032). Nothing is cloned anywhere. Plan on
half an hour. The steps are written to
be followed by a person or by their own AI agent, and say at each what should be true before the
next. What the script does is also written out by hand, at the end, for reading or for a Linux it
does not know.

What you will have at the end: nervus running as a service where you chose to run it, an SSH
account it can use on each machine you give it, tokens for your clients, its web UI to switch
clients off and read the audit log, and a backup of itself once a day that only you can open.

## Where nervus may run

Choose this first: it decides how safe nervus is, and you declare it in nervus' setup.

**The one question.** Think of your **everyday computer**: the one where you run Claude Code or
Codex, and where any program you run might turn out to be hostile. **Can a program there get
inside nervus without going through nervus' front door?** The answer is nervus' **tier**
(ADR-0007 decision 2):

- **Tier 1, recommended: nervus lives on a different physical computer from your everyday one.**
  Nothing on your everyday computer can get in. The form it takes there does not matter: a
  container or a VM on a hypervisor host such as Proxmox, or nervus installed straight onto a
  small always-on box (a mini PC, a single-board computer).
- **Tier 2: nervus lives on your everyday computer, under an account of its own** (`nervus`), as a
  system service. Your programs cannot read its files without admin rights: the operating system
  is the wall.
- **Tier 3: nervus lives on your everyday computer, and your own account can get into it.** Run as
  you, in Docker Desktop, or **in a VM your everyday computer hosts** (UTM, OrbStack, Multipass,
  Parallels, VMware). That last one looks like a machine of its own and is not: the VM is a program
  running as you, and its disk is a file in your home folder, so anything running as you can open
  that file or take over the VM.

So **which computer hosts nervus decides the tier**, not whether it is a VM or a container:

| nervus runs as | on a separate computer | on your everyday computer |
|---|---|---|
| a VM | tier 1 | tier 3 |
| a container | tier 1 | tier 3 |
| a service under its own `nervus` account | tier 1 | tier 2 |
| a program run as you | — | tier 3 |

**What this preview supports** (ADR-0023):

| where | tier | in this preview |
|---|---|---|
| Linux on a separate computer: a VM or container on a hypervisor host, or a small box | 1 | **yes, recommended** |
| Linux on your everyday computer, under nervus' own account | 2 | yes |
| Linux in a VM your everyday computer hosts | 3 | yes; declare it as tier 3 |
| macOS natively | 2 or 3 | not yet: on a Mac, the container image in Docker Desktop, or Linux in a VM the Mac hosts, tier 3 |
| Windows | 3 | in Docker Desktop, with the container image (ADR-0032 question 12, ADR-0034) |
| a container image | 1 or 3 | yes, from this release (ADR-0034): Linux with Docker on a separate computer, tier 1; Docker Desktop on your everyday computer, tier 3 |

**Never give nervus root on the machine it runs on.** If nervus' own machine is also one of the
machines it reaches, with root (full access: nervus' read-write account and its `sudo`, step 3), then any agent can, through
nervus itself, read nervus' SSH key, its tokens and its audit log, and reach every other machine
as nervus. So do not put nervus on a server you also want agents to work on, unless that server is
not one of nervus' hosts, or is added read-only or standard: nervus refuses full access to its own
machine (ADR-0024).

**Nor full access to the machine underneath nervus.** If nervus runs as a VM or container, the
machine that hosts it can stop it and rewrite its disk, the audit log included. nervus cannot tell
which machine that is, so it cannot refuse: the Machines page asks you when you choose full access.
Add the host read-only or standard, and keep any hypervisor connection away from nervus' own guest,
as the `proxmox` tool does. nervus' audit log is out of every client's reach without that, and
needs no copy anywhere else (ADR-0007 decision 8, as ADR-0025 amended it).

## What you need

- **A machine for nervus, where the table above says**: on a separate computer, a small container
  or VM is enough. Linux with systemd, and Python 3.11 or later; tested on Debian 13 with Python
  3.13, Ubuntu 24.04 with Python 3.12 and Ubuntu 26.04 with Python 3.14. Root there, once, to run
  the installer. A machine with no Python at all, as a small container can be, is asked first
  whether the installer may install it, where the machine has `apt-get`.
- **Nothing to copy there first.** The release page's line downloads the release itself, with
  `curl`; a minimal machine with no `curl`, as a fresh Debian container is, installs it first, in a
  root shell: `apt-get update && apt-get install -y curl`. A clone of this repository works too,
  and so does an archive of it ("By hand"): the installer installs exactly the committed tree it sits
  in.
- **An admin login on each machine nervus will reach, once**: root's, or an account that can use
  `sudo`, with its password, given in the web UI (step 3); or root there, to run one line
  instead. Linux with an SSH server; nervus installs what else the level needs, `tmux` for
  background jobs, and, by the login, `curl` where the machine has none. After that nervus needs
  no password anywhere, and keeps none.
- **SSH from nervus' machine to each of them.**
- **A client:** Claude Code, Codex or Cursor (`docs/clients.md`).
- **A place to keep the recovery key**, which opens nervus' backups: a password manager, or paper.

Commands below marked **on nervus** run on nervus' machine; **on a host**, as root on a machine
nervus will reach.

## 1. Make nervus' machine

**Tier 2, on your everyday Linux computer:** nothing to make; the installer gives nervus its own
account there. Go on to "Decide how clients will reach it".

Otherwise, a small unprivileged container or VM: one CPU and 512 MB of memory is plenty. On Proxmox, an
LXC container from the Debian 13 template works; give it **nesting** (`--features nesting=1`),
or systemd 257 inside it starts degraded and the service's sandboxing fails with it.

Make sure it starts on boot.

**Decide how clients will reach it, before step 2: by a name, or by its address.** Clients reach
nervus over HTTPS, which checks that nervus' certificate is for the name or address they asked
for. The certificate holds the names the installer is given, and its issuer can vouch for no
other DNS name, so a name must be chosen first. An address can be added later (see "If nervus'
address changes"). Whichever you choose, **reserve nervus' address in your router** (a fixed DHCP
lease), so it stays put.

- **By name, where your network can give it one.** A new machine taking an address by DHCP
  usually has no name your other machines can find, and a `.local` name does not cross a VPN.
  Either a DNS record on your router, which every machine on your network then finds, or a line in
  `/etc/hosts` on each client machine (macOS or Linux), replacing the address and name:

  ```bash
  sudo sh -c 'printf "%s %s\n" "<nervus' address>" "<nervus' name>" >> /etc/hosts'
  ```

  Check from each client machine: `dscacheutil -q host -a name <nervus' name>` on macOS, or
  `getent hosts <nervus' name>` on Linux, prints nervus' address.
- **By address, where nothing answers for a name.** Nothing to set up on any client: use
  `https://<nervus' address>:8000/mcp` wherever this guide and `docs/clients.md` say
  `<nervus' name>`, with nervus' port for clients in place of 8000 if the installer chose another
  ("If a port nervus uses is taken", step 2). The installer names the machine's own addresses in the
  certificate.

Only nervus' own machine needs either: the VMs and hosts it reaches are reached through nervus,
never by name from a client.

## 2. Run the installer

**On nervus**, paste the install line from the latest release's page, on this repository's
Releases. It has this form, with the release's number and its SHA-256 written in:

<!-- install:release -->
```bash
curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | sha256sum -c - && tar -xzf nervus-<number>.tar.gz && cd nervus-<number> && sudo ./install.sh
```

It downloads the release, checks that its SHA-256 is the one the page names, so a file that is not
that one is refused before anything is unpacked or run, unpacks it into a folder of its own,
`nervus-<number>`, and runs the installer from there. Nothing is piped into a shell. In a root shell,
as on a fresh container with no `sudo`, the page gives the same line without `sudo`. The hash proves
the file is whole and the one the page names; it does not protect against someone who controls the
repository's account (ADR-0032 question 1).

**The installer asks which address and names your clients and machines will use** to reach nervus:
it lists this machine's own addresses and its hostname, and you type their numbers, or an address
or a name of your own. Enter alone takes the first address. Give an address, and the names too if
your network gives nervus one ("Decide how clients will reach it", step 1); the first name given is
the one sign-in links use. In a script, or to say it in the command, give them instead, which skips
the question; from a clone, in its folder:

<!-- install:installer -->
```bash
cd <your copy of this repository> && sudo ./install.sh --address <nervus' address> --name <nervus' name>
```

Leave out `--name` if your network gives nervus none; `--name` may be given more than once. With
`--yes`, which answers the plan's question, give `--address` too: there is no one to ask.

**If a port nervus uses is taken** (ADR-0035). nervus listens on two ports: 8000, for clients and
machines, and 8443, for its web UI. Before its plan the installer checks that both are free on the
machine, and asks nothing where they are. Where another program holds one, it says which and offers
the first free port after it, Enter taking it, or you type another. Every line and link nervus gives
then names the port chosen, and upgrades keep it. To choose them in the command, give them to it:

```bash
sudo ./install.sh --address <nervus' address> --client-port <port> --ui-port <port>
```

A port given that is taken stops the installer before it changes anything, naming it, and so does a
taken one with `--yes` and none given. The two differ, each from 1024 to 65535. Then:

- It reads the machine first and changes nothing if anything it needs is missing (it names what),
  if your clone has uncommitted changes, or if nervus is already installed there, when it says which
  release runs and how to upgrade ("Upgrading"). Where `apt-get` exists, it installs what is missing
  itself.
- If it stops partway, it says so and gives the commands that remove what it made, so that you can
  put right what stopped it and run it again. Run again before that, it says the same.
- It shows what it will do and waits for `yes`.
- It installs nervus as the hand steps below do: its own account, the code and its venv, its
  folders, its SSH key, its TLS certificate for the address and names given and the machine's own
  addresses, its service, and its off switch, with no hosts and no tokens yet. Then it starts it.
- It makes **the recovery key** every backup of nervus is locked to (ADR-0027), and prints its
  private half **once**, after "nervus is installed and running". Keep it in a password manager or
  on paper, never on nervus' machine and never on a machine a client reaches at full access. It is
  the only thing that opens a backup: nervus keeps the public half, which can lock a backup but not
  open one. Lose it and every backup is lost with it; "Backups" below says how to make a new one.
- It sets up a backup once a day (`nervus-backup.timer`).
- It ends by printing **nervus' key**, as `sha256//…`: the Machines and Clients pages show it
  above each line they give, and you check there that it is this one before you run a line. Keep
  it, with **the root certificate's SHA-256**, which a clone's `tools/nervus-trust` compares. It also
  prints a sign-in link for the web UI.

`systemctl status nervus` then shows it active, and `journalctl -u nervus -n 20 --no-pager` shows it
serving on port 8000 (clients) and 8443 (web UI), or on the ports chosen in their place.

## In Docker: the container image, in place of steps 1 and 2

nervus also comes as a container image (ADR-0034), made by GitHub at each release for Intel/AMD and
64-bit ARM from the release's own tree, and kept in GitHub's registry: the same release as the
download, another way onto it. Where it may run is as the table above says:

- **On a separate Linux computer with Docker, tier 1**: Docker Engine 28 or later with Compose 2.20
  or later, from Docker's own packages (Docker's documentation, "Install Docker Engine"). Before
  Engine 28, other machines on the network could route to a container's own address, past nervus'
  ports opened on one address alone; the Linux lines ask Docker its version first, and stop below 28.
  Whoever can run `docker` there is root there, as the installer's root is.
- **On your everyday computer, tier 3**: Docker Desktop on a Mac or a Windows computer. nervus' ports
  are opened on one address of that computer's (ADR-0036): its address on its home network, where
  clients on that computer and on others on the network reach nervus, and so do the machines you add.
  Never on that computer alone, 127.0.0.1: no machine could then reach nervus to be added, and the
  computer itself is not one nervus reaches. What keeps a client on another computer from using nervus
  is its token, there as everywhere. nervus there is better on a computer that stays on one network
  than on a laptop carried between them: away from home it cannot be reached, and when the computer's
  address changes it does not answer until it is moved ("If the machine's address changes", below).
  Docker Desktop has no machine id to give nervus, so nervus there cannot tell which computer it runs
  on, and gives no machine full access (ADR-0024 question 6); read-only works. For full access, run
  nervus on a separate computer.
- Podman, Docker's main alternative, is not tried. A nervus that makes VMs on a Proxmox host is the
  installer's ("A Proxmox host").

**Paste the Docker line from the release page**, from your home folder. On Linux it has this form,
with the release's number, its SHA-256 and the image written in:

<!-- install:docker -->
```bash
engine=$(docker version --format '{{.Server.Version}}') && { [ "${engine%%.*}" -ge 28 ] 2>/dev/null || { echo "nervus needs Docker Engine 28 or later, and this machine has $engine: install Docker's own, https://docs.docker.com/engine/install/" >&2; false; }; } && mkdir -p ~/nervus && cd ~/nervus && curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | sha256sum -c - && tar -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml && rm nervus-<number>.tar.gz && { [ -e .env ] || printf 'NERVUS_IMAGE=%s\n' '<the image>' > .env; } && docker volume create nervus-data && docker compose run --rm setup && docker compose up -d --wait
```

It stops unless Docker is 28 or later, before anything is downloaded or written, saying how to get
Docker's own; where Docker does not answer, it stops with what Docker said. Then it makes the folder
`nervus`, downloads the release and checks its SHA-256 as the install line does,
takes the release's `compose.yaml` alone out of it, writes the image's registry path into `.env`,
makes nervus' storage, the Docker volume `nervus-data`, and runs **setup**, once, in the terminal.
Setup asks, as the installer does, which address and names your clients and machines will use; one
address, which Docker opens nervus' two ports on, and no other: never every address of the machine,
where Docker's rules would come before its own firewall. It checks that nervus' two ports, 8000 and
8443, are free on that address, and where another program holds one, says which and offers the first
free port after it, Enter taking it, as the installer does (step 2); in Docker Desktop it asks the
computer itself. It shows its plan and waits for `yes`; makes
nervus' keys and its certificate, and the **recovery key**, whose private half it shows **once**,
there, as the installer does (step 2), and Docker logs nothing setup prints; writes `.env` beside the
compose file, so that nothing is edited by hand; and ends with nervus' key, the root's fingerprint
and a sign-in link. Then `docker compose up -d --wait` starts nervus and waits until it answers its
clients. Started before setup, nervus refuses, saying to run it.

Where `docker` needs `sudo`, the release page gives the same line with it. On a Mac, in Docker
Desktop, the line checks the file with `shasum`, then finds this computer's address on its home
network, the address of the network interface its default route uses (`route -n get default`, then
`ipconfig getifaddr`), and runs `setup --desktop`, handing it that address with `--offer`:

<!-- install:docker-mac -->
```bash
mkdir -p ~/nervus && cd ~/nervus && curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | shasum -a 256 -c - && tar -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml && rm nervus-<number>.tar.gz && { [ -e .env ] || printf 'NERVUS_IMAGE=%s\n' '<the image>' > .env; } && docker volume create nervus-data && nervus_address=$(ipconfig getifaddr "$(route -n get default 2>/dev/null | awk '/interface:/ {print $2; exit}')" 2>/dev/null || true) && docker compose run --rm setup --desktop --offer="$nervus_address" && docker compose up -d --wait
```

On Windows, in Docker Desktop, the page gives it for PowerShell, in the folder `$HOME\nervus`. It
finds this computer's address on its home network as the IPv4 address of the interface its default
route uses: of the IPv4 default routes (`Get-NetRoute`), the one with the lowest metric, its route's
and its interface's (`Get-NetIPInterface`) together, as Windows chooses, on a network adapter that is
connected (`Get-NetIPConfiguration`):

<!-- install:docker-windows -->
```powershell
New-Item -ItemType Directory -Force "$HOME\nervus" | Out-Null; Set-Location "$HOME\nervus"; curl.exe -fsSLO '<the release's download folder>/nervus-<number>.tar.gz'; if ($LASTEXITCODE) { throw 'the download failed' }; if ((Get-FileHash nervus-<number>.tar.gz -Algorithm SHA256).Hash -ne '<its SHA-256>') { throw 'nervus-<number>.tar.gz is not the file this page names' }; tar.exe -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml; if ($LASTEXITCODE) { throw 'nervus-<number>.tar.gz could not be unpacked' }; Remove-Item nervus-<number>.tar.gz; if (-not (Test-Path .env)) { Set-Content -Encoding ascii .env 'NERVUS_IMAGE=<the image>' }; docker volume create nervus-data | Out-Null; if ($LASTEXITCODE) { throw 'Docker could not make nervus storage: is Docker Desktop running?' }; $nervusAddress = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceMetric } | ForEach-Object { Get-NetIPConfiguration -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue } | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress } | Select-Object -First 1; docker compose run --rm setup --desktop "--offer=$nervusAddress"; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

**In Docker Desktop**, setup runs in Docker Desktop's own virtual machine, and cannot see the
computer's addresses. So it asks no address: it takes the one the line found, this computer's address
on its home network, and its plan names it and says who reaches nervus there, before you type `yes`.
Each machine is added by a line that reaches nervus at that address, and a client's token needs a
machine, so the computer must be on its home network when nervus is set up.

**If the plan names the wrong address**, as it may on a computer on two networks, or on a VPN, whose
address the line can find in place of the home network's: type `no`, which changes nothing, and run
setup with the right one, `setup --desktop --address <this computer's address>`, then start nervus.
A Mac's Wi-Fi settings show the address, under Details; on Windows, `ipconfig` does. If you typed `yes`
to the wrong address, nervus is set up there, where your machines cannot reach it: a machine's line
fails at `curl`, and Connect says the machine could not reach nervus. Setup is not run again then;
move nervus to the right address ("If the machine's address changes", below). To give the address at
setup, on a Mac:

<!-- install:docker-desktop-address -->
```bash
cd ~/nervus && docker compose run --rm setup --desktop --address <this computer's address> && docker compose up -d --wait
```

On Windows, in PowerShell:

<!-- install:docker-desktop-address-windows -->
```powershell
Set-Location "$HOME\nervus"; docker compose run --rm setup --desktop --address <this computer's address>; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

- **If the line found no address** where it looks, an IPv4 address on a connected network adapter
  that the computer's default route uses, setup makes nothing, and says so: connect the computer to
  its home network and paste the line again, or, if it is connected, give its address with the
  command above.
- **`setup --desktop --this-computer`, and 127.0.0.1 given as its address, are refused**, each saying
  why: this computer alone is not offered in Docker Desktop.
- **On a Mac, macOS may ask, the first time nervus reaches a machine:** "Allow "Docker" to find
  devices on local networks?" Allow it. Until you do, the Mac refuses Docker, nervus cannot reach the
  machine, and adding it fails, nervus saying that nothing answers SSH there, or that the machine has
  no SSH. Then add it again; if you were adding it by a line run on it, make a new line then: a line
  works once. The Mac keeps your answer in System Settings, Privacy & Security, Local Network, where
  Docker can be turned on later. A restored nervus meets it at a client's first command, which fails
  with a connection error until you allow it.

nervus' ports are checked at that address. **Windows' own firewall may ask**, the first
time nervus starts there, whether Docker Desktop may be reached from the network: allow it on private
networks, and if Windows has your home network as Public, as it marks a network it has just joined, set
it to Private in Windows' network settings; never allow it on public ones. This is yet to be seen on a
Windows computer.

On Linux, `setup --this-computer` opens the ports on 127.0.0.1 alone, and `setup --address <nervus'
address> --name <nervus' name>` skips the question. `--client-port <port>` and `--ui-port <port>` give
nervus' ports in place of 8000 and 8443, as for the installer. Then go on with step 3. **What is different from
the installer**, in the folder `nervus` (`cd ~/nervus`; in PowerShell, `Set-Location "$HOME\nervus"`), where
each of these commands is run as written, in a Mac's Terminal and in Windows PowerShell too:

- **nervus-ctl** runs inside nervus' container: `docker compose exec nervus nervus-ctl <command>`
  wherever this guide says `sudo nervus-ctl <command>`. While nervus does not start, run it in a
  container of its own: `docker compose run --rm ctl <command>`. Docker logs neither's output, which
  can be a sign-in link or the recovery key.
- **nervus' log** is Docker's: `docker compose logs nervus`.
- **Backups** go into the folder `backups`, beside `compose.yaml`, once a day, made by a second small
  container, `backup`, with no network. They are kept as "Backups" says. On Linux they are nervus'
  account's: copy them with `sudo`. A backup on the same computer does not survive that computer:
  copy them off it. Check one with the recovery key: `docker compose exec nervus nervus-ctl backup
  --check <its name>`.
- **nervus' storage**, the volume `nervus-data`, holds its keys, its database and its audit log. It
  is made outside compose, so `docker compose down -v` leaves it, and the backups too. `docker
  volume rm nervus-data` removes nervus itself, and every client's trust with it.
- **Never give nervus Docker's socket**, nor open its ports another way.

**Upgrading**: the release page's Docker upgrade line, of this form, puts the new release's
`compose.yaml` in place, then runs Docker's own two commands:

<!-- install:docker-upgrade -->
```bash
engine=$(docker version --format '{{.Server.Version}}') && { [ "${engine%%.*}" -ge 28 ] 2>/dev/null || { echo "nervus needs Docker Engine 28 or later, and this machine has $engine: install Docker's own, https://docs.docker.com/engine/install/" >&2; false; }; } && cd ~/nervus && curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | sha256sum -c - && tar -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml && rm nervus-<number>.tar.gz && docker compose pull && docker compose up -d --wait
```

On a Mac, in Docker Desktop, it checks the file with `shasum`, and asks Docker no version:

<!-- install:docker-upgrade-mac -->
```bash
cd ~/nervus && curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | shasum -a 256 -c - && tar -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml && rm nervus-<number>.tar.gz && docker compose pull && docker compose up -d --wait
```

On Windows, in PowerShell:

<!-- install:docker-upgrade-windows -->
```powershell
Set-Location "$HOME\nervus"; curl.exe -fsSLO '<the release's download folder>/nervus-<number>.tar.gz'; if ($LASTEXITCODE) { throw 'the download failed' }; if ((Get-FileHash nervus-<number>.tar.gz -Algorithm SHA256).Hash -ne '<its SHA-256>') { throw 'nervus-<number>.tar.gz is not the file this page names' }; tar.exe -xzf nervus-<number>.tar.gz --strip-components=1 nervus-<number>/compose.yaml; if ($LASTEXITCODE) { throw 'nervus-<number>.tar.gz could not be unpacked' }; Remove-Item nervus-<number>.tar.gz; docker compose pull; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

As it starts on the new release, before anything else uses its database, nervus makes a backup by
itself, kept as the installer's is. Without that backup it does not start, and says why and how to go
back. If the new release does not come up, `--wait` says so; the release page gives the line that runs
the release before again, with its number, on Linux and on a Mac:

<!-- install:docker-back -->
```bash
cd ~/nervus && NERVUS_VERSION=<its number> docker compose up -d --wait
```

In PowerShell:

<!-- install:docker-back-windows -->
```powershell
Set-Location "$HOME\nervus"; try { $env:NERVUS_VERSION='<its number>'; docker compose up -d --wait } finally { Remove-Item Env:NERVUS_VERSION }
```

Going back keeps the backup made before the release that failed, which a restore would need, and it
stays, whatever fails after, until nervus is seen up on a later upgrade, as the installer keeps it after
`--back`. The release before runs until `docker compose up` is next run without naming it, which starts
the newer one again.

**Restoring** a backup onto a fresh machine: copy the backup into `nervus/backups` in your home
folder (on Windows, `$HOME\nervus\backups`), then paste the Docker line; answer what setup asks, and
at its plan type `no`. Then, with the backup's name, on Linux:

<!-- install:docker-restore -->
```bash
cd ~/nervus && docker compose run --rm setup --restore <the backup> && docker compose up -d --wait
```

On a Mac, in Docker Desktop, the restore runs setup with `--desktop`, handing it this computer's
address on its home network as the Docker line finds it:

<!-- install:docker-restore-mac -->
```bash
cd ~/nervus && nervus_address=$(ipconfig getifaddr "$(route -n get default 2>/dev/null | awk '/interface:/ {print $2; exit}')" 2>/dev/null || true) && docker compose run --rm setup --restore <the backup> --desktop --offer="$nervus_address" && docker compose up -d --wait
```

On Windows, in PowerShell:

<!-- install:docker-restore-windows -->
```powershell
Set-Location "$HOME\nervus"; $nervusAddress = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceMetric } | ForEach-Object { Get-NetIPConfiguration -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue } | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress } | Select-Object -First 1; docker compose run --rm setup --restore <the backup> --desktop "--offer=$nervusAddress"; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

On Linux it asks for the address, as at setup, and for the name the backup's nervus had, if it had one;
in Docker Desktop it takes the address the line found, as at setup, and asks for no name: sign-in links
then use the address. If the backup's nervus had a name, which sign-in links and passkeys use, type `no`
at the plan and run the command the plan gives, which carries `--address <this computer's address> --name
<its name>`; the recovery key is then asked for once more.
Then it asks for the recovery key, once, before its plan, and opens the backup with it
to read the ports the backup's nervus was on, which its clients use: setup starts from those, and asks for
another only where one is taken. It puts back the backup's keys, database and audit log, and nervus starts
in lockdown, as "Backups" says of a restore.

**If the machine's address changes**, setup moves nervus to the new one: it checks nervus' ports on the
new address, asking for another where one is taken there, adds the address to nervus' certificate, from
the same issuer, so every client keeps the root it saved, and opens the ports there:

<!-- install:docker-new-address -->
```bash
cd ~/nervus && docker compose run --rm setup --new-address <nervus' new address> && docker compose up -d --wait
```

On Windows, in PowerShell:

<!-- install:docker-new-address-windows -->
```powershell
Set-Location "$HOME\nervus"; docker compose run --rm setup --new-address <nervus' new address>; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

**In Docker Desktop, nervus stays on the address it was set up on** (ADR-0036), and is never moved to
whatever network the computer is on. Away from the home network, as in a café, clients and machines
cannot reach it. Back on the home network with the same address, nothing needs moving; if clients
cannot reach nervus, start it again, whether it was not started meanwhile or still runs but cannot be
reached, on a Mac:

<!-- install:docker-start-again -->
```bash
cd ~/nervus && docker compose up -d --force-recreate --wait
```

On Windows, in PowerShell:

<!-- install:docker-start-again-windows -->
```powershell
Set-Location "$HOME\nervus"; docker compose up -d --force-recreate --wait
```

Started while the computer lacks that address, nervus does not start. At `docker compose up`, Docker
Desktop says why, on a Mac in these words: `ports are not available: exposing port TCP
<address>:<port> -> 127.0.0.1:0: listen tcp4 <address>:<port>: bind: can't assign requested
address`; Windows' words are not yet seen. Started by Docker Desktop or the computer restarting, it is
simply not started, and clients cannot reach it until it is started again, as above.

**Move it only when the home network gives the computer a new address**, or where it was set up on
the wrong one of the computer's addresses: with the new-address lines
above, the first on a Mac, the second on Windows. A Mac's Wi-Fi settings show the address, under Details; on Windows,
`ipconfig` does: the IPv4 Address of the adapter on the home network, Wi-Fi or Ethernet, not a VPN's.
In Docker Desktop nervus is never moved to 127.0.0.1, this computer alone, which setup refuses there.
On Linux, the same lines move nervus from this computer alone, 127.0.0.1, to an address of the
machine's, as when another machine is to be added, or back.
Each client that reaches nervus by its address must then be given the new one, in its own settings
(`docs/clients.md`); machines added keep nothing that names it, but must reach nervus at its new
address. So that it never needs moving, have your router keep this computer's address: most routers
call that a DHCP reservation, in their settings. nervus is better on a computer that stays on one
network than on a laptop carried between them.

**To move nervus to other ports**, as when another program needs one of them (ADR-0035), setup asks
for each, Enter keeping the one nervus is on, or takes `--client-port <port>` and `--ui-port <port>`,
checks the new ones are free, and opens them in place of the old:

<!-- install:docker-ports -->
```bash
cd ~/nervus && docker compose run --rm setup --ports && docker compose up -d --wait
```

On Windows, in PowerShell:

<!-- install:docker-ports-windows -->
```powershell
Set-Location "$HOME\nervus"; docker compose run --rm setup --ports; if (-not $LASTEXITCODE) { docker compose up -d --wait }
```

Each client then changes the port in nervus' address, in its own settings; machines enrolled need
nothing. Its certificate does not change: it names addresses and names, not ports.

## 3. Sign in, choose the tier, and add the machines nervus reaches

**Sign in to the web UI** with the link the installer printed, in a browser on your network. It
works once, within 5 minutes; **on nervus**, `/opt/nervus/.venv/bin/nervus-ctl signin` prints
another.

**Then make a passkey**, so that signing in takes the address and one touch (ADR-0033). A passkey
needs two things a link does not:
- **A name for nervus**, not a bare address: the one its `--ui-url` gives, which the installer's
  `--name` sets. Where `--ui-url` is an address, the pages offer no passkey.
- **A browser that trusts nervus' root**: a browser turns passkeys off on a page whose certificate
  it does not trust. `tools/nervus-trust` and the laptop's line (see "Connect your clients") each
  print the one command that makes your account trust it, and the command that undoes it.

Signed in at that name, open **Passkeys** at the top of any page, name the passkey, and press
**Make a passkey**. From then on, **Sign in with a passkey** on the signed-out page is all it takes.
The link still works, and is the way back in if the passkey is lost; Remove, beside each passkey,
asks once more before it removes it.

**Choose nervus' tier** on the setup page, the first page you see (ADR-0015). Until you do, every
other page waits; your clients are not held back. The page says first what nervus does not defend
against, then asks which tier this installation is ("Where nervus may run"). nervus takes your word
for it and shows the tier at the top of every page, in its log at every start, and in `nervus-ctl
status`. If you move nervus, change it there.

The page also says which of the addresses nervus listens on look public. **Never forward a port on
your router to nervus**: nervus cannot see a forwarded port, so no warning can tell you about one;
to reach it from outside, use an overlay network such as Tailscale or WireGuard. If an address looks
public but the internet cannot reach it, because your network uses such addresses inside, declare
its range internal on the same page: the warning at the top of every page becomes a note naming
your declaration. An address in no declared range is still warned about.

Then, for each machine, on the UI's **Machines** page (ADR-0024, ADR-0026):

1. **Give it a name**, which your tokens will use, and **choose its level**:

   | level | what nervus can do there | what stops it doing more |
   |---|---|---|
   | read-only | read, and run programs, but not change any file outside its own folder `~/.nervus` | the machine's kernel (bubblewrap) |
   | standard | change only what its own account owns | no `sudo` |
   | full | anything, with `sudo` and no password | nothing |

   Read-only is the default. It means exactly what it says: nervus can still read anything its
   account can read, run programs, and reach the network from there; it cannot change the
   machine's files. Full makes nervus root-equivalent there; never choose it for the machine nervus
   runs on, which nervus refuses anyway ("Where nervus may run").

   **Two accounts** (ADR-0031). At standard or full nervus makes two accounts on the machine: a
   read-write one, `nervusagent`, at the level you chose, and a read-only one,
   `nervusagent-readonly`, kept read-only by the machine's kernel as a read-only machine's is. Each
   client is then read-only or read-write there, chosen when you issue its token (step 4). At
   read-only, the read-only account alone. The page fills in both names; you may give others,
   such as an account that is there already, and the page asks first: **such an account is used as
   it is, and its own SSH keys are replaced by nervus' line**, so whoever logged in to it with a
   key, you too, no longer can. nervus never uses root or one of the machine's own system accounts.
   Where the read-only account's sandbox cannot start (no bubblewrap, or no user namespaces), a
   machine at standard or full is added with its read-write account alone, and the script and the
   page say why; no client can be read-only there until you add it again.
2. **Give the address**: the name or address nervus connects to. nervus' machine looks a name up
   in your network's DNS, as your other machines do; a `.local` name works only where nervus'
   machine runs mDNS (on Debian, `avahi-daemon` and `libnss-mdns`). On a network that hands out
   addresses, give the machine a name or a reserved address first; if it moves, the page lets you
   change it.
3. **Connect.** nervus connects to the machine's SSH server and shows the key it answered with,
   before you give it anything. If you have logged in to the machine before, check the key with
   either of these: the first on a computer that has logged in to it, the second on the machine
   itself.

   <!-- install:fingerprint -->
   ```bash
   ssh-keygen -lF <the machine's address>
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Each prints a `SHA256:` fingerprint, which must be the one the page shows. nervus shows the
   machine's ed25519 key, the one these name; a machine with none shows another type, and the page
   names the file to check in place of the second's. nervus sends your login only to the machine
   holding that key. If it does not match, stop: something else may be
   answering at that address.
4. **Log in once**, as root or as an account that can use `sudo`, with its password. nervus logs
   in, becomes root, directly or with `sudo` and that password, and runs its enrollment script
   there, the same script the line below runs: nervus' accounts, each with exactly nervus'
   line, the level, and the machine's SSH host keys sent back to nervus, which logs in as each
   account, checks it, and only then adds the machine. A page shows each step as it happens, then the outcome, and the machine
   is in the list. Leaving that page does not stop it; Machines shows what became of it.

   **What nervus keeps:** the account name, in its audit log and beside the one-time code it made;
   never the password, which it holds in memory for that one enrollment. Whoever controls nervus
   at that moment could see it. If the host keys the machine sends back do not include the one
   that answered the login, something between nervus and the machine may have answered instead:
   nervus refuses it, the script puts back everything it changed, and the page tells you to change
   that password.

**In Docker Desktop on a Mac, the first machine may fail to be added**, by Connect or by its line,
nervus saying that nothing answers SSH at the machine, or that it has no SSH: macOS first asks whether
Docker may find devices on local networks, and refuses Docker until you allow it ("In Docker", above).
Allow it, then Connect again, or make a new line. nervus' own words say so there.

### Advanced: one line run on the machine yourself

Use it instead of Connect where the machine takes only SSH keys, no password; where only `su`
reaches root there; where you do not trust the network between nervus and the machine (Connect
trusts the first key it is shown, and the password passes through nervus); or where you want to
read the script before it runs. On the Machines page, give the name and level, and choose
**Advanced: a line to run on the machine yourself**. The address may be left blank here, to use
the one the machine reaches nervus from. Not in Docker Desktop, where nervus sees every caller at
Docker's own address: there the page asks for the machine's address. The page shows one line, once,
and says where the line reaches nervus: at nervus' address as it is at that moment, or by nervus'
name. A line made after nervus moves to another address names the new one. **On the machine**, run
it:

<!-- install:enroll -->
```bash
curl -fsSk --pinnedpubkey 'sha256//<nervus' key>' 'https://<nervus>:8000/enroll/<one-time code>' | sudo sh
```

In a root shell, as on a machine with no `sudo`, end it with `| sh` instead. It fetches nervus'
enrollment script, refusing any server whose key is not nervus' (`-k` only stops curl asking the
machine's own certificate authorities, which do not know nervus'), and runs it as root. The page
shows the key the line checks: it is the one the installer printed as nervus' key, so if they
differ, stop. Beneath the line, the page shows the script itself, for you to read first if you
want to. Nothing in it runs until all of it has arrived: everything below its values is one
function, called on its last line, so a download cut partway changes nothing. It makes nervus' accounts, each
with exactly nervus' line, sets up the level (installing bubblewrap for the read-only account, and
`sudo` for full, with `apt-get` if missing, and `tmux` for background jobs at every level), and
sends the machine's SSH host keys back to nervus. Where the machine's AppArmor keeps bubblewrap from
making user namespaces, as Ubuntu 24.04's does (26.04 lets it through, by a profile of Ubuntu's own),
it also gives nervus its own copy of bubblewrap, which only the read-only account may run, an
AppArmor profile letting that copy alone make them, and an apt hook keeping the copy up to date
(ADR-0024 question 9); removal takes all three off. nervus then logs in with those keys as each
account, checks it, and only then adds the machine. The script ends by saying so, and the Machines page lists it.
The line works once, within 15 minutes; the script checks its code first, so a used or expired one
changes nothing, and curl says the URL returned error 404. If anything fails, the script says why, and
you make a new line. If nervus does not add the machine, or the script stops before it is done (Ctrl-C
included), it puts back everything it changed as it was: each account's SSH keys and sudoers line,
nervus' read-only shell, and its copy of bubblewrap. It deletes the accounts it made, and leaves the
packages it installed. So a failed attempt to change a machine's level leaves nervus the access it
had there (ADR-0031 question 12). At full, on the machine nervus runs on, it refuses before changing
anything.

**What a machine needs:** Linux with an SSH server. For the line, also `curl`, which fetches
the script; by Connect, nervus installs `curl` itself where it is missing and the machine has `apt-get`,
and says so among its steps. For Connect, also a password login
over SSH for root or for an account that can use `sudo`; most machines refuse root's password over
SSH (OpenSSH's `PermitRootLogin`), so an account with `sudo` is the usual one. A machine you would
rather set up yourself is done by hand ("By hand: a machine nervus reaches"); a Mac is not covered
yet.

**This needs nervus over HTTPS**, as the installer sets it up: the machine checks nervus' key
before it runs anything nervus sends. Over plain HTTP the page says so, and neither connects nor
makes commands.

**Later:**
- **To reinstall a machine, or change its level**, add it again under its name, by Connect or the
  line. Don't remove it first: the tokens that name it keep reaching it. If the change gives
  tokens something new (a higher level, or a name a removed machine had), the page lists them and
  asks you to type the name. **A machine added before 0.3.0** has one account, `agent`, and no
  read-only one; adding it again gives it both, and takes nervus' line, and its sudoers line, off
  `agent`.
- **A machine described by hand**, in nervus' inventory rather than added here, gains a read-only
  account from the Machines page too: beside it, give the account's name, or keep nervus', and
  the page shows a line like the one above, to run on it. It makes the read-only
  account alone and change nothing else there, not the account the machine is described with and
  not `sudo`; nervus then logs in as it, checks it is read-only, and records it. **Forget it** on
  the same page takes it away from nervus and shows the commands that take it off the machine.
- **To remove a machine**, use Remove on the Machines page. nervus forgets it at once, and the page
  shows the commands to run on the machine as root, which take nervus' accounts and key off it; for
  a machine whose two accounts nervus made, these:

  <!-- install:remove -->
  ```bash
  pkill -KILL -u nervusagent; pkill -KILL -u nervusagent-readonly; sleep 1
  userdel -r nervusagent
  userdel -r nervusagent-readonly
  rm -f /etc/sudoers.d/nervus-nervusagent /etc/sudoers.d/nervus-nervusagent-readonly
  apparmor_parser -R /etc/apparmor.d/nervus-bwrap 2>/dev/null; rm -f /etc/apparmor.d/nervus-bwrap /etc/apt/apt.conf.d/99nervus-bwrap
  rm -rf /usr/local/lib/nervus
  ```

  Every account nervus made there is deleted, those of names the machine had before it was added
  again under others included: nervus remembers them until the machine is removed (ADR-0031
  question 13). An account that was there before nervus, named when the machine was added, is not
  deleted: the
  page shows instead a line that takes nervus' line off it, run as that account, and its sudoers
  file goes; the account, its home and its own keys stay. So do the accounts of a machine added
  before 0.3.0, `agent`, since nervus cannot tell whether it made them. The page also lists the
  tokens that still name the machine; revoke them on the Clients page if a machine given that name
  later should not be reachable by them.

## 4. Connect your clients

- **Issue a token for each client application**, on the UI's Clients page: the client it is for,
  from a list, and the machines it may reach (ADR-0001 s6, ADR-0014, ADR-0030). For each machine
  with both accounts, choose explicitly: not on this token, read-only, or read-write (ADR-0031);
  nothing is chosen for you, and the token is not issued until each has a choice.
- **On the computer the client runs on**, run the line the next page gives, as yourself, once you
  have checked that the key it shows is the one the installer printed: one for macOS and Linux, one
  for Windows PowerShell. It saves nervus' root there, fetches the token by a one-time code and
  keeps it where only you can read it, and prints the commands that tell the client to use nervus,
  which you run. The token is never shown (`docs/clients.md`, "Set up the computer your client runs
  on"). With a clone, `tools/nervus-trust` and `tools/nervus-status` still do it by hand
  (`docs/clients.md`).
- **Check it:** start a new session of the client and ask it to call nervus' `hosts` tool; find
  the call in the UI's audit log under its token id.

## 5. Check that your recovery key opens a backup

A backup nobody can open is the usual way backups fail, and only you, holding the recovery key,
can show yours is not that. On the UI's **Backups** page, press **Make a backup now**, and note its
name. Then **on nervus**, with the recovery key to hand, paste it when asked; it is not shown or
saved:

<!-- install:backup-check -->
```bash
sudo /opt/nervus/.venv/bin/nervus-ctl backup --check <the backup's name>
```

"the check passed" means the key opens it, it is whole, and its audit log is the start of nervus'.
It changes nothing. Do it again after each upgrade; the Backups page shows when one last passed.

It reads the key from the terminal whenever there is one, even when the key is piped in, so at a
terminal, paste it. Only where there is no terminal, a script run by a timer say, does it read it
from standard input: a pipe, never a file. A restore run that way needs `--yes` as well, or it reads
its go-ahead from the same place.

## A Proxmox host, if you have one

nervus can reach a Proxmox host at two levels (ADR-0009): a shell without sudo, with the `proxmox`
tool for the API, for every client; and root, for one client at most. This preview supports nervus
running as a container on that same host. Three scripts do the root work, each run once **on the
Proxmox host**, each saying at its top what it does and stopping at the first thing that is not as
expected:

- `tools/proxmox-access`: nervus' scoped API user, role and token, kept out of nervus' own
  container, and written into it as `secrets/proxmox.yaml`.
- `tools/proxmox-accounts`: the `observer` and `agent` accounts, each trusting nervus' certificate
  authority alone, as a machine added on the Machines page does (ADR-0025), and the host's keys pinned
  in nervus. It asks for the authority's fingerprint, read somewhere other than this host so a
  wrong one stops it: `ssh-keygen -lf ~nervusagent-readonly/.ssh/authorized_keys` on a machine
  added on the Machines page (`~agent` on one added before 0.3.0 or by hand), or, before there is one, `ssh-keygen -lf /opt/nervus/secrets/nervus_ca_ed25519.pub` on
  nervus as the installer left it. The root level is the machine underneath nervus ("Where nervus may run"): a client given
  it can stop nervus and rewrite its audit log, so give it to none, or to the one you would trust
  with nervus itself.
- `tools/proxmox-template`: a VM template agents can clone and use through the API alone
  (ADR-0017). Its clones are given the host's own processor model, so what the hardware can run,
  runs in them; in a cluster of unlike hosts, name a model they share (`CPU_MODEL=x86-64-v3`).

Then mark the hypervisor entry in the inventory (`hypervisor: proxmox`, as the example shows; and
`issue: never` on a root entry, if you made one), and **on nervus**, once `tools/proxmox-access`
has written `secrets/proxmox.yaml`:

<!-- install:installer-proxmox -->
```bash
cd <your copy of this repository> && sudo ./install.sh --proxmox --address <nervus' address>
```

It adds two flags to nervus' drop-in and restarts it: `--proxmox`, and `--upload-pull-url`, which
is where a VM fetches a file a client uploads to it, at network speed: by the address the installer
put in the certificate, checked against nervus' root, which nervus hands the VM with each file
(ADR-0022). Without it, every file goes through Proxmox's guest agent, at about 0.17 MB/s and at
most 32 MiB. If you serve MCP over plain HTTP ("By hand", the service), make the address `http://`
in the drop-in by hand.

## If nervus' address changes

Clients that reach nervus by name need nothing, once the name points to the new address. For
clients and VMs that use the address, add the new one to nervus' certificate **on nervus**. It is
re-issued from the same issuer, so every client keeps the root it saved, and a running nervus
loads it by itself; a browser asks once more:

<!-- install:tls-reissue -->
```bash
cd /opt/nervus && runuser -u nervus -- .venv/bin/nervus tls-reissue --name <nervus' new address>
```

Then change the address in each client's URL, and in your drop-in's `--upload-pull-url`, and
restart nervus for the drop-in. Only an address can be added this way: a name nervus' issuer was
not made for can never be vouched for.

## If nervus' ports must change

nervus listens on 8000, for clients and machines, and 8443, for its web UI, unless the installer found
one taken and another was chosen (step 2). When another program needs one later, move nervus to other
ports **on nervus**, from the folder you installed from, or a clone of this repository at that release
or later. It asks for each, Enter keeping the one nervus is on, or takes `--client-port <port>` and
`--ui-port <port>`; it checks the new ones are free, shows the drop-in as it will be, and waits for
`yes`:

<!-- install:installer-ports -->
```bash
cd <your copy of this repository> && sudo ./install.sh --ports
```

It moves the sign-in links, and a Proxmox host's `--upload-pull-url`, with the ports, restarts nervus
and checks it answers there; if it does not, it puts the ports before back. Its certificate does not
change: it names addresses and names, not ports. Each client then changes the port in nervus' address,
in its own settings (`docs/clients.md`); machines enrolled need nothing, since nothing they keep names
nervus' ports. In Docker it is `setup --ports` ("In Docker: the container image", above).

## Backups

**What a backup holds** (ADR-0027 question 1): everything nervus cannot make again without
touching your machines or your clients: its SSH key and certificate authority, its TLS keys and
certificates, its token file, inventory and pinned host keys, any Proxmox settings, the off switch,
the recovery key's public half, its unit's drop-in, its database, and its whole audit log, all taken
at one moment. Not the code, which a newer tree installs again, and not files passing through
(exports, uploads, `transfer/`).

**How it is kept.** nervus writes each backup into `/var/lib/nervus/backups`, readable by nervus
alone, locked to the recovery key, once a day and whenever you press the button. It keeps one a day
for a week, one a week for a month and one a month for a year, and nothing older. Beside those it
keeps the backup made before the last upgrade, until the next upgrade: its name ends
`.before-<the release upgraded to>.tar.gz.age`, and the Backups page and `nervus-ctl status` say
which it is. Each carries the
whole audit log, so they grow with it; `nervus-ctl status` says how much space they take. A day
without a new backup is a warning on every page of the web UI and in `nervus-ctl status`.

**Where to keep copies.** A backup beside nervus survives a mistake on nervus' machine, not the
machine itself. Since each is locked to the recovery key, a copy can go anywhere; only the key needs
a careful home:

| nervus' tier | a backup beside nervus survives | keep copies |
|---|---|---|
| 1 | a mistake on nervus' machine | on your everyday computer, or anywhere: download one from the Backups page now and then |
| 2 or 3 | a mistake on nervus, **not losing your computer** | on another disk, or storage elsewhere |

**A backup of nervus' whole machine**, by its hypervisor or anything else, carries the backups
folder too. As it comes, though, it also holds every secret of nervus' **unlocked**, and its
records: whoever can read it can act as nervus. Leave out nervus' secrets and records, and the
files passing through it, each folder by its contents, so the folders stay, owned and permissioned,
for a restore to write into. Its records include its own log, in the system's journal: which
machines nervus reached and when, and the paths of files clients sent or fetched, but not a client's
command. A restore needs none of it.

<!-- install:machine-backup-leaves-out -->
```
/opt/nervus/secrets/*       keys, tokens, certificates, a hypervisor's credentials
/opt/nervus/transfer/*      clients' files in passing
/var/lib/nervus/nervus.db*  the database and its write-ahead files
/var/lib/nervus/tls/*       a renewed certificate
/var/lib/nervus/exports/*   clients' files in passing
/var/lib/nervus/uploads/*   clients' files in passing
/var/lib/nervus/replaced-*  what a restore replaced: secrets in clear
/var/log/nervus/*           the audit log
/var/log/journal/*          the system's journal: nervus' own log
```

Where the system also copies its journal into files, as `rsyslog` does into `/var/log/syslog` or
`/var/log/messages`, leave those out too. What stays is the rest of the system, nervus' code, its
inventory and off switch, and its backups, each locked to the recovery key. A machine brought back
from such a copy holds a nervus that refuses to start, for want of its secrets, until `nervus-ctl
restore` puts one of those backups in place with the recovery key, as on the same machine (below).
Keep the copy out of every client's reach all the same.

**On Proxmox**, each line is one `--exclude-path`, to `vzdump` or in a backup job:

<!-- install:vzdump-leaves-out -->
```bash
vzdump <nervus' container> --tmpdir <its scratch folder> --exclude-path '/opt/nervus/secrets/*' --exclude-path '/opt/nervus/transfer/*' --exclude-path '/var/lib/nervus/nervus.db*' --exclude-path '/var/lib/nervus/tls/*' --exclude-path '/var/lib/nervus/exports/*' --exclude-path '/var/lib/nervus/uploads/*' --exclude-path '/var/lib/nervus/replaced-*' --exclude-path '/var/log/nervus/*' --exclude-path '/var/log/journal/*'
```

Proxmox writes its dumps readable by every account on the host, so keep them in a folder only root
can open. Then give an unprivileged container's dump a scratch folder of its own, `--tmpdir`:
`0700`, owned by the container's root as the host sees it (`100000`, unless the container maps its
ids otherwise). In suspend mode, which a container whose storage cannot take a snapshot falls back
to, the dump is copied into the scratch folder and packed from it as that id. Left in its default
place, inside the folder only root can open, the scratch folder shuts the packing out, and every
dump fails.

**Restoring on the same machine**, after an upgrade or a mistake. **On nervus**, the backup's name
as the Backups page or `ls /var/lib/nervus/backups` shows it:

<!-- install:restore -->
```bash
sudo /opt/nervus/.venv/bin/nervus-ctl restore <the backup's name>
```

It asks for the recovery key, from the terminal, as step 5 says, then checks the backup whole
before it changes anything: a damaged
backup, the wrong key, or a database from a newer release of nervus is refused there. Then it stops
nervus, moves what it replaces into a dated folder beside the database (`replaced-…`), never
deleting it, puts the backup in place, ends every sign-in, and starts nervus **in lockdown**: it
acts for no client until you have looked and lifted it, on the Clients page or with `nervus-ctl
unlock --all`. A client you had switched off stays off. Machines added and tokens issued after the
backup was made are not in it: the Machines page says so until the next backup; add them again.

**Restoring onto a new machine**, when nervus' machine is lost. Make the new one as in step 1,
**at the same name**: clients trust nervus by its name. Its address may change. Then, in place of
step 2, give the installer the backup, copied onto the new machine:

<!-- install:installer-restore -->
```bash
cd <your copy of this repository> && sudo ./install.sh --restore <the backup> --address <nervus' address> --name <nervus' name>
```

It installs as step 2 does but makes no keys: it runs the restore above. It asks for the recovery key
once, before its plan, and opens the backup with it to read the ports the backup's nervus was on, which
its clients use (ADR-0035): it starts from those, checks them as step 2 does, and asks for another only
where one is taken; `--client-port` and `--ui-port` still give others. A wrong key stops it before
anything is made, and the key is handed on to the restore, not asked for again. Where the machine has no
`age`, it installs it first, at a yes of its own. Your clients and machines then trust the restored nervus
as before. If clients reach
it by an address the old one did not have, add it ("If nervus' address changes").

**If nervus will not start**, it says why, in its journal (`journalctl -u nervus -n 20 --no-pager`).
After a restore that left a piece out, or a mistake, it refuses rather than start as someone else:

- **a key that is missing, or not the one its database was made with:** restore that key, or the
  whole backup. If you replaced it on purpose, `sudo /opt/nervus/.venv/bin/nervus-ctl accept-keys`
  shows what differs and what replacing it costs, and asks you to name it.
- **no database, where its audit log shows it has run; or a database without its audit log:**
  restore a backup, or, to start empty on purpose, `sudo /opt/nervus/.venv/bin/nervus-ctl
  start-empty`. Each is recorded.

**A new recovery key**, if you lose yours or want another: `sudo /opt/nervus/.venv/bin/nervus-ctl
recovery-key --replace`. Backups made before it stay locked to the old key: keep it as long as you
keep them, and check a backup made after.

**The last resort, without nervus.** A backup is a standard `age` file holding a `tar.gz`: on any
machine with `age` and the recovery key in a file, `age -d -i <key file> <backup> | tar -xz` gives
`manifest.json`, which says where each piece lived, its mode and its SHA-256, and `pieces/`, each
piece by its role. Put each back by hand, owned by `nervus`, with that mode, and delete the key file
and what you unpacked once you are done: they hold every secret of nervus'.

**What a backup is not for:** recovering from a compromised nervus. A backup brings back the same
keys, and so whatever an attacker took with them. That needs new keys and every machine and client
enrolled again.

## Upgrading

A newer release goes over the one you have with one command, and keeps everything of yours: nervus'
address, keys, tokens and machines, its database and its audit log. No client's configuration
changes. Any release goes to any newer one in one upgrade, so you may skip some (ADR-0029). This is
shown by tests and by a trial on throwaway machines.

**First, read what changed.** `CHANGES.md`, at the top of this repository, says for each release
what you will see, what each client must do, and what the upgrade does on nervus' machine.

**Then bring the newer release to nervus' machine**, as you brought the first:

- **From the release page:** its upgrade line downloads the newer release into a folder of its own,
  checks its SHA-256, and runs the upgrade from there, all in one line, the same as the install
  line ending in `--upgrade`:

  <!-- install:release-upgrade -->
  ```bash
  curl -fsSLO '<the release's download folder>/nervus-<number>.tar.gz' && echo '<its SHA-256>  nervus-<number>.tar.gz' | sha256sum -c - && tar -xzf nervus-<number>.tar.gz && cd nervus-<number> && sudo ./install.sh --upgrade
  ```

  An installation made from a release upgrades from a release, and one made from a clone from a
  clone; the installer takes either.
- **A clone:** `git pull` in it. On tier 1 that needs your access to this repository from nervus'
  machine, as cloning it did.
- **An archive**, made on your own computer and copied over ("By hand", The code): unpack it in a
  folder of its own, not over the old copy. Check its SHA-256 before you unpack it, since the upgrade
  runs from the folder and cannot see the archive.

The upgrade runs as root what that copy holds, as the install did. On tiers 2 and 3 the copy is
within reach of your own account, so a program running as you could change it first: no weaker than
the install was, and no stronger. On tier 2, a package the upgrade adds goes onto your everyday
computer.

**On nervus**, in that copy:

<!-- install:installer-upgrade -->
```bash
cd <your copy of this repository> && sudo ./install.sh --upgrade
```

As at install, in a root shell leave `sudo` off. Then:

- It reads the machine first and changes nothing if this copy holds an older release, or the one
  installed already ("nothing to do"); if your clone has uncommitted changes; if something it needs
  is missing with no `apt-get` to install it; if this installer did not install nervus here; if its
  drop-in has been changed by hand (it says where); if the database is newer than this release
  knows; or if nervus' off switch cannot be read, since nervus refuses every client then, and only
  you can say what the file should hold.
- It shows what it will do and waits for `yes`: which release to which, each by the name of its
  folder and, from a clone, its commit; each release's section of `CHANGES.md` in between; the
  packages it adds; the drop-in, if it changes; whether the database's version moves; what the off
  switch says; and when the recovery key last opened a backup.
- It builds the new release beside the running one, in `/opt/nervus/releases/`, while nervus serves
  on. Its libraries are the ones the release's `requirements.lock` names, each file checked against
  the hash named there: the set the release's tests ran. If they cannot be fetched, or one is not
  the file named, it stops there, with nervus running as it was. Anything the
  new release needs that this installation lacks, such as a key, is made here too.
- It makes a backup, by the running release, and goes no further without one. That backup is kept
  until the next upgrade, whatever the daily keeping removes meanwhile: it is the one made by the
  release you could go back to.
- It stops nervus, switches to the new release and starts it, which takes a few seconds. What
  clients see then is in `docs/clients.md`, "After nervus is upgraded".
- It checks that nervus is up as its clients need it, not merely running: steady under systemd,
  answering MCP and its web UI over HTTPS checked against its own root, within a minute of starting,
  and saying nothing at its start about refusing clients.
  **If it is not, it goes back to the release before by itself**, says why with nervus' last lines,
  and leaves the new release's folder and its journal for reading. So it does if a step after the
  stop fails, or the run is interrupted, by Ctrl-C or a dropped connection. The audit log records the
  upgrade's start and how it ended.

**Afterwards**, as it ends by saying: check the backup it made with the recovery key, as step 5 says,
by the name it is kept under, which its last line gives; and do what `CHANGES.md` says each client
must do, which is often nothing.

**Going back**, if the new release is up but not what you want. In the same copy, or any with this
script, since it installs nothing from it:

<!-- install:installer-back -->
```bash
cd <your copy of this repository> && sudo ./install.sh --back
```

It shows what it will do and waits for `yes`, then puts back the release kept from the last upgrade,
as going back after a failed start does, and returns by itself if that release does not come up. Only
the one release before is kept. The database stays as it is: the older release ignores any table it
does not know, and the newer finds them as it left them if you upgrade again, which is the way
forward. **It is refused once a release has raised the database's version**, as the upgrade's plan
says one is about to, since the older release could not read it: only the backup made before the
upgrade holds a database it can use, and restoring that loses everything done since ("Backups").
That backup is kept until the next upgrade, and the refusal names it. It
is refused too while nervus' off switch cannot be read, since every release refuses every client then.

Never install a newer tree over an installation in any other way: its release's folder would then
hold other code than its name says, which the upgrade relies on.

## Rough edges in this preview

- The container image is new in this release (ADR-0034). Podman is not tried, and in Docker Desktop
  nervus gives no machine full access.
- Each client machine saves nervus' root once (`tools/nervus-trust`); the connector that would
  remove even that step is later work (ADR-0008). Cursor is not yet tested with it.
- The machines nervus reaches must be Linux: a Mac is not covered, from the UI or by hand.
  Read-only is tried on Debian 13, on Ubuntu 24.04, whose AppArmor has nervus give its own copy of
  bubblewrap a profile (step 3), and on Ubuntu 26.04, which lets bubblewrap through itself; Ubuntu's
  other releases are not tried.
- The installer is meant for Debian and Ubuntu; elsewhere it says what it needs, and "By hand"
  says what it does.

## By hand: what the installer does

For reading, for a Linux the installer does not know, or to install from an archive rather than a
clone. **On your own machine**, the archive, then the steps **on nervus**. An installation made by
hand is upgraded by hand: the installer's upgrade takes only installations the installer made
(ADR-0029).

### The code

What runs should be exactly a committed state, so take a `git archive` of a commit, not a
working copy. **On your own machine**, in your clone of this repository:

<!-- install:by-hand-archive -->
```bash
git archive --format=tar.gz -o nervus.tar.gz HEAD
shasum -a 256 nervus.tar.gz
```

Copy `nervus.tar.gz` to nervus' machine however you copy files there, and check that the same
SHA-256 comes out there. Then, **on nervus:**

<!-- install:by-hand-code -->
```bash
umask 022
apt-get install -y python3-venv
install -d -m 0755 /opt/nervus /opt/nervus/releases /opt/nervus/releases/new
tar -xzf nervus.tar.gz -C /opt/nervus/releases/new --no-same-owner && rm -f /opt/nervus/releases/new/hosts.yaml
release=$(python3 -I /opt/nervus/releases/new/tools/release-name /opt/nervus/releases/new) && mv /opt/nervus/releases/new "/opt/nervus/releases/$release"
useradd --system --home-dir /opt/nervus --shell /usr/sbin/nologin nervus
python3 -m venv "/opt/nervus/releases/$release/.venv"
"/opt/nervus/releases/$release/.venv/bin/pip" install --require-hashes -r "/opt/nervus/releases/$release/requirements.lock"
"/opt/nervus/releases/$release/.venv/bin/pip" install --no-deps --no-index --no-build-isolation "/opt/nervus/releases/$release"
"/opt/nervus/releases/$release/.venv/bin/pip" check
ln -s "releases/$release/.venv" /opt/nervus/.venv
install -d -m 0700 -o nervus -g nervus /opt/nervus/secrets
install -d -m 0750 -o nervus -g nervus /opt/nervus/transfer
install -d -m 0750 -o nervus -g nervus /var/log/nervus
```

Stay in this root shell for the steps below: the first line keeps a stricter umask of yours from
making the venv something only root can read, and the installer sets the same one for itself. The
code goes in a folder of its own, as the installer puts it (ADR-0029 question 3a), named by
the installer's own `tools/release-name` for the release's number and a code worked out from its
files, such as `0.2.0-42c0b5a132ef`. Below, `<release>` is that name: `ls /opt/nervus/releases`
prints it. The tree's own `hosts.yaml` is not the installation's, which is written below. The venv
is built inside the release's folder and filled by its own `pip`, since a venv's scripts name the
path they were installed at and it cannot be moved; `/opt/nervus/.venv` is a link to it, so the
service and every command in this guide keep their paths. Its libraries come from the package index,
each at the version `requirements.lock` names and each file checked against the hash it names, so
what is installed is the set this release's tests ran; nervus itself is then installed from the
release's own folder, with nothing more fetched. The code is root's, unpacked as root's
whoever owned the archive, and the account `nervus` can read it but change none of it, nor the link
(ADR-0029 question 12): the account owns only its folders above, the inventory and token file
below, and the keys it makes.

`python3-venv` is Debian's name; without it, `python3 -m venv` fails on Debian 13. Other
distributions name it differently or include it.

If a line fails, put right what it says, then start the block again from a clean slate:
`rm -rf /opt/nervus`, and `userdel nervus` if the account was made. Run again over what a failed
run left, the block would put a second copy of the tree inside the release's folder, without an
error.

Check: `readlink /opt/nervus/.venv` prints `releases/<release>/.venv`, and
`/opt/nervus/.venv/bin/nervus --help` prints nervus' options.

### nervus' SSH key

The one credential that reaches your machines. It lives on nervus' machine and nowhere an agent
can read it (ADR-0001 s3). **On nervus:**

```bash
runuser -u nervus -- ssh-keygen -t ed25519 -N '' -C nervus -f /opt/nervus/secrets/nervus_ed25519
cat /opt/nervus/secrets/nervus_ed25519.pub
```

Beside it, the certificate authority nervus signs a short certificate with for each call, so each
machine's own log names the client behind every login (ADR-0025). Kept the same way; nervus will
not start without it. **On nervus:**

```bash
runuser -u nervus -- ssh-keygen -t ed25519 -N '' -C nervus-ca -f /opt/nervus/secrets/nervus_ca_ed25519
cat /opt/nervus/secrets/nervus_ca_ed25519.pub
```

Machines trust the certificate authority's public line, not the key's: keep it for "By hand: a
machine nervus reaches"; enrolling from the UI puts it in the script itself. Revoking nervus later
is removing that line from each machine's `authorized_keys` (or the key's own line, on a machine
not yet moved: "Moving a machine to nervus' certificate authority").

### An empty inventory and token file

<!-- install:by-hand-empty -->
```bash
printf 'hosts: []\n' > /opt/nervus/hosts.yaml && chown nervus:nervus /opt/nervus/hosts.yaml
(umask 077; printf 'tokens: []\n' > /opt/nervus/secrets/tokens.yaml) && chown nervus:nervus /opt/nervus/secrets/tokens.yaml
```

The web UI issues tokens (ADR-0014). The token file can also hold them, one per client and project,
which nervus reads at start:

```yaml
tokens:
  - token: <a long random value>
    id: claude-code-project-a
    client: claude-code
    project: project-a
    hosts: [node-a, node-b]
```

Make each value with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.

### nervus' TLS certificate, once

Off loopback nervus serves HTTPS (ADR-0010), with a certificate from a small certificate authority
of its own (ADR-0021): a root, an issuer that can vouch for no DNS name but nervus' own (it does
not limit addresses; `docs/clients.md`, "Trust nervus' certificate", says what that means), and
nervus' certificate under it. Each client machine trusts the root, one file, once ("Connect your clients"). Making them is
a deliberate act: nervus never makes them by itself, and the root's own key is never saved, so
nothing can ever sign with it again. **On nervus**, naming every name clients and browsers will
use to reach it (a name cannot be added later), and its address:

<!-- install:tls-init -->
```bash
cd /opt/nervus && runuser -u nervus -- .venv/bin/nervus tls-init --bind-host 0.0.0.0 --name <nervus' name> --name <nervus' address>
```

- It needs at least one DNS name. The machine's hostname counts; `--name` adds the one your
  clients use, whether it is in DNS, in `/etc/hosts` or a `.local` name. It never names
  `localhost`.
- It also names the machine's own addresses, as `ip address` shows them, and prints every name and
  address it used. `--name <nervus' address>` makes sure the one your clients and VMs use is among
  them: VMs fetch files from nervus by it (see "A Proxmox host"), so they need no name.
- It writes five files in `secrets/`: nervus' key and certificate, the issuer's key and
  certificate, and the root, `tls-root.crt`.
- It prints two fingerprints. **Keep the root's, "root certificate SHA-256", with your tokens:**
  each client machine compares it once ("Connect your clients"), and `nervus tls-fingerprint` prints it again here.
  The other, the public key's, is what a connector will compare (ADR-0008).
- A browser shows a third value, nervus' own certificate's fingerprint; `nervus-ctl signin`
  ("Connect your clients") prints that one.

**Installed before ADR-0021?** If `tls-init` made a single self-signed certificate,
`runuser -u nervus -- .venv/bin/nervus tls-init --upgrade --name <nervus' name>` puts it under
nervus' own authority and keeps its key. Browsers that accepted the old certificate ask once
more; a running nervus loads the new one by itself.

### The service

The unit is `deploy/nervus.service`: secure by default, every address, HTTPS, no Proxmox tool
(ADR-0019 D2). Your installation's own flags go in a drop-in that restates its `ExecStart`. **On
nervus:**

```bash
install -m 0644 /opt/nervus/releases/<release>/deploy/nervus.service /etc/systemd/system/nervus.service
install -d -m 0755 /etc/systemd/system/nervus.service.d
```

Then `/etc/systemd/system/nervus.service.d/instance.conf`, mode `0644` since each backup reads it as
nervus' account: `[Service]`, an empty `ExecStart=`, and the unit's whole `ExecStart` again with your
flags added, at least `--ui-url https://<nervus' name>:8443`, where sign-in links point. For other ports
than the unit's, add `--bind-port <port>` and `--ui-port <port>`, and give `--ui-url` the web UI's.

**MCP is HTTPS.** As the unit has it, MCP and the UI are both served over HTTPS with the
certificate above, and a client trusts it once its machine has saved the root.
nervus renews its own certificate before it expires, writing the renewal to
`/var/lib/nervus/tls/`; there is nothing to do. On a private network you control you may instead
add `--insecure-plain-http` to the drop-in, which serves MCP, not the UI, over plain HTTP. Tokens
then cross your network unencrypted, readable by any device on it that has been compromised, and
nervus warns about it at every start.

The off switch must exist before nervus starts, or it refuses every client (ADR-0003, question A):

```bash
/opt/nervus/.venv/bin/python /opt/nervus/releases/<release>/tools/ensure-switches --owner nervus /var/lib/nervus/switches.yaml
systemctl daemon-reload && systemctl enable --now nervus
journalctl -u nervus -n 20 --no-pager
```

The journal should show nervus serving MCP on port 8000 and the UI on 8443, or on the ports your
drop-in gives, and nothing that says it refused to start.

### The recovery key and the daily backup

`age` must be installed (Debian and Ubuntu: `apt-get install age`). Once the journal shows nervus
serving, make the recovery key; it prints the private half once, to keep as step 2 says. Not before:
nervus makes its database as it first starts, and the key's record in the audit log, written before
that, would stop nervus starting, as if its database had been lost. Then the backup's service and timer:

```bash
/opt/nervus/.venv/bin/nervus-ctl recovery-key
install -m 0644 /opt/nervus/releases/<release>/deploy/nervus-backup.service /opt/nervus/releases/<release>/deploy/nervus-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now nervus-backup.timer
```

### With a Proxmox host

`install.sh --proxmox` adds these two lines at the end of the drop-in's `ExecStart`, with nervus' port
for clients in place of 8000 where it is another:

<!-- install:proxmox-flags -->
```
    --proxmox /opt/nervus/secrets/proxmox.yaml \
    --upload-pull-url https://<nervus' address>:8000/upload-pull
```

## By hand: a machine nervus reaches

For a machine you would rather set up yourself, instead of step 3's Machines page. This gives
nervus full access there. The commands are Linux's; a Mac needs the same account, key and sudoers
line made with its own tools, which this preview does not cover.

What to put on each is nervus' certificate authority, not its key (ADR-0025): the machine then
admits only the short certificates nervus signs for each call, and its own log names the client
behind every login. Its public line, **on nervus**: `cat /opt/nervus/secrets/nervus_ca_ed25519.pub`.

nervus logs in as `agent`: locked password, one line trusting nervus' certificate authority, and passwordless sudo
(`sudo` must be installed; `visudo` below comes with it),
which makes it root-equivalent, named as such (ADR-0001 s4). Every client shares it; the audit
log, not the account, tells them apart. **On a host**, keeping a root session open until the last
check passes, so a bad sudoers file cannot lock you out:

```bash
useradd --create-home --shell /bin/bash agent
passwd --lock agent
# optional: the same supplementary groups as your own account, e.g. usermod -aG docker agent
printf 'agent ALL=(ALL) NOPASSWD: ALL\n' > /tmp/agent.sudoers
visudo -cqf /tmp/agent.sudoers && install -m 0440 -o root -g root /tmp/agent.sudoers /etc/sudoers.d/agent
visudo -cq
install -d -m 0700 -o agent -g agent ~agent/.ssh
printf 'cert-authority %s\n' '<certificate authority line>' > ~agent/.ssh/authorized_keys
chown agent:agent ~agent/.ssh/authorized_keys && chmod 0600 ~agent/.ssh/authorized_keys
```

Check that sshd lets the account in: `sshd -T | grep -iE '^(usepam|pubkeyauthentication|allowusers|allowgroups)'`
should show `usepam yes`, `pubkeyauthentication yes`, and no `AllowUsers` or `AllowGroups` that
leave `agent` out.

**Pin each host's key on nervus.** Read the host's public keys off the host itself (`cat
/etc/ssh/ssh_host_*_key.pub` in the root session you trust), not by asking the network, and write
them to `/opt/nervus/secrets/known_hosts` as `<address> <type> <key>`, one line each, `0600
nervus`. `<address>` is the one you will put in the inventory.

**Check, on nervus,** as nervus will connect: with a certificate signed for five minutes, kept
in a folder of its own and removed after.

<!-- install:by-hand-check -->
```bash
d=$(mktemp -d) && cp /opt/nervus/secrets/nervus_ed25519.pub "$d/" && chown -R nervus "$d" && \
runuser -u nervus -- ssh-keygen -q -s /opt/nervus/secrets/nervus_ca_ed25519 -I 'operator check-by-hand' \
  -n agent -V -5m:+5m "$d/nervus_ed25519.pub" && \
runuser -u nervus -- ssh -F /dev/null -i /opt/nervus/secrets/nervus_ed25519 \
  -o CertificateFile="$d/nervus_ed25519-cert.pub" -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/opt/nervus/secrets/known_hosts \
  agent@<address> 'id -un; sudo -n id -un'; rm -rf "$d"
```

It must print `agent`, then `root`, with no prompt. nervus' key without the certificate must be
refused: the same `ssh` line without `CertificateFile` says `Permission denied`.

**Then the inventory, on nervus:** describe each machine in `/opt/nervus/hosts.yaml`, as
`docs/hosts.example.yaml` shows, and restart nervus, which reads the inventory at start:

```bash
systemctl restart nervus
```

**Never one of these with root: nervus' own machine** ("Where nervus may run").

A machine described here keeps full access, and the Machines page does not change it; a name in
`hosts.yaml` cannot also be enrolled there.

## Moving a machine to nervus' certificate authority

A machine given nervus' key itself, by hand or enrolled before ADR-0025, still works: nervus offers
its key after the certificate. But that machine's log cannot tell one client from another. Moving it
changes one line, and needs a nervus that signs certificates (this version on); before that, the
machine would refuse nervus.

- **Added on the Machines page:** add it again under its name, at the same level, as step 3 does.
  Its tokens keep reaching it; the new line replaces the old.
- **Described in `hosts.yaml`, or any machine by hand:** **on the machine**, as root, replace
  `agent`'s line, then run the check above from nervus.

At standard or full access:

<!-- install:move-standard -->
```bash
printf 'cert-authority %s\n' '<certificate authority line>' > ~agent/.ssh/authorized_keys
```

At read-only, keeping the forced command that makes it read-only:

<!-- install:move-read-only -->
```bash
printf 'cert-authority,restrict,command="/usr/local/lib/nervus/readonly-shell" %s\n' '<certificate authority line>' > ~agent/.ssh/authorized_keys
```

Its log then names the client and the run behind every nervus login, as
`ID token=<id> run=<run>`; the run finds the call in nervus' audit log.
