#!/bin/bash
# install.sh -- install nervus on the machine it will run on (ADR-0023), or
# upgrade it there (ADR-0029).
#
#   sudo ./install.sh [--address <nervus' address> [--name <nervus' name>]... [--yes]]
#   sudo ./install.sh --restore <backup> [--address <nervus' address> [--name <nervus' name>]... [--yes]]
#   sudo ./install.sh --proxmox --address <nervus' address> [--yes]
#   sudo ./install.sh --upgrade [--yes]
#   sudo ./install.sh --back [--yes]
#   sudo ./install.sh --ports [--client-port <port>] [--ui-port <port>] [--yes]
#
# An install and a restore take --client-port <port> and --ui-port <port> too.
#
# Run as root, from this repository's top folder, on nervus' own machine: Linux
# with systemd. It installs exactly the committed tree it sits in, and does what
# docs/install.md's "By hand" does: nervus' account, the code and
# its venv, its folders, its SSH key, its TLS authority and certificate, its
# service, and its off switch, with an empty inventory and token file. Then it
# starts nervus, makes the recovery key every backup is locked to (ADR-0027),
# whose private half it prints once, and a timer that backs nervus up once a
# day; and prints the root's fingerprint and a sign-in link.
#
# The code goes in a folder of its own, /opt/nervus/releases/<number>-<code>,
# named by tools/release-name for the tree's release number and a code worked
# out from its files, and its venv is built inside it; /opt/nervus/.venv is a
# link to that venv, so the service and every command keep their paths
# (ADR-0029 question 3a). The code is root's: nervus' account owns only its
# secrets, the transfer folder, the inventory and its log (question 12).
#
# --restore <backup> installs the same way, but makes no keys: it puts back the
# backup's, with its database and audit log (`nervus-ctl restore`), and nervus
# starts in lockdown. Install at the same name the backup's nervus had: its
# clients trust that name. It asks for the recovery key once, before its plan,
# opens the backup with it (tools/backup-ports, given age first where the
# machine has none) to read the ports the backup's nervus was on, and hands it
# on to the restore through a pipe.
#
# It leaves to you: tokens, issued in nervus' web UI; the machines nervus
# reaches (docs/install.md step 3, by hand until enrollment exists); and,
# with a Proxmox host, the root scripts that run on that host. Once those have
# written nervus' Proxmox settings, `--proxmox` adds the two flags nervus needs.
#
# --address is the address your clients and VMs reach nervus at; it goes into
# nervus' certificate, and VMs fetch uploads from it. --name adds a name to the
# certificate too, if your network gives nervus one; sign-in links then use it.
# Without --address, it asks for both before it shows its plan (ADR-0032
# question 3): it lists this machine's own addresses and its hostname, numbered,
# and you choose the ones your clients and machines will use, or type an address
# or a name of your own. A restore asks for one, the name or address its sign-in
# links use, since its certificate is the backup's. With --yes no one is there to
# answer, so it needs --address.
#
# nervus' two ports are 8000, for clients and machines, and 8443, for its web
# UI (ADR-0035). Before its plan, an install or a restore checks that each is
# free on this machine (tools/port-free), and asks nothing where both are.
# Where one is taken, it says so and offers the first free port after it, Enter
# taking it. --client-port and --ui-port give them instead: a port given that is
# taken stops it, naming it, as does one taken with --yes and none given, since
# no one is there to answer. The two differ, each from 1024 to 65535. A restore
# starts from the backup's nervus' ports, which its clients use, and checks and
# asks the same way. Ports chosen go into the drop-in, and every line and link
# nervus gives names them; --upgrade and --back keep them.
#
# --ports moves an installed nervus to other ports, checking they are free:
# those given, or asked for, Enter keeping each. Its certificate does not
# change, since it names addresses and names, not ports. It restarts nervus and
# checks that it answers there, putting the ports before back if it does not,
# and says what each client must change.
#
# --upgrade, run from a newer tree (a clone brought up to date with git pull,
# or a newer archive unpacked in a folder of its own), upgrades the nervus this
# installer installed here: it builds the new release beside the running one,
# makes a backup, switches nervus to the new release, and checks that nervus
# answers its clients; if it does not, or a step after the stop fails, or the
# run is interrupted, it goes back to the release before by itself. It keeps
# the release before, refuses an older release, and says "nothing to do" for the
# one installed. Its address, keys, tokens and data stay as they are, so no
# client's configuration changes (ADR-0029).
#
# --back puts back the release kept from the last upgrade, on your word, as an
# upgrade that does not come up does by itself. It keeps the database as it is,
# and is refused once a migration has run, since that release could not read it.
#
# It shows what it will do and waits for "yes" (or --yes). It changes nothing
# if anything it needs is missing, if this folder has uncommitted changes or a
# release number not of the form 0.2.0, or, without --upgrade, if nervus is
# already installed here: it then says which release runs and how to upgrade.
# It needs Python itself, to read this folder. On a machine that has none, and
# has apt-get, it asks first to install python3 and python3-venv, those alone,
# and then shows its plan and waits again, as on any machine.
#
# NERVUS_INSTALL_ROOT puts every system path under a folder, for its tests only.
set -euo pipefail
# What it makes is for nervus' account to read, whatever the umask of the shell it was run from,
# which sudo passes on: from a strict one, a venv only root can read (procedure 051, finding 1).
umask 022

R=${NERVUS_INSTALL_ROOT:-}
OPT=$R/opt/nervus
VENV=$OPT/.venv
UNIT_DIR=$R/etc/systemd/system
UNIT=$UNIT_DIR/nervus.service
DROPIN=$UNIT_DIR/nervus.service.d/instance.conf
LOGDIR=$R/var/log/nervus
STATE=$R/var/lib/nervus
MARKER='# Written by install.sh (ADR-0023).'
TREE=$(cd "$(dirname "$0")" && pwd)

say() { printf '%s\n' "$*"; }
ok() { printf '  ok    %s\n' "$*"; }
complain() { printf 'install.sh: %s\n' "$*" >&2; }
# STAYS: what this run installed before its plan, said with whatever stops it before the install begins.
STAYS=
die() { complain "$*${STAYS:+ ($STAYS)}"; exit 1; }

# --- arguments --------------------------------------------------------------------

ADDRESS= YES= PROXMOX= RESTORE= UPGRADE= BACK= ASK= PORTS= GIVEN_CLIENT= GIVEN_UI=
NAMES=() MORE_ADDRESSES=()
while [ $# -gt 0 ]; do
  case $1 in
    --address) ADDRESS=${2:-}; shift 2 ;;
    --name) NAMES+=("${2:-}"); shift 2 ;;
    --yes) YES=1; shift ;;
    --proxmox) PROXMOX=1; shift ;;
    --restore) RESTORE=${2:-}; shift 2 ;;
    --upgrade) UPGRADE=1; shift ;;
    --back) BACK=1; shift ;;
    --ports) PORTS=1; shift ;;
    --client-port) GIVEN_CLIENT=${2:-}; shift 2 ;;
    --ui-port) GIVEN_UI=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,92p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
[ -z "$RESTORE" ] || [ -z "$PROXMOX" ] || die "--restore and --proxmox are separate steps: restore first, then --proxmox"
if [ -n "$PORTS" ]; then
  # The installation keeps all else: its address and names, in its certificate and its drop-in.
  [ -z "$ADDRESS$RESTORE$PROXMOX$UPGRADE$BACK" ] && [ ${#NAMES[@]} -eq 0 ] \
    || die "--ports takes only --client-port, --ui-port and --yes: the installation keeps all else"
fi
if [ -n "$UPGRADE" ]; then
  # The installation keeps its address and names, in its certificate and its drop-in, and its ports.
  [ -z "$ADDRESS$RESTORE$PROXMOX$GIVEN_CLIENT$GIVEN_UI" ] && [ ${#NAMES[@]} -eq 0 ] \
    || die "--upgrade takes no --address, --name, --restore, --proxmox, --client-port or --ui-port: the installation keeps its own"
fi
if [ -n "$BACK" ]; then
  [ -z "$ADDRESS$RESTORE$PROXMOX$UPGRADE$GIVEN_CLIENT$GIVEN_UI" ] && [ ${#NAMES[@]} -eq 0 ] \
    || die "--back takes no --address, --name, --restore, --proxmox, --upgrade, --client-port or --ui-port: the installation keeps its own"
fi
[ -z "$PROXMOX" ] || [ -z "$GIVEN_CLIENT$GIVEN_UI" ] \
  || die "--proxmox takes no --client-port or --ui-port: it keeps the installation's ports; to move them, --ports"
# is_port <text>: whether it may be one of nervus' ports: one a program not run as root may open, as nervus
# is never run as root (ADR-0035, "Settled already").
is_port() {
  [[ $1 =~ ^[1-9][0-9]{3,4}$ ]] && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}
[ -z "$GIVEN_CLIENT" ] || is_port "$GIVEN_CLIENT" \
  || die "--client-port $GIVEN_CLIENT is not a port from 1024 to 65535: each of nervus' two ports is one a program not run as root may open"
[ -z "$GIVEN_UI" ] || is_port "$GIVEN_UI" \
  || die "--ui-port $GIVEN_UI is not a port from 1024 to 65535: each of nervus' two ports is one a program not run as root may open"
[ -z "$GIVEN_CLIENT" ] || [ "$GIVEN_CLIENT" != "$GIVEN_UI" ] \
  || die "--client-port and --ui-port are both $GIVEN_CLIENT: nervus' two ports differ"
# OWN_CLIENT and OWN_UI: nervus' ports unless the installation chose others, its unit's, as this tree has it.
# The drop-in names a port only where it is not the unit's, so that with both free it is as before.
OWN_CLIENT=$(sed -n 's/^.*--bind-port \([0-9][0-9]*\).*$/\1/p' "$TREE/deploy/nervus.service" 2>/dev/null | tail -n 1 || true)
OWN_UI=$(sed -n 's/^.*--ui-port \([0-9][0-9]*\).*$/\1/p' "$TREE/deploy/nervus.service" 2>/dev/null | tail -n 1 || true)
# A restore's start from the backup's ports, which are read only before its plan; choose_ports checks it then.
if [ -z "$UPGRADE$BACK$PORTS$PROXMOX$RESTORE" ]; then
  [ "$GIVEN_CLIENT" != "$OWN_UI" ] || [ -n "$GIVEN_UI" ] \
    || die "--client-port $GIVEN_CLIENT is the web UI's port, $OWN_UI: the two differ, so give --ui-port too"
  [ "$GIVEN_UI" != "$OWN_CLIENT" ] || [ -n "$GIVEN_CLIENT" ] \
    || die "--ui-port $GIVEN_UI is the port for clients and machines, $OWN_CLIENT: the two differ, so give --client-port too"
fi
if [ -n "$RESTORE" ]; then
  [ -f "$RESTORE" ] || die "--restore $RESTORE: no such file"
  RESTORE="$(cd "$(dirname "$RESTORE")" && pwd)/$(basename "$RESTORE")"
fi
if [ -z "$UPGRADE$BACK$PORTS" ] && [ -z "$ADDRESS" ]; then
  # --proxmox changes an installed nervus, and is told its address as before.
  [ -z "$PROXMOX" ] || die "give --address, the address your clients and VMs reach nervus at (see --help)"
  # An install or a restore asks, before its plan (ADR-0032 question 3a). With --yes no one is there
  # to answer: refused now, before anything changes, Python included.
  [ -z "$YES" ] \
    || die "give --address, the address your clients and VMs reach nervus at: without it install.sh asks, and with --yes no one is there to answer (see --help)"
  [ ${#NAMES[@]} -eq 0 ] || die "--name needs --address: give both, or neither and install.sh asks for them (see --help)"
  ASK=1
fi
# is_ip <text>: whether it is an IP address, as Python reads one.
is_ip() {
  python3 -I -c 'import ipaddress, sys; ipaddress.ip_address(sys.argv[1])' "$1" 2>/dev/null
}
# check_address: --address is an IP address. Called once Python is known to be here: checked among
# the arguments, a machine without Python was told its address was not one. Any IP address, as before:
# 127.0.0.1 is how nervus is installed for this machine alone.
check_address() {
  is_ip "$ADDRESS" || die "--address $ADDRESS is not an IP address"
}

# kind_of <text>: "address" or "name", on standard output, if clients and machines could reach nervus
# by it; if not, why not, and it fails. An address as own_addresses would list one: never loopback,
# link-local, unspecified or multicast, nor with a network interface after a %, which no link can
# hold. A name by tls.certificate_name's own rule, since tls-init refuses any other once the install
# has begun: labels of 1 to 63 letters, digits and hyphens, none first or last a hyphen, 253 characters
# at most. Nor localhost, which every computer is to itself and nervus' certificate never names
# (ADR-0021 B1), nor a name whose last label is all digits: an address mistyped, since no top-level
# domain is all digits.
kind_of() {
  python3 -I - "$1" <<'PY'
import ipaddress, re, sys

text = sys.argv[1]
try:
    ip = ipaddress.ip_address(text)
except ValueError:
    ip = None
if ip is not None:
    why = ("it names a network interface after its %, which no link can hold" if getattr(ip, "scope_id", None)
           else "it is loopback, which only this machine reaches nervus at" if ip.is_loopback
           else "it is link-local, which reaches only the same stretch of network, and can change" if ip.is_link_local
           else "it stands for all of a machine's addresses, and no computer connects to it" if ip.is_unspecified
           else "it is a multicast address, which no computer connects to" if ip.is_multicast
           else None)
    print(why or "address")
    sys.exit(1 if why else 0)
name = text.lower()
if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")):
    print("a name is labels of 1 to 63 letters, digits and hyphens, joined by dots, none beginning or ending "
          "with a hyphen, and 253 characters at most")
elif name == "localhost" or name.endswith(".localhost"):
    print("localhost is every computer to itself, so no other reaches nervus by it, and nervus' certificate "
          "never names it")
elif name.rsplit(".", 1)[-1].isdigit():
    print("its last part is all digits: it is an address mistyped, not a name")
else:
    print("name")
    sys.exit(0)
sys.exit(1)
PY
}

# A first look at each --name, before Python can be asked; check_names applies the certificate's rule.
DNS_NAME='^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
for n in ${NAMES[@]+"${NAMES[@]}"}; do
  [[ $n =~ $DNS_NAME ]] || die "--name $n is not a DNS name"
done
# check_names: each --name one nervus' certificate can hold and clients could reach it by, checked as
# an answer to the question is, so that tls-init never refuses one after the plan's yes. Called once
# Python is known to be here, as check_address is.
check_names() {
  local n kind
  for n in ${NAMES[@]+"${NAMES[@]}"}; do
    kind=$(kind_of "$n") || die "--name $n will not do: $kind"
    [ "$kind" = name ] || die "--name $n is an IP address, not a DNS name: nervus' address is --address"
  done
}
# url_hosts: URL_HOST, the address as a URL holds it, an IPv6 one in brackets; and UI_HOST, where the
# sign-in links point: the first name, or else the address.
url_hosts() {
  case $ADDRESS in *:*) URL_HOST="[$ADDRESS]" ;; *) URL_HOST=$ADDRESS ;; esac
  UI_HOST=${NAMES[0]:-$URL_HOST}
}
url_hosts

# own_addresses: this machine's own addresses, one to a line, as nervus' certificate will name them:
# tls.machine_addresses, by the machine's own python3, which has none of nervus' libraries. Read from
# `ip -j address`; global ones only, never loopback, link-local, unspecified or multicast, and never
# an IPv6 address that is temporary, deprecated, tentative or failed its duplicate check, which can
# change or go by itself. Where there is no `ip`, none.
own_addresses() {
  python3 -I - <<'PY'
import ipaddress, json, subprocess
try:
    done = subprocess.run(["ip", "-j", "address", "show"], capture_output=True, text=True, timeout=10)
    interfaces = json.loads(done.stdout) if done.returncode == 0 else []
except (OSError, subprocess.SubprocessError, ValueError):
    interfaces = []
found = []
for interface in interfaces if isinstance(interfaces, list) else []:
    for entry in (interface.get("addr_info") or []) if isinstance(interface, dict) else []:
        if not isinstance(entry, dict) or entry.get("scope") != "global":
            continue
        if entry.get("temporary") or entry.get("deprecated") or entry.get("tentative") or entry.get("dadfailed"):
            continue
        try:
            ip = ipaddress.ip_address(entry.get("local", ""))
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
            found.append(str(ip))
for ip in dict.fromkeys(found):
    print(ip)
PY
}

# take_answers <answer>: ADDRESS, NAMES and MORE_ADDRESSES from the person's answer, its words each a
# number LISTED, or an address or a name clients could reach nervus by (kind_of), taken in order and
# each once. The first address is ADDRESS, as --address would be; any other goes into nervus'
# certificate beside it; the names are --name's, the first of them where sign-in links point. An
# install needs an address, for its certificate and for VMs to fetch uploads from, and a DNS name,
# which nervus' certificate needs (ADR-0021 B1), unless this machine's hostname is listed: tls-init
# names it. A restore keeps the backup's certificate, so it takes one, a name or an address, which
# the sign-in links use. If the answer will not do, it fails, saying why in WHY.
take_answers() {
  local words=() word item kind seen=" " taken=0
  ADDRESS= NAMES=() MORE_ADDRESSES=() WHY=
  read -ra words <<<"$1"
  for word in ${words[@]+"${words[@]}"}; do
    item=$word
    if [[ $word =~ ^[0-9]+$ ]]; then
      [[ $word =~ ^[1-9][0-9]{0,2}$ ]] && [ "$word" -le ${#LISTED[@]} ] \
        || { WHY="$word is not one of the numbers listed"; return 1; }
      item=${LISTED[word - 1]}
    fi
    case $seen in *" $item "*) continue ;; esac
    seen="$seen$item "
    kind=$(kind_of "$item") || { WHY="$word will not do: $kind"; return 1; }
    if [ "$kind" = address ]; then
      if [ -z "$ADDRESS" ]; then ADDRESS=$item; else MORE_ADDRESSES+=("$item"); fi
    else
      NAMES+=("$item")
    fi
    taken=$((taken + 1))
  done
  [ "$taken" -gt 0 ] || { WHY="nothing was typed"; return 1; }
  if [ -n "$RESTORE" ]; then
    [ "$taken" -eq 1 ] \
      || { WHY="a restore takes one, the name or address the backup's nervus had: its certificate is the backup's, so nothing else here would be used"; return 1; }
    return 0
  fi
  [ -n "$ADDRESS" ] \
    || { WHY="none of them is an IP address: nervus' certificate needs one, and VMs fetch uploads from it"; return 1; }
  [ ${#NAMES[@]} -gt 0 ] || [ -z "$HOST_FAULT" ] \
    || { WHY="none of them is a DNS name, and nervus' certificate needs one: $HOST_FAULT"; return 1; }
}

# ask_address (ADR-0032 question 3a): without --address, ADDRESS and NAMES asked of the person, so the
# release page's line runs as it is pasted, with nothing in it to edit. This machine knows its own
# addresses better than the person does: it lists them and its hostname, numbered; an address or a
# name typed in is taken too. Asked again until the answer will do; at the end of input, nothing changed.
ask_address() {
  local line count i kind
  LISTED=() HOST_FAULT=
  while IFS= read -r line; do LISTED+=("$line"); done < <(own_addresses)
  count=${#LISTED[@]}
  # Its hostname, which tls-init names in the certificate, unless the certificate could not hold it
  # or no other computer could use it; then an install must be given a DNS name.
  line=$(hostname 2>/dev/null || true)
  if [ -z "$line" ]; then
    HOST_FAULT="install.sh could not read this machine's hostname to use instead"
  elif kind=$(kind_of "$line"); [ "$kind" = name ]; then
    LISTED+=("$line")
  else
    HOST_FAULT="this machine's hostname, $line, cannot be used instead (${kind/#address/it is an address})"
  fi
  say ""
  if [ -n "$RESTORE" ]; then
    say "Which name or address will your clients reach the restored nervus at? Its certificate is the"
    say "backup's, so give the one the backup's nervus had, which its clients trust. Its sign-in links"
    say "use it; nothing else is taken from this answer."
  else
    say "Which addresses and names will your clients and machines reach nervus at? They go into its"
    say "certificate, and its sign-in links use the first name, or else the first address."
  fi
  if [ "$count" -eq 0 ]; then
    if command -v ip >/dev/null 2>&1; then
      say "This machine has no address another computer could reach it at, as \`ip address\` shows it."
    else
      say "There is no \`ip\` command here to read this machine's addresses with."
    fi
  fi
  if [ ${#LISTED[@]} -gt 0 ]; then
    say "This machine's own:"
    i=0
    while [ "$i" -lt ${#LISTED[@]} ]; do
      if [ "$i" -lt "$count" ]; then say "  $((i + 1))  ${LISTED[i]}"; else say "  $((i + 1))  ${LISTED[i]}  (its hostname)"; fi
      i=$((i + 1))
    done
  fi
  if [ -n "$RESTORE" ]; then
    say "Type its number, or the name or address itself."
  else
    if [ ${#LISTED[@]} -gt 0 ]; then
      say "Type the numbers of the ones they will use, separated by spaces, or type an address or a DNS"
      say "name of your own."
    else
      say "Type the address they will use and a DNS name for nervus, separated by spaces."
    fi
    say "At least one must be an IP address: nervus' certificate needs one, and VMs fetch uploads from it."
    [ -z "$HOST_FAULT" ] || say "And one must be a DNS name, which the certificate needs too: $HOST_FAULT."
  fi
  # A key pressed while the release downloaded, Enter above all, would answer unseen: what waits at the
  # terminal is thrown away before the question is put. Never answers piped in, which are meant.
  if [ -t 0 ]; then python3 -I -c 'import termios; termios.tcflush(0, termios.TCIFLUSH)' 2>/dev/null || true; fi
  while :; do
    if [ -n "$RESTORE" ]; then printf 'Name or address'; else printf 'Addresses and names'; fi
    if [ "$count" -gt 0 ]; then printf ' (Enter alone takes 1, %s): ' "${LISTED[0]}"; else printf ': '; fi
    read -r line || { say ""; die "no answer to which address or name your clients reach nervus at; nothing changed"; }
    [ -n "$line" ] || [ "$count" -eq 0 ] || line=1
    take_answers "$line" && break
    say "  $WHY. Try again."
  done
  url_hosts
}

confirm() {
  [ -n "$YES" ] && return 0
  printf 'Type yes to go ahead: '
  read -r answer || answer=
  [ "$answer" = yes ] || die "nothing changed"
}

# --- nervus' two ports (ADR-0035) ----------------------------------------------------

# port_state <port> <other>: PORT_STATE, free, taken or unknown, for that port on this machine, where nervus
# listens on every address (tools/port-free, on 0.0.0.0, as nervus opens it); where taken, NEXT_PORT, the
# first free port after it that is not <other>; where unknown, PORT_WHY.
port_state() {
  local said status=0
  NEXT_PORT= PORT_WHY=
  said=$(python3 -I "$TREE/tools/port-free" --skip "$2" 0.0.0.0 "$1" 2>&1) || status=$?
  case $status in
    0) PORT_STATE=free ;;
    1) PORT_STATE=taken; NEXT_PORT=${said#taken}; NEXT_PORT=${NEXT_PORT# } ;;
    *) PORT_STATE=unknown; PORT_WHY=${said#unknown }; PORT_WHY=${PORT_WHY:-exit $status} ;;
  esac
}

# cannot_check <port>: that port_state could not tell, said, with the way out should nervus find it taken.
cannot_check() {
  say "  note  install.sh could not check that port $1 is free ($PORT_WHY). If nervus finds it taken, move"
  say "        it to another: sudo ./install.sh --ports"
}

# for_words <client|ui>: what that port is for, in WORDS, and the option that gives it, in OPTION.
for_words() {
  if [ "$1" = client ]; then WORDS="for clients and machines" OPTION=--client-port; else WORDS="for the web UI" OPTION=--ui-port; fi
}

# ask_port <client|ui> <Enter's port> <the other port> <takes|keeps> [<a port nervus holds now>]...: CHOSEN,
# asked for until one will do: a port, not nervus' other, and free, unless nervus holds it now (on --ports).
# Enter alone takes the first free port after a taken one, or, on --ports, keeps nervus' own. At the end of
# input, nothing changed.
ask_port() {
  local which=$1 enter=$2 other=$3 how=$4 line held other_words too=" too"
  shift 4
  for_words "$( [ "$which" = client ] && echo ui || echo client )"; other_words=$WORDS
  for_words "$which"
  [ "$how" = takes ] || too=
  # As ask_address does: a key pressed while the release downloaded would answer unseen.
  if [ -t 0 ]; then python3 -I -c 'import termios; termios.tcflush(0, termios.TCIFLUSH)' 2>/dev/null || true; fi
  while :; do
    printf 'Port %s' "$WORDS"
    if [ -n "$enter" ]; then printf ' (Enter alone %s %s): ' "$how" "$enter"; else printf ': '; fi
    read -r line || { say ""; die "no answer to which port nervus uses $WORDS; nothing changed"; }
    [ -n "$line" ] || line=$enter
    if ! is_port "$line"; then say "  ${line:-nothing} is not a port from 1024 to 65535. Try again."; continue; fi
    if [ "$line" = "$other" ]; then say "  $line is nervus' port $other_words: the two differ. Try again."; continue; fi
    for held in "$@"; do
      if [ "$line" = "$held" ]; then CHOSEN=$line; return 0; fi
    done
    port_state "$line" "$other"
    if [ "$PORT_STATE" = taken ]; then
      say "  $line is taken$too on this machine${NEXT_PORT:+; $NEXT_PORT is free}. Try again."
      continue
    fi
    [ "$PORT_STATE" = free ] || cannot_check "$line"
    CHOSEN=$line
    return 0
  done
}

# choose_port <client|ui> <the port given, or nothing> <nervus' own> <the other port>: CHOSEN, the port given,
# or else nervus' own, checked free; where that is taken, another asked for (question 2 a), before anything is
# made. A port given and taken stops the install, naming it, and so does one taken with --yes.
choose_port() {
  local port=${2:-$3}
  for_words "$1"
  port_state "$port" "$4"
  CHOSEN=$port
  case $PORT_STATE in
    free) return 0 ;;
    unknown) cannot_check "$port"; return 0 ;;
  esac
  [ -z "$2" ] || die "$OPTION $port: port $port is taken on this machine: another program listens on it. Give another, or stop that program; nothing changed"
  [ -z "$YES" ] || die "port $port, nervus' port $WORDS, is taken on this machine: another program listens on it. Give another with $OPTION${NEXT_PORT:+, such as $NEXT_PORT, the first free one after it}: with --yes no one is there to answer; nothing changed"
  say ""
  say "Port $port, nervus' port $WORDS, is taken on this machine: another program listens on it."
  say "nervus can use another: every line and link it gives then names it."
  ask_port "$1" "$NEXT_PORT" "$4" takes
}

# choose_ports: CLIENT_AT and UI_AT, nervus' two ports for this install, each the one given or else the one it
# starts from: START_CLIENT and START_UI, nervus' own, or at a restore the backup's nervus' (backup_ports).
choose_ports() {
  [ "$GIVEN_CLIENT" != "$START_UI" ] || [ -n "$GIVEN_UI" ] \
    || die "--client-port $GIVEN_CLIENT is the web UI's port, $START_UI: the two differ, so give --ui-port too"
  [ "$GIVEN_UI" != "$START_CLIENT" ] || [ -n "$GIVEN_CLIENT" ] \
    || die "--ui-port $GIVEN_UI is the port for clients and machines, $START_CLIENT: the two differ, so give --client-port too"
  choose_port client "$GIVEN_CLIENT" "$START_CLIENT" "${GIVEN_UI:-$START_UI}"
  CLIENT_AT=$CHOSEN
  choose_port ui "$GIVEN_UI" "$START_UI" "$CLIENT_AT"
  UI_AT=$CHOSEN
}

# read_recovery_identity: RECOVERY_IDENTITY, the recovery key's private half, for a restore, asked for once,
# before the plan, as nervus-ctl asks for it (ctl.read_secret), by the machine's own Python: from the terminal
# whenever there is one, not shown, even with something piped in, by getpass, which throws away whatever else
# was typed or pasted there as it puts the terminal back, so that nothing of it is left for the next program,
# the person's own shell, to read, show, run and keep (found by the second review: bash's `read -s` kept it);
# else from standard input, one line, or all of it where it ends without one, read a byte at a time so the
# answers after it stay for this run. It reaches this run through a pipe, and is held by it alone, never
# written to a file or given as an argument, and handed on through a pipe: to tools/backup-ports, and to
# nervus-ctl restore (--identity-fd), so that it is not asked for again (ADR-0035, As built item 10).
read_recovery_identity() {
  RECOVERY_IDENTITY=$(python3 -I -c '
import getpass, os, sys
prompt = sys.argv[1]
try:
    os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
except OSError:
    print(prompt, end="", file=sys.stderr, flush=True)
    line = b""
    while not line.endswith(b"\n"):
        byte = os.read(0, 1)
        if not byte:
            break
        line += byte
    print(file=sys.stderr, flush=True)
    key = line.decode(errors="replace").removesuffix("\n")
else:
    try:
        key = getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        key = ""
if not key:
    sys.exit(1)
print(key)
' "The recovery key's private half (AGE-SECRET-KEY-1…), pasted; it is not shown or saved: ") || RECOVERY_IDENTITY=
  [ -n "$RECOVERY_IDENTITY" ] || die "no recovery key was given, so the backup cannot be opened; nothing changed"
}

# backup_ports: START_CLIENT and START_UI, the ports the backup's nervus was on, which its clients use, read from
# the backup's drop-in (tools/backup-ports, the backup opened with the recovery key, nothing written); a backup
# from before ADR-0035 names none of its own, so nervus' own, 8000 and 8443.
backup_ports() {
  local said status=0
  say ""
  say "install.sh opens the backup now, to read the ports its nervus was on, which its clients use. It asks"
  say "for the recovery key once, for this and the restore."
  read_recovery_identity
  said=$(python3 -I "$TREE/tools/backup-ports" --identity-fd 3 "$RESTORE" 3< <(printf '%s\n' "$RECOVERY_IDENTITY") 2>&1) \
    || status=$?
  [ "$status" = 0 ] || die "${said#backup-ports: }; nothing changed"
  read -r START_CLIENT START_UI <<<"$said"
  is_port "$START_CLIENT" && is_port "$START_UI" || die "tools/backup-ports said $said, not two ports; nothing changed"
}

wait_active() {
  local i
  for i in $(seq 1 15); do
    systemctl is-active --quiet nervus && return 0
    sleep 1
  done
  journalctl -u nervus -n 30 --no-pager >&2 || true
  die "nervus did not start; its journal is above"
}

# build_release: the tree named $RELEASE ($NAMED) into its own folder, $REL, with its own venv;
# on failure, says what failed and $UNFINISHED. The install and the upgrade build alike.
build_release() {
  install -d -m 0755 "$OPT" "$OPT/releases" "$REL"
  # Unpacked as root's, whoever owned the tree: tar run as root keeps the owners it reads, a plain
  # copy's own (ADR-0029 question 12).
  if [ -e "$TREE/.git" ]; then
    git -C "$TREE" archive HEAD | tar -x -C "$REL" --no-same-owner \
      || die "the code could not be copied into $REL, as it says above. $UNFINISHED"
    rm -f "$REL/hosts.yaml"   # never a copy's own inventory
  else
    tar -C "$TREE" --exclude=./secrets --exclude=./.venv --exclude=./transfer --exclude=./releases \
      --exclude=./hosts.yaml --exclude=./.release --exclude=__pycache__ -cf - . | tar -x -C "$REL" --no-same-owner \
      || die "the code could not be copied into $REL, as it says above. $UNFINISHED"
  fi
  # tar run as root gives the folder it unpacks into the mode of the stream's own top folder, which
  # a plain copy's stream has ('./'): the release's folder is 0755 whatever the tree's was.
  chmod 0755 "$REL"
  # What was copied is the release that was named: no file lost, gained or changed on the way.
  [ "$(python3 -I "$TREE/tools/release-name" --full "$REL")" = "$NAMED" ] \
    || die "the code copied into $REL is not the tree named $RELEASE: a file was lost, gained or changed on the way. $UNFINISHED"
  # The venv is built where it stays and filled by its own pip, never through the link: its scripts
  # name the path they were installed at, so a venv cannot be moved (procedure 050).
  python3 -m venv "$REL/.venv"
  # Its libraries from the release's lock: every one at the version this release's tests ran, and
  # each file checked against the SHA-256 the lock names, so one that differs stops here (ADR-0029,
  # settled 2026-11-15). What builds nervus' package is among them.
  "$REL/.venv/bin/pip" install --quiet --require-hashes -r "$REL/requirements.lock" \
    || die "pip could not install nervus' libraries into $REL/.venv, each checked against requirements.lock, as it says above: the package index may be out of reach, or a file there is not the one this release was tested with. $UNFINISHED"
  # Then nervus itself, from the release's own folder, with nothing more fetched.
  "$REL/.venv/bin/pip" install --quiet --no-deps --no-index --no-build-isolation "$REL" \
    || die "pip could not build and install nervus itself into $REL/.venv, as it says above. $UNFINISHED"
  local fit
  fit=$("$REL/.venv/bin/pip" check 2>&1) \
    || { printf '%s\n' "$fit" >&2; die "the libraries installed into $REL/.venv do not fit together, as pip says above: requirements.lock is not this release's. $UNFINISHED"; }
}

# never_ran_here: an install was begun here and nervus has never run: the installer's folders, and
# none of what nervus makes as it runs (its database, its backups, its audit log) or the installer
# once it has started (the recovery key). Only then is removing what is here ever offered: a machine
# may hold an earlier installation's backups, the very ones a restore is being run from.
never_ran_here() {
  [ -d "$OPT/releases" ] && [ ! -e "$STATE/nervus.db" ] && [ ! -e "$STATE/backups" ] \
    && [ ! -e "$LOGDIR/audit.jsonl" ] && [ ! -e "$OPT/secrets/recovery.pub" ]
}

# unfinished_install: that the install here did not finish, and exactly what to remove to start
# again, which the next run could otherwise take for an installed nervus (procedure 051, finding 2).
unfinished_install() {
  local path made=()
  for path in "$OPT" "$LOGDIR" "$STATE/switches.yaml" "$UNIT" "$UNIT.d" "$UNIT_DIR/nervus-backup.service" "$UNIT_DIR/nervus-backup.timer"; do
    if [ -e "$path" ]; then made+=("$path"); fi
  done
  say "install.sh: the install here did not finish, and nervus has never run here, so nothing of yours is in it."
  say "To start again, remove what it made, then run install.sh again:"
  if [ -e "$UNIT" ]; then say "  sudo systemctl disable --now nervus"; fi
  say "  sudo rm -rf ${made[*]}"
  if id nervus >/dev/null 2>&1; then say "  sudo userdel nervus"; fi
}

# stopped_installing: run as an install ends, until nervus has started: if it stopped, what to do.
stopped_installing() {
  if never_ran_here; then
    unfinished_install >&2
  else
    say "install.sh: the install here did not finish. nervus has run here, so what it keeps is left as it is; read what stopped it, above." >&2
  fi
}

# point_at <release>: /opt/nervus/.venv a link to that release's venv, replaced in one step, so
# that whatever starts nervus finds one release or the other, never neither (ADR-0029 question 3a).
point_at() {
  rm -f "$VENV.new"
  ln -s "releases/$1/.venv" "$VENV.new" \
    && python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$VENV.new" "$VENV"
}

# below <number> <number>: whether the first release number is below the second, part by part as
# numbers (0.9.0 is below 0.10.0); both are three numbers with no leading zeros.
below() {
  local a b i
  IFS=. read -ra a <<<"$1"
  IFS=. read -ra b <<<"$2"
  for i in 0 1 2; do
    [ "${a[i]}" -lt "${b[i]}" ] && return 0
    [ "${a[i]}" -gt "${b[i]}" ] && return 1
  done
  return 1
}

# judge_up <since>: whether nervus, started at <since>, is up as its clients need it, not merely
# active (ADR-0029 question 7): active within 20 seconds, on the same main process 5 seconds
# later, its MCP endpoint and web UI answering over HTTPS checked against its own root
# (tools/check-up, which gives it up to a minute to begin listening), still on that main process, and
# nothing in its start lines saying it refuses clients. If not, $WHY says why.
judge_up() {
  local i pid again journal
  WHY=
  for i in $(seq 1 20); do systemctl is-active --quiet nervus && break; sleep 1; done
  systemctl is-active --quiet nervus || { WHY="it did not become active within 20 seconds"; return 1; }
  pid=$(systemctl show -p MainPID --value nervus)
  sleep 5
  again=$(systemctl show -p MainPID --value nervus)
  [ "$pid" != 0 ] && [ "$pid" = "$again" ] || { WHY="it did not stay running (main process $pid, then $again, where 0 is none)"; return 1; }
  WHY=$(python3 -I "$TREE/tools/check-up" "$OPT/secrets/tls-root.crt" "$MCP_PORT" "$UI_PORT" 2>&1) || return 1
  # That can take a while, and a release that restarts may answer between one fall and the next.
  again=$(systemctl show -p MainPID --value nervus)
  [ "$pid" = "$again" ] || { WHY="it restarted while it was being checked (main process $pid, then $again)"; return 1; }
  # Read first, then search: with pipefail, `journalctl | grep -q` can say "not found" when grep
  # stops early on a match, the one case this must catch.
  journal=$(journalctl -u nervus --since "$1" --no-pager -q 2>/dev/null || true)
  if grep -q 'off switch is fixed' <<<"$journal"; then
    WHY="it says its off switch is unreadable, so it refuses every client"; return 1
  fi
  if grep -q -- '--proxmox ' "$DROPIN" && grep -q 'no inventory entry is marked' <<<"$journal"; then
    WHY="it has no Proxmox host: no inventory entry is marked hypervisor: proxmox"; return 1
  fi
  WHY=
}

# start_and_judge: nervus started on the release the link names, and judged. STARTED, when.
start_and_judge() {
  STARTED=$(date '+%Y-%m-%d %H:%M:%S')
  systemctl start nervus || true
  judge_up "$STARTED"
}

# last_words: nervus' own last lines since it was started, which say why it is not up in words a
# person can act on: a release's traceback, or systemd's "Permission denied" (procedure 051, finding 4).
last_words() {
  say "Its journal since it started, the last lines:"
  journalctl -u nervus --since "$STARTED" -n 15 --no-pager -q -o cat 2>/dev/null | cut -c1-200 | sed 's/^/    /' || true
}

# find_installed: WAS, the release an installation by this installer runs: the one its link names
# (ADR-0029 question 3a), in the installer's own words, its drop-in's first line the installer's.
# Empty for any other installation.
find_installed() {
  WAS=
  if [[ $(readlink "$VENV" 2>/dev/null) =~ ^releases/((0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}-[0-9a-f]{12})/\.venv$ ]] \
      && [ -d "$OPT/releases/${BASH_REMATCH[1]}/.venv" ] && [ "$(head -n 1 "$DROPIN" 2>/dev/null)" = "$MARKER" ]; then
    WAS=${BASH_REMATCH[1]}
  fi
}

# dropin_for <unit file> [<client port> <web UI port> <client port now> <web UI port now> <the unit's
# client port> <the unit's web UI port>]: the installer's drop-in for that unit, on standard output: its
# command line, then the installation's own flags, which are whatever follows the installed unit's
# command line in the drop-in now (ADR-0029 question 5a). A drop-in that is not as the installer writes
# it fails, saying where it differs. Given ports (--ports, ADR-0035), the drop-in moves nervus to them:
# --bind-port and --ui-port first, each only where it is not the unit's own, and the sign-in links' and
# VMs' addresses at the new port where they named the one before.
dropin_for() {
  python3 -I - "$DROPIN" "$UNIT" "$1" "$MARKER" "${@:2}" <<'PY'
import re, sys
dropin, old_unit, new_unit, marker = sys.argv[1:5]

def command_line(path):
    """A unit's ExecStart, as the installer copies it into the drop-in: from its first line to the
    first that does not end in a backslash, which is given one there, for the flags after it."""
    lines, on = [], False
    for line in open(path).read().splitlines():
        on = on or line.startswith("ExecStart=")
        if on:
            lines.append(line)
            if not line.endswith("\\"):
                return lines[:-1] + [lines[-1] + " \\"]
    sys.exit(f"{path} has no ExecStart")

head = [marker, "[Service]", "ExecStart="]
written = open(dropin).read().splitlines()
expected = head + command_line(old_unit)
for n, line in enumerate(expected):
    if n >= len(written) or written[n] != line:
        sys.exit(f"its line {n + 1} is {written[n] if n < len(written) else 'missing'!r}, where install.sh "
                 f"writes {line!r}: the old unit's command line, then the installation's own flags")
flags = written[len(expected):]
if not flags or flags[-1].endswith("\\") or not all(re.fullmatch(r"    --[a-z][a-z-]* \S+ \\", f) for f in flags[:-1]) \
        or not re.fullmatch(r"    --[a-z][a-z-]* \S+", flags[-1]):
    sys.exit(f"after the old unit's command line, its lines are not the installation's own flags as install.sh "
             f"writes them, one '    --flag value' to a line: {flags!r}")
if len(sys.argv) == 11:
    client, ui, client_now, ui_now, own_client, own_ui = sys.argv[5:11]

    def moved(url, before, after):
        """The address with its port moved, where it named the one before; else as it was."""
        scheme, sep, rest = url.partition("://")
        netloc, slash, path = rest.partition("/")
        host, colon, port = netloc.rpartition(":")
        if not sep or not host or port != before:
            return url
        return f"{scheme}://{host}:{after}{slash}{path}"

    pairs = [line.strip().removesuffix(" \\").split(" ", 1) for line in flags]
    kept = [(flag, moved(value, ui_now, ui) if flag == "--ui-url" else
             moved(value, client_now, client) if flag == "--upload-pull-url" else value)
            for flag, value in pairs if flag not in ("--bind-port", "--ui-port")]
    pairs = ([("--bind-port", client)] if client != own_client else []) \
        + ([("--ui-port", ui)] if ui != own_ui else []) + kept
    flags = [f"    {flag} {value} \\" for flag, value in pairs]
    flags[-1] = flags[-1].removesuffix(" \\")
print("\n".join(head + command_line(new_unit) + flags))
PY
}

# ports_of <drop-in>: MCP_PORT and UI_PORT, which judge_up asks nervus on; fails if it gives none.
# A release may move them, so they are read again for each release nervus is judged on: going back,
# from the drop-in of the release it returns to (put_back).
ports_of() {
  MCP_PORT=$(sed -n 's/^.*--bind-port \([0-9][0-9]*\).*$/\1/p' <<<"$1" | tail -n 1)
  UI_PORT=$(sed -n 's/^.*--ui-port \([0-9][0-9]*\).*$/\1/p' <<<"$1" | tail -n 1)
  [ -n "$MCP_PORT" ] && [ -n "$UI_PORT" ]
}

# place <file> <unit>: a unit file put in place in one step, written beside and renamed over. `install`
# alone removes the one there before it writes, so a full disk would leave no unit to start nervus with,
# going back included. systemd reads no file named .new as a unit.
place() {
  install -m 0644 "$1" "$2.new" && mv -f "$2.new" "$2" && return 0
  rm -f "$2.new"
  return 1
}

# switch_to <release> <drop-in>: that release current, with its units and that drop-in, and systemd
# told. nervus is stopped first. The link, each unit and the drop-in each change in one step. Every step
# is tried, whichever fails, and it fails if any did: going back needs all of them it can get.
switch_to() {
  local folder=$OPT/releases/$1 name failed=
  point_at "$1" || failed=1
  place "$folder/deploy/nervus.service" "$UNIT" || failed=1
  for name in nervus-backup.service nervus-backup.timer; do
    place "$folder/deploy/$name" "$UNIT_DIR/$name" || failed=1
  done
  # Written beside and renamed over, so the drop-in is the old one or the new one, never half of one;
  # systemd reads only a drop-in's .conf files, so the one beside is never read. 0644 as the install
  # makes it: every backup reads it, as nervus' account. By cat, not by bash's own printf: going back
  # with a terminal that has gone, some C libraries keep the lines bash could not write in its buffer,
  # and its printf would write them here.
  { cat > "$DROPIN.new" <<<"$2" && chmod 0644 "$DROPIN.new" && mv -f "$DROPIN.new" "$DROPIN"; } || failed=1
  systemctl daemon-reload || failed=1
  [ -z "$failed" ]
}

# hold_off_backups: the daily backup let finish, and held off until this run ends, however it ends.
hold_off_backups() {
  local i
  systemctl stop nervus-backup.timer
  trap ending EXIT
  for i in $(seq 1 600); do systemctl is-active --quiet nervus-backup.service || break; sleep 1; done
}

GOES_BACK= SWITCHED= STARTED= COPY_DB= KEPT_BEFORE_STOP= RECOVERY_UNSHOWN=

# ending: how a run that has held off the backups ends, however it ends. Before the stop and once nervus
# is judged up, it only lets the backups go on; between them it goes back first (question 7). Nothing
# interrupts that and nothing that fails stops it, a terminal that has gone included: it is the last chance.
ending() {
  local status=$?
  trap '' HUP INT PIPE TERM
  if [ -n "$GOES_BACK" ]; then
    set +eu
    "$GOES_BACK"
    status=1
  fi
  # An upgrade that ended before it stopped nervus never began: the backup it had kept for itself is
  # an ordinary backup again. (One that stopped nervus drops or leaves its own, by how it ends.)
  if [ -n "$KEPT_BEFORE_STOP" ]; then
    "$REL/.venv/bin/nervus-ctl" --unit "$UNIT" upgrade-backup drop "$RELEASE" >/dev/null 2>&1 || true
  fi
  # A recovery key the upgrade made, and a step after it stopped the run before it was shown: its
  # private half, held nowhere else, shown now, as an install's is.
  if [ -n "$RECOVERY_UNSHOWN" ]; then
    say ""
    say "install.sh stopped before its end, after it made the recovery key. Its private half, shown this once:"
    printf '%s\n' "$RECOVERY" | sed 's/^/  /'
    say "Keep it as docs/install.md step 2 says; what stopped the run is above."
  fi
  systemctl start nervus-backup.timer || true
  exit "$status"
}

# goes_back_with <function>: from here, at the stop, until nervus is judged up and GOES_BACK is emptied,
# any way this run ends calls that function: a step that fails, which set -e ends it at; a signal, taken
# once the step under way ends; or the judge. NOT_UP says why, each step setting it first.
goes_back_with() {
  GOES_BACK=$1
  trap 'NOT_UP="this run was stopped by a signal"; exit 1' HUP INT PIPE TERM
}

# put_back <release>: nervus on the release it was on, and judged: stopped, whatever it is doing; that
# release current again if the switch began; the database's copy put back if the new release may have
# moved on from it, removed if it never started, the database then being as it was. Every step is tried,
# whichever fails, and AS_BEFORE says whether all of them did. Whether nervus is up is what it returns.
put_back() {
  AS_BEFORE="and runs as before"
  systemctl stop nervus || true
  if [ -n "$SWITCHED" ]; then
    switch_to "$1" "$OLD_DROPIN" || AS_BEFORE="and runs, but not all of it could be put back, as it says above"
  fi
  if [ -n "$COPY_DB" ] && [ -n "$STARTED" ]; then
    # A stale write-ahead file would be read into the copy put back.
    { rm -f "$DB-wal" "$DB-shm" && mv -f "$COPY_DB" "$DB"; } \
      || AS_BEFORE="and runs, but not all of it could be put back, as it says above"
  elif [ -n "$COPY_DB" ]; then
    rm -f "$COPY_DB"
  fi
  # Asked on the ports of the drop-in now in place, which is what systemd starts it with: the release
  # it returns to, not the one it came from, which may have moved them and would then be asked where
  # nothing listens, and nervus called down while it answers. If that drop-in cannot be read, on the
  # ports of the one it had, which were read before anything changed.
  ports_of "$(cat "$DROPIN" 2>/dev/null)" || ports_of "$OLD_DROPIN" || true
  start_and_judge
}

# record_down <from> <to> <why>: the record of a run that ends with nervus up on neither release. An
# upgrade's end is an operator record (ADR-0029, "Settled already"), and nervus-ctl writes one with
# nervus stopped. By the nervus-ctl of the release current now, which may be one from before the stage
# "down": it refuses the word, and the same is then said with a stage every release knows, its reason
# beginning NERVUS IS DOWN. Nothing here stops the run: it is on its last chance already.
record_down() {
  "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record down "$1" "$2" --why "$3" >/dev/null 2>&1 \
    || "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record back "$1" "$2" --why "NERVUS IS DOWN: $3" >/dev/null \
    || say "  NOTE  nervus is down, and the record of that could not be written to its audit log"
}

# database_version: the version of nervus' database, read as nervus' account; nothing if it has
# none yet. schema_of <tree>: the version that tree's release knows.
database_version() {
  [ -e "$STATE/nervus.db" ] || return 0
  runuser -u nervus -- python3 -I -c 'import pathlib, sqlite3, sys
print(sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True).execute("PRAGMA user_version").fetchone()[0])' "$STATE/nervus.db"
}
schema_of() {
  sed -n 's/^SCHEMA_VERSION = \([0-9][0-9]*\)$/\1/p' "$1/src/nervus/database.py"
}

# read_off_switch <tree>: what that tree's rule says of the off switch, in SWITCH_NOW; it needs only the
# running release's python. A switch nervus cannot read stops the run here, before anything changes:
# every release refuses every client while it is so, and nothing may overwrite a lock nobody can read.
read_off_switch() {
  SWITCH_NOW=$("$VENV/bin/python" "$1/tools/ensure-switches" --check "$STATE/switches.yaml" 2>&1) \
    || die "${SWITCH_NOW#ensure-switches: STOP  }; nothing changed"
}

# kept_release <running release>: KEPT, the release kept from the last upgrade (ADR-0029 question
# 7b). No record names it (question 3a), so the numbers do: the other release here that is whole,
# whose number is below the running one's. One above is what a failed upgrade, or going back, left;
# another build of the same number counts only if none is below.
kept_release() {
  local folder name number=${1%-*} under=() same=() found=()
  for folder in "$OPT/releases"/*; do
    name=${folder##*/}
    [[ $name =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}-[0-9a-f]{12}$ ]] && [ "$name" != "$1" ] \
      && [ -x "$folder/.venv/bin/nervus" ] || continue
    if below "${name%-*}" "$number"; then
      under+=("$name")
    elif [ "${name%-*}" = "$number" ]; then
      same+=("$name")
    fi
  done
  if [ ${#under[@]} -gt 0 ]; then found=("${under[@]}"); elif [ ${#same[@]} -gt 0 ]; then found=("${same[@]}"); fi
  [ ${#found[@]} -gt 0 ] \
    || die "no release is kept here to go back to: $1 has none before it. To go to a newer release, upgrade from its tree; nothing changed"
  [ ${#found[@]} -eq 1 ] \
    || die "more than one release here could be the one kept (${found[*]}): remove from $OPT/releases those not wanted; nothing changed"
  KEPT=${found[0]}
}

# --- --proxmox: the one change made to an installed nervus -----------------------

if [ -n "$PROXMOX" ]; then
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || die "run it as root"
  grep -qxF "$MARKER" "$DROPIN" 2>/dev/null || die "nervus was not installed by install.sh here; add the flags by hand (docs/install.md)"
  check_address
  grep -q -- '--proxmox ' "$DROPIN" && die "the drop-in already has --proxmox; nothing changed"
  [ -f "$OPT/secrets/proxmox.yaml" ] || die "no $OPT/secrets/proxmox.yaml yet: run tools/proxmox-access on the Proxmox host first"
  "$VENV/bin/python" - "$OPT/hosts.yaml" <<'PY' || die "no entry in hosts.yaml is marked 'hypervisor: proxmox' yet (docs/install.md, A Proxmox host)"
import sys, yaml
hosts = (yaml.safe_load(open(sys.argv[1])) or {}).get("hosts") or []
sys.exit(0 if any(isinstance(h, dict) and h.get("hypervisor") == "proxmox" for h in hosts) else 1)
PY
  # VMs fetch an upload from nervus' port for clients and machines, the one the installation is on (ADR-0035).
  ports_of "$(cat "$DROPIN")" || die "$DROPIN gives no --bind-port or no --ui-port, so the port VMs fetch uploads from is not known; nothing changed"
  say "install.sh will add to $DROPIN:"
  say "    --proxmox /opt/nervus/secrets/proxmox.yaml"
  say "    --upload-pull-url https://$URL_HOST:$MCP_PORT/upload-pull"
  say "and restart nervus."
  confirm
  "$VENV/bin/python" - "$DROPIN" "https://$URL_HOST:$MCP_PORT/upload-pull" <<'PY'
import sys
path, pull = sys.argv[1], sys.argv[2]
text = open(path).read().rstrip("\n")
open(path, "w").write(text + " \\\n    --proxmox /opt/nervus/secrets/proxmox.yaml \\\n"
                      f"    --upload-pull-url {pull}\n")
PY
  systemctl daemon-reload
  systemctl restart nervus
  wait_active
  if journalctl -u nervus -n 30 --no-pager | grep -q "no inventory entry is marked"; then
    die "nervus started but has no Proxmox host; see its journal"
  fi
  ok "nervus restarted with its Proxmox settings"
  exit 0
fi

# --- --ports: an installed nervus moved to other ports (ADR-0035 question 5) --------

# Like --proxmox, a change to an installed nervus that installs nothing from this tree: it needs this
# script and its tools alone, and the machine's own python3.
if [ -n "$PORTS" ]; then
  say "install.sh: reading this machine; nothing changes until you say yes."
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || die "run it as root"
  [ -d "$R/run/systemd/system" ] || die "systemd is not running here; this preview runs nervus under systemd (docs/install.md, Where nervus may run)"
  grep -qxF "$MARKER" "$DROPIN" 2>/dev/null \
    || die "nervus was not installed by install.sh here, so its ports are moved by hand: its drop-in's --bind-port, --ui-port and --ui-url (docs/install.md, By hand); nothing changed"
  command -v python3 >/dev/null 2>&1 || die "there is no python3 here, which install.sh needs to check the ports and write the drop-in; nothing changed"
  OLD_DROPIN=$(cat "$DROPIN")
  ports_of "$OLD_DROPIN" || die "$DROPIN gives no --bind-port or no --ui-port; nothing changed"
  OLD_CLIENT=$MCP_PORT OLD_UI=$UI_PORT
  # The installed unit's own, which the drop-in leaves unnamed (choose_ports, above).
  ports_of "$(cat "$UNIT")" || die "$UNIT gives no --bind-port or no --ui-port; nothing changed"
  UNIT_CLIENT=$MCP_PORT UNIT_UI=$UI_PORT
  [ -f "$OPT/secrets/tls-root.crt" ] \
    || die "no $OPT/secrets/tls-root.crt, nervus' root, which nervus is checked against once it moves; nothing changed"
  NEW_CLIENT=$GIVEN_CLIENT NEW_UI=$GIVEN_UI ASKED=
  if [ -z "$NEW_CLIENT$NEW_UI" ]; then
    [ -z "$YES" ] || die "give --client-port, --ui-port or both: without them install.sh asks, and with --yes no one is there to answer; nothing changed"
    say ""
    say "nervus is on port $OLD_CLIENT for clients and machines and $OLD_UI for the web UI."
    say "Type another for either, or Enter alone to keep it."
    ask_port client "$OLD_CLIENT" "$OLD_UI" keeps "$OLD_CLIENT" "$OLD_UI"
    NEW_CLIENT=$CHOSEN
    ask_port ui "$OLD_UI" "$NEW_CLIENT" keeps "$OLD_CLIENT" "$OLD_UI"
    NEW_UI=$CHOSEN ASKED=1
  fi
  NEW_CLIENT=${NEW_CLIENT:-$OLD_CLIENT} NEW_UI=${NEW_UI:-$OLD_UI}
  [ "$NEW_CLIENT" != "$NEW_UI" ] || die "that would put both of nervus' ports on $NEW_CLIENT: the two differ; nothing changed"
  [ "$NEW_CLIENT $NEW_UI" != "$OLD_CLIENT $OLD_UI" ] || die "nervus is on ports $OLD_CLIENT and $OLD_UI already; nothing changed"
  if [ -z "$ASKED" ]; then
    for which in client ui; do
      for_words "$which"
      if [ "$which" = client ]; then port=$NEW_CLIENT other=$NEW_UI; else port=$NEW_UI other=$NEW_CLIENT; fi
      # One nervus holds now, which it gives up as it moves, is not asked about.
      [ "$port" != "$OLD_CLIENT" ] && [ "$port" != "$OLD_UI" ] || continue
      port_state "$port" "$other"
      case $PORT_STATE in
        taken) die "$OPTION $port: port $port is taken on this machine: another program listens on it. Give another, or stop that program; nothing changed" ;;
        unknown) cannot_check "$port" ;;
      esac
    done
  fi
  NEW_DROPIN=$(dropin_for "$UNIT" "$NEW_CLIENT" "$NEW_UI" "$OLD_CLIENT" "$OLD_UI" "$UNIT_CLIENT" "$UNIT_UI") \
    || die "$DROPIN is not as install.sh writes it, so its ports cannot be moved: put it right; nothing changed"
  UI_URL=$(sed -n 's/^ *--ui-url \([^ ]*\).*$/\1/p' <<<"$NEW_DROPIN" | tail -n 1)
  # The name or address sign-in links use, which clients most likely reach nervus by too.
  HOST_NOW=${UI_URL#*://}; HOST_NOW=${HOST_NOW%%/*}
  # Its port left off, if it gives one: an IPv6 address in brackets that gives none is whole as it is.
  case $HOST_NOW in *\]) ;; *) HOST_NOW=${HOST_NOW%:*} ;; esac
  moves() { if [ "$1" = "$2" ]; then printf 'stays on %s' "$1"; else printf 'from %s to %s' "$1" "$2"; fi; }
  say ""
  say "It will move nervus' ports, on this machine:"
  say "  - the port for clients and machines: $(moves "$OLD_CLIENT" "$NEW_CLIENT")"
  say "  - the port for the web UI: $(moves "$OLD_UI" "$NEW_UI")${UI_URL:+; sign-in links at $UI_URL}"
  say "  - its drop-in written again with them. Now:"
  printf '%s\n' "$OLD_DROPIN" | sed 's/^/      /'
  say "    then:"
  printf '%s\n' "$NEW_DROPIN" | sed 's/^/      /'
  say "  - Its certificate does not change: it names addresses and names, not ports, so every client keeps"
  say "    the root it saved"
  say "  - nervus restarted on them, which takes a few seconds: each client's session ends and it connects"
  say "    again, and a call in flight then is cut. Then nervus checked; if it does not answer there, the"
  say "    ports before put back"
  say ""
  confirm
  # put_dropin <text>: the drop-in replaced in one step, as switch_to writes it.
  put_dropin() {
    { cat > "$DROPIN.new" <<<"$1" && chmod 0644 "$DROPIN.new" && mv -f "$DROPIN.new" "$DROPIN"; } && systemctl daemon-reload
  }
  put_dropin "$NEW_DROPIN" || die "the drop-in could not be written, as it says above; nervus runs on, on $OLD_CLIENT and $OLD_UI"
  ok "the drop-in, with nervus' new ports"
  STARTED=$(date '+%Y-%m-%d %H:%M:%S')
  systemctl restart nervus || true
  ports_of "$NEW_DROPIN"
  if ! judge_up "$STARTED"; then
    NOT_UP=$WHY
    say "nervus is not up on its new ports: $NOT_UP"
    last_words
    say "Putting its ports before back."
    put_dropin "$OLD_DROPIN" || true
    STARTED=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl restart nervus || true
    ports_of "$OLD_DROPIN"
    if judge_up "$STARTED"; then
      die "nervus did not answer on its new ports ($NOT_UP), so it went back to its ports before, $OLD_CLIENT and $OLD_UI, and runs as before. nervus' journal (journalctl -u nervus) is left for reading"
    fi
    die "NERVUS IS DOWN: it did not answer on its new ports ($NOT_UP), nor, put back, on $OLD_CLIENT and $OLD_UI ($WHY). Read its journal: journalctl -u nervus -n 50"
  fi
  ok "nervus is up on $NEW_CLIENT and $NEW_UI: active and steady, answering MCP and its web UI as itself"
  say ""
  say "nervus is on its new ports: $NEW_CLIENT for clients and machines, $NEW_UI for the web UI."
  if [ "$NEW_CLIENT" != "$OLD_CLIENT" ]; then
    say "Each client must change the port in nervus' address, in its own settings, to $NEW_CLIENT"
    say "(docs/clients.md): https://$HOST_NOW:$NEW_CLIENT/mcp"
    say "A machine enrolled needs nothing: nothing it keeps names nervus' ports."
  else
    say "Clients need nothing: only the web UI moved${UI_URL:+, to $UI_URL}."
  fi
  exit 0
fi

# --- --back: to the release kept from the last upgrade (ADR-0029 question 7b) ------

# It installs nothing from this tree, so what a tree must be for an install or an upgrade does not
# apply: it needs only this script and tools/check-up, from a clone in any state or from a release's
# own folder.
if [ -n "$BACK" ]; then
  say "install.sh: reading this machine; nothing changes until you say yes."
  [ "$(id -u)" = 0 ] || [ -n "$R" ] || die "run it as root"
  [ -d "$R/run/systemd/system" ] || die "systemd is not running here; this preview runs nervus under systemd (docs/install.md, Where nervus may run)"
  find_installed
  if never_ran_here; then unfinished_install >&2; exit 1; fi
  [ -n "$WAS" ] || die "the nervus here was not installed by this installer in release folders ($VENV is not its link into $OPT/releases, or its drop-in's first line is not install.sh's), so it has no release kept to go back to; nothing changed"
  NOW=$WAS
  kept_release "$NOW"
  FOLDER=$OPT/releases/$KEPT

  # While the database's version is one that release knows: once a migration has run it would refuse it.
  DB_KEPT=$(schema_of "$FOLDER")
  [[ $DB_KEPT =~ ^[0-9]+$ ]] || die "$FOLDER/src/nervus/database.py gives no SCHEMA_VERSION; nothing changed"
  DB_NOW=$(database_version) || die "the database, $STATE/nervus.db, cannot be read as nervus' account; nothing changed"
  if [ -n "$DB_NOW" ] && [ "$DB_NOW" -gt "$DB_KEPT" ]; then
    # That backup is kept until the next upgrade, under a name that says which upgrade it was made
    # before (ADR-0029 step 7). Looked for as nervus' account, in its own folder; named if it is there.
    BEFORE=$(runuser -u nervus -- ls "$STATE/backups" 2>/dev/null | grep -F -- ".before-$NOW.tar.gz.age" | tail -n 1 || true)
    die "the database's version, $DB_NOW, is newer than $KEPT knows, $DB_KEPT: a migration has run since the upgrade, so going back is refused. Only the backup made before the upgrade holds a database that release can use${BEFORE:+: it is kept as $STATE/backups/$BEFORE}, and restoring it loses everything done since (docs/install.md, Backups); nothing changed"
  fi

  OLD_DROPIN=$(cat "$DROPIN")
  NEW_DROPIN=$(dropin_for "$FOLDER/deploy/nervus.service") \
    || die "$DROPIN is not as install.sh writes it, so going back cannot write it again: put it right; nothing changed"
  ports_of "$OLD_DROPIN" || die "$DROPIN gives no --bind-port or no --ui-port to check nervus on if it has to return to $NOW; nothing changed"
  ports_of "$NEW_DROPIN" || die "$KEPT's command line gives no --bind-port or no --ui-port to check nervus on; nothing changed"
  [ -f "$OPT/secrets/tls-root.crt" ] \
    || die "no $OPT/secrets/tls-root.crt, nervus' root, which nervus is checked against once it starts; nothing changed"
  read_off_switch "$FOLDER"

  say ""
  say "It will go back from $NOW to $KEPT, the release kept from the last upgrade:"
  say "  - nervus stopped and started on $KEPT, which takes a few seconds: each client's"
  say "    session ends and it connects again, and a call in flight then is cut"
  say "  - the database kept as it is, at version ${DB_NOW:-none yet}: $KEPT ignores any table it does not know"
  if [ "$NEW_DROPIN" = "$OLD_DROPIN" ]; then
    say "  - the service, and the backup's service and timer, from $KEPT; its drop-in, the same"
  else
    say "  - the service, and the backup's service and timer, from $KEPT; its drop-in written again"
    say "    with its command line and this installation's own flags. Now:"
    printf '%s\n' "$OLD_DROPIN" | sed 's/^/      /'
    say "    then:"
    printf '%s\n' "$NEW_DROPIN" | sed 's/^/      /'
  fi
  say "  - then nervus checked; if it is not up as its clients need it, or a step after the stop fails,"
  say "    it returns to $NOW by itself"
  say "  - $NOW's folder stays in $OPT/releases until the next upgrade"
  say ""
  confirm

  hold_off_backups
  "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record back "$KEPT" "$NOW" --why "on the operator's word: install.sh --back" >/dev/null \
    || die "the first record of going back could not be written to nervus' audit log, so it does not begin (ADR-0001 s10). Nothing was stopped: nervus runs on, on $NOW"

  # Not up, as a failed upgrade is not, or anything else on the way: back where it was, by itself (question 7).
  back_returns() {
    say "nervus is not up on $KEPT: $NOT_UP"
    [ -z "$STARTED" ] || last_words
    say "Returning to $NOW."
    if put_back "$NOW"; then
      "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record up "$KEPT" "$NOW" --why "returned to it: $KEPT was not up: $NOT_UP" >/dev/null \
        || say "  NOTE  nervus is back, but its record of returning could not be written to its audit log"
      complain "going back did not finish, so nervus returned to $NOW by itself, $AS_BEFORE. Why: $NOT_UP. nervus' journal (journalctl -u nervus) is left for reading"
    else
      record_down "$KEPT" "$NOW" "not up on $KEPT ($NOT_UP), nor, returned, on $NOW ($WHY)"
      complain "NERVUS IS DOWN: it was not up on $KEPT ($NOT_UP), nor, returned, on $NOW ($WHY). Read its journal: journalctl -u nervus -n 50. Restoring a backup on this machine is docs/install.md, Backups"
    fi
  }
  NOT_UP="systemctl could not stop nervus, as it says above"
  goes_back_with back_returns
  systemctl stop nervus
  NOT_UP="the switch to $KEPT failed, as it says above"
  SWITCHED=1
  switch_to "$KEPT" "$NEW_DROPIN"
  if start_and_judge; then
    GOES_BACK=
    ok "nervus is up on $KEPT: active and steady, answering MCP and its web UI as itself"
    "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record back "$KEPT" "$NOW" --why "done: nervus runs $KEPT again" >/dev/null \
      || say "  NOTE  nervus is up, but the last record of going back could not be written to its audit log"
    say ""
    say "nervus has gone back, from $NOW to $KEPT, and is running. No client's configuration changes."
    say "$NOW's folder stays in $OPT/releases until the next upgrade; to go forward again, run"
    say "install.sh --upgrade from its tree."
    exit 0
  fi
  NOT_UP=$WHY
  exit 1
fi

# --- 1. read, change nothing -------------------------------------------------------

say "install.sh: reading this machine; nothing changes until you say yes."
[ "$(id -u)" = 0 ] || [ -n "$R" ] || die "run it as root"
[ -d "$R/run/systemd/system" ] || die "systemd is not running here; this preview runs nervus under systemd (docs/install.md, Where nervus may run)"

INSTALLED=
if [ -e "$OPT" ] || [ -e "$UNIT" ] || id nervus >/dev/null 2>&1; then INSTALLED=1; fi
[ -n "$INSTALLED" ] || [ -z "$UPGRADE" ] \
  || die "nervus is not installed here, so there is nothing to upgrade: install it, without --upgrade; nothing changed"

SOURCE=
if [ -e "$TREE/.git" ]; then
  command -v git >/dev/null 2>&1 || die "this folder is a git clone, but git is not installed"
  # As root, under sudo, whatever git writes in a person's clone becomes root's: `status` leaves the
  # clone as it found it, its index not refreshed (procedure 051, finding 1).
  [ -z "$(GIT_OPTIONAL_LOCKS=0 git -C "$TREE" status --porcelain --untracked-files=no)" ] \
    || die "this clone has uncommitted changes; install.sh installs only a committed tree. Commit or discard them"
  SOURCE="commit $(git -C "$TREE" rev-parse --short HEAD) of $TREE"
else
  [ -f "$TREE/pyproject.toml" ] && [ -d "$TREE/src/nervus" ] || die "$TREE is not nervus' repository"
  SOURCE="the tree at $TREE (not a git clone)"
fi

MISSING=() PACKAGES=()
# missing_commands: what nervus needs besides Python and this machine lacks, added to MISSING, and
# the packages that hold them to PACKAGES.
missing_commands() {
  command -v ssh-keygen >/dev/null 2>&1 || { MISSING+=("ssh-keygen"); PACKAGES+=(openssh-client); }
  command -v useradd >/dev/null 2>&1 || { MISSING+=("useradd"); PACKAGES+=(passwd); }
  command -v runuser >/dev/null 2>&1 || { MISSING+=("runuser"); PACKAGES+=(util-linux); }
  command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1 || { MISSING+=("age"); PACKAGES+=(age); }
}

# Python first. install.sh needs it itself before it can read this tree: to check --address, or to
# ask for it, and to name the release (tools/release-name). A machine without one is given it at a
# yes of its own, and then read as any other. ADR-0023 question 5a promised it Python; checked with
# the Python it lacked, its address was called no address instead, and naming its release would have
# stopped it next.
if ! command -v python3 >/dev/null 2>&1; then
  if ! command -v apt-get >/dev/null 2>&1; then
    MISSING+=("python3, 3.11 or later")
    missing_commands
    die "missing, and no apt-get to install them with: ${MISSING[*]}. Install them, then run it again"
  fi
  say ""
  say "This machine has no Python, which install.sh needs itself before it can read this folder and"
  say "show its plan. It will first run:"
  say "  apt-get update, then apt-get install python3 python3-venv"
  say "Nothing else changes until it has shown its whole plan and you have said yes to that too."
  confirm
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv
  command -v python3 >/dev/null 2>&1 || die "apt-get installed python3, yet there is no python3 to run here"
  ok "installed python3 python3-venv"
  STAYS="python3 and python3-venv, installed first, stay installed"
fi
[ -n "$UPGRADE$ASK" ] || { check_address; check_names; }
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  die "Python $(python3 -c 'import platform; print(platform.python_version())') is too old; nervus needs 3.11 or later"
elif ! python3 -c 'import venv, ensurepip' 2>/dev/null; then
  MISSING+=("Python's venv"); PACKAGES+=(python3-venv)
fi
missing_commands
if [ ${#MISSING[@]} -gt 0 ] && ! command -v apt-get >/dev/null 2>&1; then
  die "missing, and no apt-get to install them with: ${MISSING[*]}. Install them, then run it again"
fi

# The folder the code goes in is named for its release, the number and the code of exactly what
# will be installed: a clone's committed tree, or the plain copy (ADR-0029 question 3a).
# release-name runs on the machine's own python3, so it comes after the checks above: Python is
# here by now, and the version check refused one older than 3.11, which has no tomllib to read
# pyproject.toml with.
if [ -e "$TREE/.git" ]; then
  NAMED=$(git -C "$TREE" archive HEAD | python3 -I "$TREE/tools/release-name" --full --archive) \
    || die "this clone's release cannot be named (release-name says why, above); nothing changed"
else
  NAMED=$(python3 -I "$TREE/tools/release-name" --full "$TREE") \
    || die "this tree's release cannot be named (release-name says why, above); nothing changed"
fi
read -r RELEASE NUMBER _ <<<"$NAMED"
REL=$OPT/releases/$RELEASE
# Its lock is this release's: made for its number, and holding what pyproject.toml names. A release
# is installed from its lock or not at all.
python3 -I "$TREE/tools/lock-libraries" --check "$TREE" >/dev/null \
  || die "this tree's requirements.lock is not its release's (lock-libraries says why, above); nothing changed"

find_installed
if never_ran_here; then unfinished_install >&2; exit 1; fi
if [ -n "$INSTALLED" ] && [ -z "$UPGRADE" ]; then
  die "nervus is already installed here ($OPT, $UNIT or the account nervus exists); nothing changed. It runs ${WAS:-a release not installed by this installer in release folders}, and this tree holds $RELEASE.$([ -n "$WAS" ] && printf ' To upgrade it to this tree: sudo %s/install.sh --upgrade' "$TREE")"
fi

# --- --upgrade: from the release installed here to this tree's (ADR-0029) ----------

if [ -n "$UPGRADE" ]; then
  # Only an installation this installer made in release folders (question 8a); any other is
  # upgraded by hand.
  [ -n "$WAS" ] || die "the nervus here was not installed by this installer in release folders ($VENV is not its link into $OPT/releases, or its drop-in's first line is not install.sh's), so it is upgraded by hand (docs/install.md); nothing changed"
  WAS_NUMBER=${WAS%-*}
  below "$NUMBER" "$WAS_NUMBER" \
    && die "this tree holds $NUMBER, older than the $WAS_NUMBER installed here: an upgrade never goes back (question 2a); nothing changed"
  [ "$RELEASE" != "$WAS" ] || die "nothing to do: this tree's release, $RELEASE, is the one installed here; nothing changed"

  # The drop-in written again (question 5a): the new unit's command line, then the installation's
  # own flags, which are whatever follows the old unit's command line in it. A drop-in that is not
  # as the installer writes it stops the upgrade, saying where it differs.
  OLD_DROPIN=$(cat "$DROPIN")
  NEW_DROPIN=$(dropin_for "$TREE/deploy/nervus.service") \
    || die "$DROPIN is not as install.sh writes it, so the upgrade cannot write it again: put it right, or upgrade by hand (docs/install.md); nothing changed"
  ports_of "$OLD_DROPIN" \
    || die "$DROPIN gives no --bind-port or no --ui-port to check nervus on if it has to go back; nothing changed"
  ports_of "$NEW_DROPIN" \
    || die "the new release's command line gives no --bind-port or no --ui-port to check nervus on; nothing changed"
  [ -f "$OPT/secrets/tls-root.crt" ] \
    || die "no $OPT/secrets/tls-root.crt, nervus' root, which nervus is checked against once it starts; nothing changed"
  read_off_switch "$TREE"

  # The database's version (question 6a): never above what the new release knows; copied first,
  # as nervus' account, where it rises, so that going back can put the copy back.
  DB=$STATE/nervus.db
  DB_NEW=$(schema_of "$TREE")
  [[ $DB_NEW =~ ^[0-9]+$ ]] || die "this tree's src/nervus/database.py gives no SCHEMA_VERSION; nothing changed"
  COPY_DB=
  DB_NOW=$(database_version) || die "the database, $DB, cannot be read as nervus' account; nothing changed"
  if [ -n "$DB_NOW" ]; then
    [ "$DB_NOW" -le "$DB_NEW" ] \
      || die "the database's version, $DB_NOW, is newer than this release knows, $DB_NEW, so it would refuse it; nothing changed"
    if [ "$DB_NOW" -lt "$DB_NEW" ]; then COPY_DB=$DB.before-$RELEASE; fi
  fi

  CHECKED=$("$VENV/bin/nervus-ctl" --unit "$UNIT" backup --last-check 2>&1) || CHECKED="unknown: $CHECKED"
  # What changed since the installed release, newest first: CHANGES.md's sections above its number,
  # up to this tree's (question 9a); and what each says each client must do.
  changes() {  # changes <all|clients>
    python3 -I - "$TREE/CHANGES.md" "$WAS_NUMBER" "$NUMBER" "$1" <<'PY'
import re, sys
path, was, now, what = sys.argv[1:5]
number = lambda text: tuple(int(part) for part in text.split("."))
release = re.compile(r"((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})(?: .*)?")
try:
    parts = re.split(r"^## (.*)\n?", open(path).read(), flags=re.M)
except OSError:
    sys.exit(0)
for heading, body in zip(parts[1::2], parts[2::2]):
    found = release.fullmatch(heading)
    if found and number(was) < number(found.group(1)) <= number(now):
        if what == "all":
            print(f"      ## {heading}\n" + "\n".join(f"      {line}" if line else "" for line in body.strip().splitlines()))
        else:
            says = re.search(r"^\*\*What each client must do:\*\*(.*?)(?=^\*\*|\Z)", body, re.M | re.S)
            print(f"  {found.group(1)}: " + " ".join((says.group(1) if says else "nothing said").split()))
PY
  }

  say ""
  say "It will upgrade nervus $WAS_NUMBER to $NUMBER, from $SOURCE:"
  say "  - installed now: $WAS; this tree: $RELEASE$([ "$NUMBER" = "$WAS_NUMBER" ] && printf ', the same number with other code: a build between exports')"
  if [ "$NUMBER" != "$WAS_NUMBER" ]; then
    say "  - what changed, from CHANGES.md:"
    changes all
  fi
  [ ${#PACKAGES[@]} -gt 0 ] && say "  - apt-get update, then apt-get install ${PACKAGES[*]} (missing: ${MISSING[*]})"
  [ -e "$REL" ] && say "  - $REL, here already and not the release running, removed first"
  say "  - the new release built beside the running one, root's, in $REL, while nervus serves on,"
  say "    its libraries fetched from the package index, each file checked against requirements.lock"
  say "  - a backup first, by the running release, into $STATE/backups, and kept until the next upgrade;"
  say "    the recovery key: $CHECKED"
  say "  - nervus stopped and started on the new release, which takes a few seconds: each client's"
  say "    session ends and it connects again, and a call in flight then is cut"
  if [ -n "$COPY_DB" ]; then
    say "  - the database's version rises from $DB_NOW to $DB_NEW: it is copied first, to $COPY_DB, so that"
    say "    going back can put it back, losing what the new release wrote in the meantime"
  else
    say "  - the database kept as it is, at version ${DB_NOW:-none yet}"
  fi
  say "  - the off switch: ${SWITCH_NOW#ensure-switches: }"
  if [ "$NEW_DROPIN" = "$OLD_DROPIN" ]; then
    say "  - the service, and the backup's service and timer, from the new release; its drop-in, the same"
  else
    say "  - the service, and the backup's service and timer, from the new release; its drop-in written again"
    say "    with the new release's command line and this installation's own flags. Now:"
    printf '%s\n' "$OLD_DROPIN" | sed 's/^/      /'
    say "    then:"
    printf '%s\n' "$NEW_DROPIN" | sed 's/^/      /'
  fi
  say "  - then nervus checked; if it is not up as its clients need it, or a step after the stop fails,"
  say "    it goes back to $WAS by itself"
  say ""
  confirm
  STAYS=

  if [ ${#PACKAGES[@]} -gt 0 ]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${PACKAGES[@]}"
    ok "installed ${PACKAGES[*]}"
  fi

  # Built beside, nervus serving on: the step that fails most often, fetching libraries, changes
  # nothing if it fails (question 3a).
  rm -rf "$REL"
  UNFINISHED="nervus runs on as it was, on $WAS; the folder is left for reading, and the next upgrade removes it"
  build_release
  ok "the new release, $RELEASE, built beside the running one, in $REL"

  # What the new release needs and this installation lacks, made as the installer makes it ("Settled
  # already"); what exists is never replaced. Made while nervus serves on, so that a failure here stops
  # nothing, and before the backup, which then holds it.
  "$REL/.venv/bin/python" "$REL/tools/ensure-switches" --owner nervus "$STATE/switches.yaml" \
    || die "the off switch could not be kept or made, as it says above. $UNFINISHED"
  [ -e "$OPT/secrets/nervus_ed25519" ] || runuser -u nervus -- ssh-keygen -q -t ed25519 -N '' -C nervus -f "$OPT/secrets/nervus_ed25519" \
    || die "nervus' SSH key could not be made, as it says above. $UNFINISHED"
  [ -e "$OPT/secrets/nervus_ca_ed25519" ] || runuser -u nervus -- ssh-keygen -q -t ed25519 -N '' -C nervus-ca -f "$OPT/secrets/nervus_ca_ed25519" \
    || die "nervus' SSH certificate key could not be made, as it says above. $UNFINISHED"

  # The backup first, by the running release, the daily one let finish and held off till the end
  # (question 4a); then the upgrade's first record, without which it does not begin (ADR-0001 s10).
  hold_off_backups
  MADE=$("$VENV/bin/nervus-ctl" --unit "$UNIT" backup 2>&1) \
    || die "the backup did not succeed, as it says: $MADE. Nothing was stopped: nervus runs on, on $WAS"
  BACKUP=$(sed -n 's/^made \([^ ]*\) .*$/\1/p' <<<"$MADE" | head -n 1)
  ok "a backup by the running release: ${BACKUP:-$MADE}"
  # That backup kept until the next upgrade, under a second name the daily keeping never removes. The
  # keeping holds only a day's newest, so a second backup the same day removed this one; and where an
  # upgrade raises the database's version, this is the only backup the release before can read
  # (ADR-0029 step 7). Asked of the release just built, which knows how: the one running may be from
  # before it did. It must succeed, as the backup must, and nothing is stopped yet.
  [ -n "$BACKUP" ] \
    || die "the backup's name could not be read from what nervus-ctl said ($MADE), so it cannot be kept until the next upgrade. Nothing was stopped: nervus runs on, on $WAS"
  KEPT_BACKUP=$("$REL/.venv/bin/nervus-ctl" --unit "$UNIT" upgrade-backup keep "$RELEASE" "$BACKUP" 2>&1) \
    || die "the backup could not be kept until the next upgrade, as it says: $KEPT_BACKUP. Nothing was stopped: nervus runs on, on $WAS"
  KEPT_BEFORE_STOP=1
  # The name it is kept as is the one to check: a backup later the same day removes the daily one.
  KEPT_AS=$(sed -n 's/^kept [^ ]* as \([^ ,]*\), until .*$/\1/p' <<<"$KEPT_BACKUP" | head -n 1)
  case $BACKUP in */*) CHECK=${KEPT_AS:+${BACKUP%/*}/$KEPT_AS} ;; *) CHECK=$KEPT_AS ;; esac
  ok "that backup kept until the next upgrade, whatever the daily keeping removes meanwhile${KEPT_AS:+, as $KEPT_AS}"
  "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record begin "$WAS" "$RELEASE" >/dev/null \
    || die "the upgrade's first record could not be written to nervus' audit log, so it does not begin (ADR-0001 s10). Nothing was stopped: nervus runs on, on $WAS"

  # Not up, or anything else on the way: back to the release before, by itself (question 7), with its
  # unit and drop-in. The new release's folder and the journal stay for reading.
  upgrade_goes_back() {
    say "nervus is not up on $RELEASE: $NOT_UP"
    [ -z "$STARTED" ] || last_words
    say "Going back to $WAS."
    if put_back "$WAS"; then
      "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record back "$WAS" "$RELEASE" --why "$NOT_UP" >/dev/null \
        || say "  NOTE  nervus is back, but its record of going back could not be written to its audit log"
      # The backup kept for this upgrade goes: nervus runs again on the release that made it, which needs
      # no second name for it. By the release that was built, the only one sure to know how. Where nervus
      # is down, below, it stays: a restore would start from it.
      "$REL/.venv/bin/nervus-ctl" --unit "$UNIT" upgrade-backup drop "$RELEASE" >/dev/null 2>&1 || true
      complain "the upgrade did not finish, so nervus went back to $WAS by itself, $AS_BEFORE. Why: $NOT_UP. $REL and nervus' journal (journalctl -u nervus) are left for reading; the next upgrade removes the folder"
    else
      record_down "$WAS" "$RELEASE" "not up on $RELEASE ($NOT_UP), nor, gone back, on $WAS ($WHY)"
      complain "NERVUS IS DOWN: it was not up on $RELEASE ($NOT_UP), nor, gone back, on $WAS ($WHY). Read its journal: journalctl -u nervus -n 50. The backup made first is $BACKUP; restoring it on this machine is docs/install.md, Backups"
    fi
  }
  NOT_UP="systemctl could not stop nervus, as it says above"
  goes_back_with upgrade_goes_back
  KEPT_BEFORE_STOP=
  systemctl stop nervus
  if [ -n "$COPY_DB" ]; then
    NOT_UP="the database could not be copied before its version rises, as it says above"
    rm -f "$COPY_DB"
    runuser -u nervus -- python3 -I -c 'import os, sqlite3, sys
os.umask(0o077)  # as private as the database itself
copy = sqlite3.connect(sys.argv[2]); sqlite3.connect(sys.argv[1]).backup(copy); copy.close()' "$DB" "$COPY_DB"
    ok "the database copied, to $COPY_DB"
  fi
  NOT_UP="the switch to $RELEASE failed, as it says above"
  SWITCHED=1
  switch_to "$RELEASE" "$NEW_DROPIN"
  if start_and_judge; then
    GOES_BACK=
    ok "nervus is up on $RELEASE: active and steady, answering MCP and its web UI as itself"
    RECOVERY=
    if [ ! -e "$OPT/secrets/recovery.pub" ]; then
      # Ctrl-C ignored until ending would show the key, as at install (below).
      INT_WAS=$(trap -p INT)
      trap '' INT
      if RECOVERY=$("$VENV/bin/nervus-ctl" --unit "$UNIT" recovery-key); then
        # Shown at the end; until then, however the run ends, by ending (above).
        RECOVERY_UNSHOWN=1
      else
        RECOVERY="  NOTE  no recovery key could be made: run $VENV/bin/nervus-ctl recovery-key"
      fi
      eval "${INT_WAS:-trap - INT}"
    fi
    [ -z "$COPY_DB" ] || rm -f "$COPY_DB"
    # The release before kept whole, for going back; any older removed (question 3a).
    for old in "$OPT/releases"/*; do
      case ${old##*/} in "$RELEASE"|"$WAS") ;; *) rm -rf "$old" ;; esac
    done
    # And the backup kept for this upgrade alone: those kept for earlier ones go with their releases.
    "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-backup only "$RELEASE" >/dev/null \
      || say "  NOTE  nervus is up, but a backup kept for an earlier upgrade could not be removed"
    "$VENV/bin/nervus-ctl" --unit "$UNIT" upgrade-record up "$WAS" "$RELEASE" >/dev/null \
      || say "  NOTE  nervus is up, but the upgrade's last record could not be written to its audit log"
    say ""
    say "nervus is upgraded, from $WAS_NUMBER to $NUMBER, and running. The release before, $WAS, is kept"
    say "in $OPT/releases."
    if [ "$NUMBER" != "$WAS_NUMBER" ]; then
      say ""
      say "What each client must do, from CHANGES.md:"
      changes clients
    fi
    [ -z "$RECOVERY" ] || { say ""; printf '%s\n' "$RECOVERY" | sed 's/^/  /'; }
    RECOVERY_UNSHOWN=
    say ""
    say "Check the backup made before the upgrade, kept until the next one, with the recovery key, as after every upgrade:"
    say "  sudo $VENV/bin/nervus-ctl backup --check ${CHECK:-${BACKUP:-<its name>}}"
    exit 0
  fi
  NOT_UP=$WHY
  exit 1
fi

# --- 2. its address, if not given, and the plan ------------------------------------

# Asked last of all it reads, so that nothing which could still refuse the install is found only
# after the person has answered.
[ -z "$ASK" ] || ask_address
# nervus' two ports, checked free before the plan, and others asked for where one is taken (ADR-0035).
[ -n "$OWN_CLIENT" ] && [ -n "$OWN_UI" ] || die "this tree's deploy/nervus.service gives no --bind-port or no --ui-port; nothing changed"
START_CLIENT=$OWN_CLIENT START_UI=$OWN_UI RECOVERY_IDENTITY=
# A restore starts from the backup's, which its clients use (the operator's word on As built item 10).
# A restore opens the backup before its plan, to read the ports its nervus was on (ADR-0035): age first, at a
# yes of its own, as Python is, where the machine lacks it; once every other refusal has had its chance, just
# before the backup is opened (found by the second review). The plan then no longer lists it.
if [ -n "$RESTORE" ] && ! command -v age >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 \
    || die "age is not installed, and there is no apt-get to install it with: install.sh needs it to open the backup before its plan. Install it, then run it again"
  say ""
  say "This machine has no age, which install.sh needs to open the backup and read the ports its nervus was"
  say "on before it shows its plan. It will first run:"
  say "  apt-get update, then apt-get install age"
  say "Nothing else changes until it has shown its whole plan and you have said yes to that too."
  confirm
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y age
  command -v age >/dev/null 2>&1 || die "apt-get installed age, yet there is no age to run here"
  ok "installed age"
  STAYS="${STAYS:+$STAYS; }age, installed first, stays installed"
  KEEP=()
  for ITEM in ${MISSING[@]+"${MISSING[@]}"}; do [ "$ITEM" = age ] || KEEP+=("$ITEM"); done
  MISSING=(${KEEP[@]+"${KEEP[@]}"})
  KEEP=()
  for ITEM in ${PACKAGES[@]+"${PACKAGES[@]}"}; do [ "$ITEM" = age ] || KEEP+=("$ITEM"); done
  PACKAGES=(${KEEP[@]+"${KEEP[@]}"})
fi
[ -z "$RESTORE" ] || backup_ports
choose_ports

say ""
say "It will install nervus $NUMBER from $SOURCE:"
[ ${#PACKAGES[@]} -gt 0 ] && say "  - apt-get update, then apt-get install ${PACKAGES[*]} (missing: ${MISSING[*]})"
say "  - the account nervus, no login; the code and its own venv in $REL, root's, and $VENV a link to that venv"
say "  - its libraries fetched from the package index, each file checked against requirements.lock"
say "  - folders $OPT/secrets (0700), $OPT/transfer and $LOGDIR (0750), owned by nervus, which can change nothing else"
say "  - an empty inventory ($OPT/hosts.yaml) and token file ($OPT/secrets/tokens.yaml, 0600)"
if [ -n "$RESTORE" ]; then
  say "  - no new keys: nervus' keys, certificates, database and audit log from the backup"
  say "      $RESTORE (opened with the recovery key given above), and nervus started in lockdown"
else
  say "  - nervus' SSH key, and its TLS authority and certificate for:"
  say "      $(printf '%s, ' ${NAMES[@]+"${NAMES[@]}"} "$ADDRESS" ${MORE_ADDRESSES[@]+"${MORE_ADDRESSES[@]}"})and this machine's own addresses and hostname"
  say "  - a recovery key, which every backup is locked to; its private half is shown once, at the end"
fi
say "  - a backup once a day, into $STATE/backups (nervus-backup.timer)"
say "  - the service, $UNIT, and its drop-in, with sign-in links at https://$UI_HOST:$UI_AT"
say "  - the off switch, $STATE/switches.yaml, nothing switched off"
say "  - then start nervus, serving HTTPS on $CLIENT_AT (clients and machines) and $UI_AT (web UI)"
say ""
confirm
STAYS=

# --- 3. install ----------------------------------------------------------------------

if [ ${#PACKAGES[@]} -gt 0 ]; then
  # A fresh container template's package lists can name versions the mirror no longer has.
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y "${PACKAGES[@]}"
  ok "installed ${PACKAGES[*]}"
fi

# A failure from here until the link is made leaves only $OPT, which did not exist before this run.
UNFINISHED="The account nervus and the service were not made; remove $OPT (sudo rm -rf $OPT) before running it again"
build_release
# From here until nervus has started, stopping leaves more than the release's folder: it says so,
# and what to remove, whatever stopped it.
trap 'if [ $? -ne 0 ]; then stopped_installing; fi' EXIT
# The link last, once the release is whole: a release's folder no link points at is one an
# install left unfinished.
ln -s "releases/$RELEASE/.venv" "$VENV"
ok "the code and its own venv in $REL, with nervus installed in it, and $VENV a link to that venv"

printf 'hosts: []\n' > "$OPT/hosts.yaml"
useradd --system --home-dir /opt/nervus --shell /usr/sbin/nologin nervus
ok "the account nervus"

install -d -m 0700 "$OPT/secrets"
install -d -m 0750 "$OPT/transfer" "$LOGDIR"
(umask 077; printf 'tokens: []\n' > "$OPT/secrets/tokens.yaml")
# nervus' account gets its own and nothing else: the code, and the folder the link to it is in,
# stay root's, so what root runs is only what root installed (ADR-0029 question 12).
chown -R nervus:nervus "$OPT/secrets" "$OPT/transfer" "$OPT/hosts.yaml" "$LOGDIR"
ok "folders, an empty inventory and an empty token file"

if [ -z "$RESTORE" ]; then
  runuser -u nervus -- ssh-keygen -q -t ed25519 -N '' -C nervus -f "$OPT/secrets/nervus_ed25519"
  # Read as the key's owner reads it, and given a time: root opens nothing by name in a folder
  # another account owns, here as everywhere else in this script. --foreground, since this runs
  # from a terminal, where a plain timeout can be stopped together with what it times.
  ok "nervus' SSH key: $(runuser -u nervus -- timeout --foreground 10 cut -d' ' -f1,2 "$OPT/secrets/nervus_ed25519.pub" | cut -c1-40)…"
  # The authority that signs a certificate for each connection, naming the client
  # and the run in each machine's own log (ADR-0025). Kept as the key above is.
  runuser -u nervus -- ssh-keygen -q -t ed25519 -N '' -C nervus-ca -f "$OPT/secrets/nervus_ca_ed25519"
  ok "nervus' SSH certificate authority: $(runuser -u nervus -- timeout --foreground 10 cut -d' ' -f1,2 "$OPT/secrets/nervus_ca_ed25519.pub" | cut -c1-40)…"

  TLS_NAMES=()
  for n in ${NAMES[@]+"${NAMES[@]}"} "$ADDRESS" ${MORE_ADDRESSES[@]+"${MORE_ADDRESSES[@]}"}; do TLS_NAMES+=(--name "$n"); done
  (cd "$OPT" && runuser -u nervus -- "$VENV/bin/nervus" tls-init --bind-host 0.0.0.0 "${TLS_NAMES[@]}")
  ok "nervus' TLS authority and certificate"
fi

install -d -m 0755 "$UNIT_DIR/nervus.service.d"
install -m 0644 "$REL/deploy/nervus.service" "$UNIT"
{
  printf '%s\n' "$MARKER"
  printf '[Service]\nExecStart=\n'
  awk '/^ExecStart=/{on=1} on{print; if ($0 !~ /\\$/) exit}' "$UNIT" | sed '$s/$/ \\/'
  # Its ports only where they are not the unit's own: with both free, the drop-in is as before (ADR-0035).
  if [ "$CLIENT_AT" != "$OWN_CLIENT" ]; then printf '    --bind-port %s \\\n' "$CLIENT_AT"; fi
  if [ "$UI_AT" != "$OWN_UI" ]; then printf '    --ui-port %s \\\n' "$UI_AT"; fi
  printf '    --ui-url https://%s:%s\n' "$UI_HOST" "$UI_AT"
} > "$DROPIN"
chmod 0644 "$DROPIN"
ok "the service and its drop-in"
install -m 0644 "$REL/deploy/nervus-backup.service" "$REL/deploy/nervus-backup.timer" "$UNIT_DIR/"
ok "the daily backup's service and timer"

"$VENV/bin/python" "$REL/tools/ensure-switches" --owner nervus "$STATE/switches.yaml"
systemctl daemon-reload
if [ -n "$RESTORE" ]; then
  # Checks the backup before it changes anything, keeps what it replaces, and
  # starts nervus in lockdown (ADR-0027 question 5).
  # Handed the recovery key asked for before the plan, through a pipe, so that it is not asked for again.
  "$VENV/bin/nervus-ctl" --unit "$UNIT" restore "$RESTORE" ${YES:+--yes} --identity-fd 3 \
    3< <(printf '%s\n' "$RECOVERY_IDENTITY") \
    || { RECOVERY_IDENTITY=; die "the restore did not finish; nervus is installed but not started. Its output is above"; }
  RECOVERY_IDENTITY=
  systemctl enable nervus
  wait_active
  trap - EXIT
  ok "nervus is restored and running, in lockdown"
  [ -f "$OPT/secrets/recovery.pub" ] \
    || say "  NOTE  the backup held no recovery key, so none is made yet: run $VENV/bin/nervus-ctl recovery-key"
else
  STARTED=$(date '+%Y-%m-%d %H:%M:%S')
  systemctl enable --now nervus
  wait_active
  # Answering its clients, as an upgrade judges it, not merely started: systemd calls a service
  # active the moment its process exists. nervus makes its database as it first starts, and a
  # record in its audit log before that -- the recovery key's, next -- makes it refuse to start
  # for good, as if its database had been lost (procedure 058).
  ports_of "$(cat "$DROPIN")" || die "the service's command line gives no --bind-port or no --ui-port to ask nervus on"
  if ! WHY=$(python3 -I "$TREE/tools/check-up" "$OPT/secrets/tls-root.crt" "$MCP_PORT" "$UI_PORT" 2>&1); then
    last_words >&2
    die "nervus started but does not answer its clients: $WHY. Its own last words are above; no recovery key was made"
  fi
  trap - EXIT
  ok "nervus is running"
  RECOVERY=
  # Ctrl-C ignored, by install.sh and so by nervus-ctl, from before the key is made until a stop would
  # show it: acted on between nervus-ctl keeping the key's public half and printing its private one, it
  # would lock every backup to a key no one has. A Ctrl-C then is dropped, and the run goes on.
  INT_WAS=$(trap -p INT)
  trap '' INT
  if ! RECOVERY=$("$VENV/bin/nervus-ctl" --unit "$UNIT" recovery-key); then
    die "nervus is running, but no recovery key was made, so no backup can be: run $VENV/bin/nervus-ctl recovery-key"
  fi
  ok "the recovery key"
  # Its private half is printed once, at the end, where the steps do not scroll it away. Nothing else
  # holds it: a run that stops before then prints it as it stops.
  recovery_unshown() {
    say ""
    say "install.sh stopped before its end, after it made the recovery key. Its private half, shown this once:"
    printf '%s\n' "$RECOVERY" | sed 's/^/  /'
    say "Keep it as docs/install.md step 2 says; what stopped the run is above."
  }
  trap recovery_unshown EXIT
  eval "${INT_WAS:-trap - INT}"
fi
systemctl enable --now nervus-backup.timer
ok "a backup once a day"

# --- 4. what to do next ------------------------------------------------------------

SHOWN=$(cd "$OPT" && runuser -u nervus -- "$VENV/bin/nervus" tls-fingerprint)
ROOT_FP=$(sed -n 's/.*root certificate SHA-256 //p' <<<"$SHOWN")
# nervus' key as each line it gives to run pins it: a page reaching the person through a browser
# nothing has checked could show a line with another key in it, so the person checks the key the
# page shows above it against this one, read here on nervus' own machine (ADR-0032 question 4).
KEY_PIN=$(sed -n 's/.*public key pin //p' <<<"$SHOWN")
# key_check: what to do with that key, said where the fingerprint is.
key_check() {
  say "  $KEY_PIN"
  say "The web UI's Machines and Clients pages show this key above each line they give you to run."
  say "Before you run one, check that the key shown there is this one; if it is not, do not run it."
}
say ""
if [ -n "$RESTORE" ]; then
  # The tier, the machines, the tokens and every client's trust came back with the backup
  # (procedure 047, finding 3): what is left is to look, lift lockdown, and back it up again.
  say "nervus is restored from $RESTORE and running, in LOCKDOWN: it acts for no client until you"
  say "lift it, once you have looked."
  say ""
  say "Its root certificate's fingerprint, the backup's, unchanged by the restore:"
  say "  $ROOT_FP"
  say ""
  say "nervus' key, the backup's too, as the lines its web UI gives you carry it:"
  key_check
  say ""
  say "Clients and machines need nothing changed: the same root, tokens and certificate authority as"
  say "before. A client that reaches nervus at the same name or address as before works as it is once"
  say "lockdown is lifted. If clients reach it by an address the backup's nervus did not have, add the"
  say "address to its certificate: nervus tls-reissue --name <address> (docs/install.md)."
  say ""
  say "Next, from docs/install.md (Backups):"
  say "  1. Sign in to the web UI with this link (it works once, within 5 minutes; nervus-ctl signin makes another):"
  "$VENV/bin/nervus-ctl" --unit "$UNIT" signin | sed 's/^/     /'
  say "  2. Look before lifting lockdown. The Machines page says when the backup was made: machines added"
  say "     and tokens issued after it are not here: add them again. A client switched off stays off."
  say "  3. Lift lockdown: sudo $VENV/bin/nervus-ctl unlock --all, or on its Clients page."
  say "  4. On its Backups page, make a backup of the restored nervus, and check it with the recovery key:"
  say "       sudo $VENV/bin/nervus-ctl backup --check <its name>"
  STEP=5
  for which in client ui; do
    if [ "$which" = client ]; then now=$CLIENT_AT was=$START_CLIENT given=$GIVEN_CLIENT; else now=$UI_AT was=$START_UI given=$GIVEN_UI; fi
    [ "$now" != "$was" ] || continue
    for_words "$which"
    # Why it is another, truly: given on the command line, or the backup's found taken here.
    if [ -n "$given" ]; then
      say "  $STEP. Its port $WORDS is $now, as given, in place of the backup's $was, which its"
      say "     clients use: change it in each, or move nervus back to it: sudo ./install.sh --ports"
    else
      say "  $STEP. Its port $WORDS is $now, in place of the backup's $was, which was taken here."
      say "     Its clients use the backup's: change it in each, or once that port is free, move nervus"
      say "     back to it: sudo ./install.sh --ports"
    fi
    STEP=$((STEP + 1))
  done
else
  say "nervus is installed and running."
  say ""
  printf '%s\n' "$RECOVERY" | sed 's/^/  /'
  trap - EXIT
  say ""
  say "Its root certificate's fingerprint (keep it with nervus' key below; on a computer with a copy of"
  say "this repository, tools/nervus-trust compares it):"
  say "  $ROOT_FP"
  say ""
  say "nervus' key, as the lines its web UI gives you carry it (keep it with the fingerprint above):"
  key_check
  say ""
  say "Next, from docs/install.md and docs/clients.md:"
  say "  1. Sign in to the web UI with this link (it works once, within 5 minutes; nervus-ctl signin makes another):"
  "$VENV/bin/nervus-ctl" --unit "$UNIT" signin | sed 's/^/     /'
  say "  2. On its setup page, the first it shows, choose nervus' tier (docs/install.md step 3)."
  say "  3. On its Machines page, add each machine nervus will reach (docs/install.md step 3), and on"
  say "     its Clients page, issue a token for each client."
  say "  4. On each computer a client runs on, run the line the Clients page gives you when you issue"
  say "     the client's token, once you have checked that the key it shows above the line is the one"
  say "     printed above. On a computer with a copy of this repository, this saves nervus' root instead:"
  say "       tools/nervus-trust https://$URL_HOST:$CLIENT_AT/mcp --expect '$ROOT_FP'"
fi
say ""
say "Never give nervus full access to this machine (it refuses): an agent could then read nervus'"
say "own key and tokens through nervus (docs/install.md, Where nervus may run)."
