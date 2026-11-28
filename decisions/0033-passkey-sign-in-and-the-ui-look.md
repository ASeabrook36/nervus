# ADR-0033: signing in with a passkey, and the UI's new look

**Status:** **Accepted 2026-11-28, at the operator's word** ("Accept it"). Built, both pieces, and
deployed in 0.5.0 to the first installation (procedure 072). Verification 6 and 7 are observed on the
operator's Mac, in Chrome; 4 and 5 also on that installation; 1 to 5 in tests first seen to fail; 3
in tests only. Not observed: a sign-in by passkey from a browser that had never visited nervus.
Amends ADR-0012 decisions 2 and 4 and ADR-0021 question F, each marked there.
*As first written:* Proposed 2026-11-27. **Question 1 was decided by the operator on 2026-11-27**, in a
Claude Code session, after the session had put the cost too high ("a device that trusts it would
accept any certificate nervus signs"); the cost as it is, under ADR-0021, is in question 1.
The operator's words: "Yes, trust it". **Questions 2 to 9 were decided the same day, each as
recommended** ("All as recommended"). Every question is answered. The record stays Proposed until
its verification is observed. Built, both pieces, 2026-11-27. What building settled is under "As
built", below.
**Date:** 2026-11-27
**Asked for by:** the operator, 2026-11-27, once 0.4.0 was public: "now that real people are seeing
this thing … we need to make the interface a little bit better": a sign-in that needs only the
address and a passkey, and the look of another management page the operator runs, which the
operator holds up as the model ("vastly superior to what we are getting with nervus … a great
step 1. I would like us to move to step 2").
**Builds on:** ADR-0011 question A (sign-in by a printed one-time link); ADR-0012 (the UI's shell
and sign-in); ADR-0021 (nervus' own root, limited to its own names); ADR-0032 question 4 (a laptop
gets nervus' root from a line nervus serves).
**Amends, once Accepted, each to be marked there:** ADR-0012 decision 2 ("no JavaScript") and
the signed-out page of decision 4; ADR-0021 question F (never the operating system's trust store),
for browsers only.
**Evidence:** the management page the operator holds up has run passkey sign-in, in this shape,
since 2026-11-26; its building session answered fourteen questions about it on 2026-11-27, and
its stylesheet and sign-in code were read in this session. No trial of nervus' own is run yet;
verification below says what one must show.
**Written to the policy of ADR-0019:** this record names no system.

## Context

### What signing in is today

The operator opens nervus' address. The browser warns that the certificate is not trusted; the
operator compares a fingerprint and clicks through. The page says to run `nervus-ctl signin` as
root on nervus' machine. That prints a link that works once, within 5 minutes; the link opens a
page with a Sign in button, and the session lasts 12 hours (ADR-0012 decisions 4 and 5). Every
sign-in takes a terminal on another machine, root, and a copy and paste.

### What a passkey changes

A passkey is a key pair a password manager or the device makes for one site. Signing in is one
fingerprint or face touch: the site sends a one-off challenge, the device signs it, and the site
checks the signature against the public half it stored. Nothing secret is typed or sent, and a
passkey made for nervus' address cannot be used on any other, so a look-alike page gets nothing.

Two things browsers require, which today's nervus does not give them:
- **A certificate the browser trusts.** Browsers turn passkeys off on a page whose certificate they
  warned about, even after the warning is clicked through. The other management page works because
  the Mac it is used from trusts its private root.
- **A name, not a bare address.** A passkey belongs to a DNS name. `https://192.0.2.10:8443` cannot
  have one.

And one thing the page needs: a short script, because the browser's passkey prompt can only be
started from a page's script. ADR-0012 decision 2 allows no script; it foresaw "one small script,
decided then".

### What nervus already has

- **A root built to be trusted once** (ADR-0021). Its private key was destroyed the moment it
  signed nervus' issuer, and the issuer may vouch only for nervus' own DNS names. `tools/nervus-trust`
  and the laptop's line (ADR-0032 question 4) already save it for AI clients, after a fingerprint
  comparison.
- **Everything a passkey check needs** in `cryptography`, already a dependency: the signature
  check, and the key format. The small binary format passkeys arrive in (CBOR) needs a reader of
  about 120 lines; the other page's is hand-written the same way.
- **The link**, which stays.

## Questions

### 1. Whether the browser trusts nervus' root

**Story.** The operator opens nervus' address on their Mac. The browser warns, as it does today, and
the passkey button does nothing: the browser has switched passkeys off for this page. That is a
problem, because a passkey sign-in is the point of this record.

a. **The operator's own account on each device they sign in from trusts nervus' root**, once, after
   the same fingerprint comparison `tools/nervus-trust` makes. On macOS that is the login keychain,
   which needs the account's password, not an administrator; on Windows the user's own store; Firefox
   keeps its own and is told separately. It is offered by the laptop's line and by
   `tools/nervus-trust`, with a line that undoes it.
b. Keep the warning, and sign in by link only.

*The cost of a:* every program run by that account then trusts nervus' issuer, not only the
browser. Under ADR-0021 that issuer can vouch only for nervus' own names, so a stolen issuer key
lets the thief pass as nervus, which nervus' own key already allows, and as a site that account
reaches by bare address. Sites reached by name are out of its reach. That is ADR-0021 consequence 3,
widened from AI clients to the whole account.

**Decided by the operator, 2026-11-27: a** ("Yes, trust it").

### 2. What a passkey is for, and what the link stays for

**Story.** The operator replaces their laptop, and the passkey was in a password manager they no
longer use. If passkeys were the only way in, nervus' UI would be shut to them.

a. **The passkey is the everyday way in; the link stays.** The link makes the first passkey (a
   passkey is made only from a signed-in session) and is the way back in. Several passkeys may be
   kept, one per device or password manager, each named. The header lists them, each with when it
   was last used, and Remove, which asks a second time. Removing one does not end the sessions it
   started; `nervus-ctl signout --all` ends every session, as today.
b. Passkeys only, once one is made.

*Recommended: a.* It is how the other page works, and the link costs nothing to keep: it still
needs root on nervus' machine.
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 3. A script on the page

**Story.** The operator presses "Sign in with a passkey" and nothing happens. The browser opens
its passkey prompt only when a script on the page asks it to; a page with no script cannot.

a. **One script, served by nervus, for the passkey button and for making and removing a passkey.**
   The page's security policy allows that script by its fingerprint and nothing else: no other
   script, no script written into a page, nothing from another address. Every other page and
   button works with scripts off, as today; the signed-out page says to use the link when scripts
   are off.
b. No script, and no passkeys.

*Recommended: a.* About 170 lines on the other page. A security tool keeps its rule against loaded
code; it gains one file of its own, checked the same way as the stylesheet.
**Decided by the operator, 2026-11-27: a** ("All as recommended"). **As built, clarified by the
operator the same day** ("As recommended", after a review found the policy names the script by its
address): the policy allows the script by its one address on nervus, and the tag that loads it
carries its fingerprint, which the browser checks before running it. A policy that named it by
fingerprint alone is not honoured for a script loaded from a file by every browser; a tag written
by an attacker could load only the same fixed file.

### 4. How nervus checks a passkey

a. **By its own code on `cryptography`, with no new dependency**: a small reader for the format
   passkeys arrive in; one kind of key only (ES256, the one every password manager makes); the
   device must have checked the person (a fingerprint, a face or a PIN); no proof of who made the
   device is asked for. A challenge lasts 2 minutes, is used up by its first attempt, and only a
   few may wait at once, since anyone may ask for one. A refused sign-in is audited with its reason;
   the browser is told only "refused".
b. A passkey library from PyPI.

*Recommended: a.* ADR-0012 decision 2 holds: the deploy installs no new dependency. The checks are
those the other page runs, and each is tested against a refused case.
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 5. Sessions and dangerous actions

a. **As today: 12 hours from sign-in, not extended by use, whichever way the session began.**
   Dangerous actions keep their second confirming page; none asks for the passkey again.
b. Ask for the passkey again before removing a machine or a client.

*Recommended: a.* The other page runs this way. Asking again is a later decision if wanted.
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 6. The look

**Story.** Friends who installed 0.4.0 open its UI and see plain black text on white, a row of
links and a terminal command. The operator's own other management page, beside it, looks finished.
Nervus looks like a prototype, though it holds root on every machine they own.

a. **The other page's look, dark only.** Its colours, type, cards, buttons, badges and tables,
   carried over as nervus' own stylesheet: dark blue-grey grounds, one blue for the main action,
   green, amber and red for states, 12px corners, the system's own fonts (nothing is loaded from
   elsewhere). Every text colour keeps a contrast of 4.5:1 against every ground, checked by a test.
   The name at the top left is "nervus" in semibold with a small grey word beside it, as the other
   page sets its own name.
b. The same look, with a light version for people whose system is set to light, as nervus follows
   today.

*Recommended: a.* The operator's model is dark only. A light version is a second palette to design
and keep at 4.5:1, for no one who has asked. It can be added later.
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 7. A home page

**Story.** The operator signs in and lands on a page that says only "Signed in". To see whether
anything is wrong, they open four tabs.

a. **An Overview tab as the home page**: machines enrolled and answering, client tokens, calls today
   and how many were refused, the last backup; and the standing warnings, which every page keeps.
b. Keep "Signed in", and land on the audit log.

*Recommended: a.* Each figure is something nervus already holds. It is read when the page loads;
no part of the page updates live (a later decision, if wanted).
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 8. The tabs

a. **The header holds the tabs, each still its own page at its own address**: Overview, Audit log,
   Clients, Machines, Backups, Setup. The open tab is marked as the other page marks it. On the
   right: whether nervus is accepting calls or locked, when the session ends, the passkeys, and Sign out.
b. One page with every tab inside it, as the other page is built.

*Recommended: a.* An address per page keeps what nervus' pages do today: the audit log's filters
live in its address, a row can be linked to, and nothing needs a script.
**Decided by the operator, 2026-11-27: a** ("All as recommended").

### 9. Where this falls in the order

**Story.** A friend clones nervus this week, signs in through a terminal, and sees a prototype; the
container image and the Windows trial, next in the order, change neither.

a. **This comes next, before the container image and the Windows laptop's trial**, in two pieces,
   each released on its own: first the look (pages change, behaviour does not), then passkeys.
b. After the container image and the Windows trial.

*Recommended: a*, at the operator's word of 2026-11-27 that this is "the next step for me".
**Decided by the operator, 2026-11-27: a** ("All as recommended").

## Not chosen

- **A passkey library** (question 4 b): a new dependency on every deploy.
- **The browser's own exception for the certificate** (question 1 b): browsers keep passkeys off
  behind it.
- **A light version** (question 6 b), for now.

## Not settled here

- A phone as the device that signs in: iOS and Android need the root as a profile, with more
  steps. A passkey in a password manager that syncs to the Mac signs in from the Mac.
- Asking for the passkey again before a dangerous action (question 5 b).
- Parts of the page that update live.

## Consequences

1. **For the operator:** after a one-time trust step per device, signing in is the address and one
   touch. The command is needed only for the first passkey and to get back in.
2. **For a friend:** the same, and the laptop's line (ADR-0032) offers the trust step beside the
   one it already takes for AI clients.
3. **For nervus:** one script file; a passkey store in the database; five routes, all POST; the
   page's security policy names the script by its fingerprint; a new stylesheet; an Overview page.
4. **What a stolen issuer key allows** widens from AI clients to the operator's whole account on
   each device that trusts the root (question 1).
5. **Lessons from the other page, built in from the start:** a tab left open after a newer sign-in
   says so in those words, not "this session has ended"; a page that stops checking does not say
   it will check again.

## Order of work

1. This record, decided.
2. The stylesheet and the header with tabs, every page carried over; no behaviour changes (piece 1).
3. The Overview page.
4. Release and deploy piece 1, by procedure.
5. The passkey reader and checker, with tests that each refusal is refused.
6. The passkey store and routes; the signed-out page and the header's passkeys.
7. The script, and the page's security policy for it.
8. The trust step for browsers, in `tools/nervus-trust` and the laptop's line, with its undo.
9. Trial on the operator's Mac, then release and deploy piece 2, by procedure.

## As built

Piece 1 (2026-11-27): the look, the tabs and the Overview, as decided. Piece 2 (2026-11-27):
- **Where passkeys work:** only at the DNS name `--ui-url` gives, over HTTPS. Where it gives an
  address, or the UI serves plain HTTP, the pages offer no passkey and nothing else changes. The
  passkey's name and the one page origin it is used from are both taken from `--ui-url`.
- **Five routes**, all POST, at the UI's top level (`passkey-options`, `passkey-signin`,
  `passkey-make-options`, `passkey-make`, `passkey-remove`), and the script at `nervus.js`.
- **Refusals:** every refused sign-in is audited with its reason (`challenge_used`,
  `challenge_expired`, `challenge_unknown`, `wrong_origin`, `wrong_type`, `wrong_name`,
  `unknown_passkey`, `no_person`, `person_not_checked`, `bad_signature`, `bad_key`,
  `counter_went_back`, `malformed`, `database`); the browser is told the same bytes whatever it was.
- **Anyone who can reach the UI can keep the sign-in challenges full**, so that Sign in with a
  passkey answers "too many waiting" until they stop; the link still works. This is the cap
  question 4 chose, accepted by the operator on 2026-11-27 ("As recommended").
- **Until a tier is chosen**, no passkey is made (ADR-0015 decision A). Removing one takes access
  away, so it is not held back, and, like signing out, stands without its record if that cannot
  be written.
- **The trust step is printed, never run**, by `tools/nervus-trust` and the laptop's line, as the
  line prints every other change (ADR-0032 question 6), with the line that undoes it naming the
  root by its hash. On macOS it trusts the root for websites alone (`-p ssl`), which narrows
  question 1's cost from the whole account to its TLS connections; on Linux it is Chrome's own
  database; on Windows the account's own store.

## Verification

1. A test pushes hostile text through every page in the new look and finds none unescaped, as today.
2. A test checks every text colour against every ground at 4.5:1.
3. A page from every tab, loaded with scripts off, works as today's does.
4. The page's security policy allows only nervus' own script, by its address, and its tag carries its
   fingerprint (question 3, as built); a page with any other script, inline handler or style
   attribute fails a test.
5. A passkey sign-in is refused for: a reused challenge, an expired one, a wrong origin, another
   name's passkey, a removed passkey, a signature that does not check, and no person checked; each
   refusal is audited with its reason.
6. On the operator's Mac, after the trust step: no certificate warning; a passkey is made from a
   session begun by link; a sign-in in a fresh browser takes the address and one touch; Remove
   asks twice and the passkey then signs nothing in; `signout --all` ends a passkey session.
7. The trust step's undo leaves the account's trust store as it was before.
