"""nervus' one script (ADR-0033 question 3): the passkey button on the signed-out page, and making a passkey from
the header. The browser's passkey prompt opens only when a page's script asks for it.

It is served at /nervus.js and nowhere else. The page's security policy allows that one address, and the tag
that loads it carries SCRIPT_INTEGRITY, so a browser runs it only if every byte is these (ui.security_headers). No
page carries a script of its own, an inline handler or a style attribute (tests/test_pages.py checks every page).

The script checks nothing and decides nothing: it carries bytes, as base64url, between the browser's passkey call
and nervus, which checks everything. Where it does not run, the page says so and every other part works: Remove
is a plain form, and signing in by link needs no script.

Its places on the page, found by id, and nothing happens where none is on the page:
    the signed-out page   #passkey-signin (hidden until the script runs), #passkey-signin-button, #passkey-signin-said
    the header            #passkey-make (the same), #passkey-label, #passkey-make-button, #passkey-make-said
Each -said element carries data-origin, the one address passkeys work at; elsewhere the script only says so.
"""

from __future__ import annotations

import base64
import hashlib

SCRIPT = r"""/* nervus.js: signing in with a passkey, and making one (ADR-0033 question 3). nervus checks
   everything; this only carries bytes between the browser's passkey call and nervus, as base64url. */
(function () {
  "use strict";

  function usable() {
    return typeof window.PublicKeyCredential === "function" && typeof navigator.credentials === "object" &&
      navigator.credentials !== null;
  }

  function bytesOf(text) {
    const plain = String(text).replace(/-/g, "+").replace(/_/g, "/");
    const raw = atob(plain + "===".slice((plain.length + 3) % 4));
    const bytes = new Uint8Array(raw.length);
    for (let at = 0; at < raw.length; at += 1) bytes[at] = raw.charCodeAt(at);
    return bytes;
  }

  function textOf(buffer) {
    const bytes = new Uint8Array(buffer);
    let raw = "";
    for (let at = 0; at < bytes.length; at += 1) raw += String.fromCharCode(bytes[at]);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function say(where, text) {
    if (where) where.textContent = text;
  }

  async function post(path, fields) {
    let response;
    try {
      response = await fetch(path, {method: "POST", credentials: "same-origin", body: new URLSearchParams(fields)});
    } catch (error) {
      return {ok: false, status: 0, data: null};
    }
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    return {ok: response.ok, status: response.status, data: data};
  }

  function formToken() {
    const field = document.querySelector('form[action="signout"] input[name="form_token"]');
    return field ? field.value : "";
  }

  const NOT_USED = "No passkey was used: it was cancelled, it timed out, or no passkey for this address was " +
    "offered. A sign-in link still works.";

  async function signIn(button, said) {
    button.disabled = true;
    say(said, "Asking for a passkey…");
    try {
      const asked = await post("passkey-options", {});
      if (!asked.ok || !asked.data || !asked.data.publicKey) {
        say(said, asked.status === 429 ? "Too many sign-ins are waiting just now. Try again in two minutes, " +
          "or use a sign-in link." : "nervus could not be asked just now. Try again, or use a sign-in link.");
        return;
      }
      const given = asked.data.publicKey;
      let credential = null;
      try {
        credential = await navigator.credentials.get({publicKey: {challenge: bytesOf(given.challenge),
          rpId: given.rpId, timeout: given.timeout, userVerification: given.userVerification, allowCredentials: []}});
      } catch (error) {
        credential = null;
      }
      if (!credential || !credential.response) {
        say(said, NOT_USED);
        return;
      }
      say(said, "Checking it…");
      const answer = credential.response;
      const sent = await post("passkey-signin", {credential_id: textOf(credential.rawId),
        client_data_json: textOf(answer.clientDataJSON), authenticator_data: textOf(answer.authenticatorData),
        signature: textOf(answer.signature)});
      if (sent.ok && sent.data && sent.data.signed_in === true) {
        say(said, "Signed in.");
        location.assign("./");
        return;
      }
      say(said, "Refused. If this passkey was removed, sign in with a link instead.");
    } finally {
      button.disabled = false;
    }
  }

  const REASONS = {
    label: "A name is at most 64 characters, on one line.",
    already_made: "That passkey is made already.",
    person_not_checked: "The password manager did not check that it is you, by fingerprint, face or PIN. " +
      "Turn that on for it, and try again.",
    challenge_expired: "It took more than two minutes. Try again.",
    challenge_used: "Another try began meanwhile. Try again.",
    tier_not_chosen: "Choose a tier in Setup first.",
    audit: "nervus could not write its audit log, so the passkey was not kept.",
    database: "nervus could not use its database just now. Try again."
  };

  async function make(button, named, said) {
    button.disabled = true;
    say(said, "Asking nervus…");
    try {
      const asked = await post("passkey-make-options", {form_token: formToken()});
      if (!asked.ok || !asked.data || !asked.data.publicKey) {
        const why = asked.data && REASONS[asked.data.reason];
        say(said, why || "nervus could not start making a passkey just now. Try again.");
        return;
      }
      const given = asked.data.publicKey;
      const options = Object.assign({}, given, {challenge: bytesOf(given.challenge),
        user: Object.assign({}, given.user, {id: bytesOf(given.user.id)}),
        excludeCredentials: (given.excludeCredentials || []).map(function (one) {
          return {type: one.type, id: bytesOf(one.id)};
        })});
      let credential = null;
      try {
        credential = await navigator.credentials.create({publicKey: options});
      } catch (error) {
        credential = null;
      }
      if (!credential || !credential.response) {
        say(said, "No passkey was made: it was cancelled, it timed out, or this passkey is made already.");
        return;
      }
      say(said, "Checking it…");
      const answer = credential.response;
      const sent = await post("passkey-make", {form_token: formToken(), label: named ? named.value : "",
        client_data_json: textOf(answer.clientDataJSON), attestation_object: textOf(answer.attestationObject)});
      if (sent.ok && sent.data && sent.data.passkey) {
        say(said, "Made. From now on, Sign in with a passkey uses it.");
        location.assign("./");
        return;
      }
      const why = sent.data && REASONS[sent.data.reason];
      say(said, "Not made. " + (why || "nervus refused it; the audit log says why."));
    } finally {
      button.disabled = false;
    }
  }

  function place(part, button, said, run) {
    const at = document.getElementById(part);
    const pressed = document.getElementById(button);
    const telling = document.getElementById(said);
    if (!at || !pressed || !telling) return;
    if (telling.dataset.origin !== location.origin) {
      say(telling, "Passkeys work only at " + telling.dataset.origin + ".");
      return;
    }
    if (!usable()) {
      say(telling, "This browser cannot use passkeys here.");
      return;
    }
    at.hidden = false;
    say(telling, "");
    pressed.addEventListener("click", function () { run(pressed, telling); });
  }

  place("passkey-signin", "passkey-signin-button", "passkey-signin-said", signIn);
  place("passkey-make", "passkey-make-button", "passkey-make-said", function (pressed, telling) {
    make(pressed, document.getElementById("passkey-label"), telling);
  });
})();
"""

SCRIPT_SHA256 = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
SCRIPT_INTEGRITY = "sha256-" + SCRIPT_SHA256
