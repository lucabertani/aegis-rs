// Step 7.3: passkeys in real browsers. The page script in the main world, the relay in the content script and the
// real background, with the app either absent (no native host is registered: the background cannot connect, so
// every request goes to the browser's own authenticator) or canned in the content script's world (Chrome and Edge
// only: BiDi cannot evaluate there). The browser's own authenticator is a virtual one (CDP WebAuthn) in Chrome and
// Edge, and Firefox's test token in Firefox (prefs in bidi.mjs): no dialog of the system is ever opened.
// The real app and real sites (webauthn.io) are not tried here.

const PAGE = "/check/passkey.html";
const NATIVE = (expr) => `(() => { const f = ${expr}; return typeof f === "function" && /\\[native code\\]/.test(Function.prototype.toString.call(f)); })()`;

/** Adds a frame of another origin (127.0.0.1 instead of localhost) and returns what it reported about itself. */
async function frameReport(p, origin) {
  const other = origin.replace("localhost", "127.0.0.1");
  return p.page(`new Promise((resolve) => {
    addEventListener("message", (e) => { if (e.data && e.data.passkeyFrame) resolve(e.data); });
    const f = document.createElement("iframe");
    f.allow = "publickey-credentials-get *; publickey-credentials-create *";
    f.src = ${JSON.stringify(other + "/check/passkey-frame.html")};
    document.body.append(f);
    setTimeout(() => resolve(null), 5000);
  })`);
}

async function common(p, origin, { check, info }) {
  check("navigator.credentials.create/get are replaced in the top frame", !(await p.page(NATIVE("navigator.credentials.create"))) && !(await p.page(NATIVE("navigator.credentials.get"))));
  check("PublicKeyCredential and its static methods stay the browser's", await p.page(NATIVE("PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable")));
  const frame = await frameReport(p, origin);
  check("a frame of another origin keeps the browser's own functions (D94/403)", frame && frame.create === true && frame.get === true && frame.origin !== origin, JSON.stringify(frame));
  info("isUserVerifyingPlatformAuthenticatorAvailable (browser's answer)", await p.page("PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()"));
}

const replies = (p) => p.page("window.__replies.map((r) => JSON.parse(r))");

/** Chrome / Edge, over CDP. `p` is a Page of page.mjs. */
export async function chromePasskeyChecks({ open, origin, check, info }) {
  const p = await open(PAGE);
  try {
    await p.send("Emulation.setFocusEmulationEnabled", { enabled: true });
    await p.send("WebAuthn.enable", { enableUI: false });
    const { authenticatorId } = await p.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    const virtual = async () => (await p.send("WebAuthn.getCredentials", { authenticatorId })).credentials.length;
    await common(p, origin, { check, info });

    // 1. Real background, no app: the request goes through the relay and the background, which answers "fallback".
    let r = await p.page("tryCall(() => navigator.credentials.create(createOptions()))");
    check("no app: create() reaches the background (ack, then fallback)", JSON.stringify(await replies(p)) === JSON.stringify([{ id: 1, ack: true }, { id: 1, reply: { state: "fallback" } }]), JSON.stringify(await replies(p)));
    check("no app: the browser's authenticator made the credential (virtual authenticator)", r.ok && !r.value.ours && r.value.isPKC && (await virtual()) === 1, JSON.stringify(r));
    r = await p.page("tryCall(() => navigator.credentials.get({ publicKey: { challenge: challenge(), rpId: location.hostname } }))");
    check("no app: get() answered by the browser's authenticator", r.ok && !r.value.ours && r.value.kind === "assertion" && r.value.userHandle === "AQIDBA", JSON.stringify(r));

    // 2. The app canned in the content script's world (what the background would answer).
    await p.iso(`(() => {
      const st = (globalThis.__passkey = { calls: [], next: [] });
      const original = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = async (m) => {
        if (m.kind !== "aegis.passkey") return original(m);
        st.calls.push(JSON.parse(JSON.stringify(m)));
        const next = st.next.shift() ?? { state: "fallback" };
        // delayMs: the app takes its time (Windows Hello).
        if (next.delayMs) await new Promise((r) => setTimeout(r, next.delayMs));
        return next.reply ?? next;
      };
      return true;
    })()`);
    const b64 = (s) => Buffer.from(s).toString("base64");
    const clientData = (type) => b64(JSON.stringify({ type, challenge: "AAAA", origin, crossOrigin: false }));
    const created = { state: "created", credentialId: b64("aegis-credential-1"), clientDataJSON: clientData("webauthn.create"), authenticatorData: b64("a".repeat(37)), attestationObject: b64("attestation"), publicKey: b64("spki"), algorithm: -7 };
    const asserted = { state: "asserted", credentialId: b64("aegis-credential-1"), clientDataJSON: clientData("webauthn.get"), authenticatorData: b64("a".repeat(37)), signature: b64("sig"), userHandle: b64("\x01\x02\x03\x04") };
    const queue = (reply) => p.iso(`(globalThis.__passkey.next.push(${JSON.stringify(reply)}), true)`);
    const calls = () => p.iso("globalThis.__passkey.calls");

    await queue(created);
    r = await p.page("tryCall(() => navigator.credentials.create(createOptions({ extensions: { credProps: true } })))");
    check("canned app: create() returns Aegis's credential as a PublicKeyCredential", r.ok && r.value.ours && r.value.isPKC && r.value.kind === "attestation" && r.value.alg === -7 && r.value.rawIdMatches, JSON.stringify(r));
    check("canned app: credProps rk=true, transports internal, toJSON complete", r.ok && r.value.ext === '{"credProps":{"rk":true}}' && JSON.stringify(r.value.transports) === '["internal"]' && r.value.json === "attestationObject,authenticatorData,clientDataJSON,publicKey,publicKeyAlgorithm,transports", JSON.stringify(r));
    check("canned app: the virtual authenticator was not asked", (await virtual()) === 1);
    let c = (await calls()).at(-1);
    check("the message to the background carries no URL or origin (the background uses sender.url)", c && !/http|"url"|"origin"/i.test(JSON.stringify(c)) && c.op === "create" && c.options.rpId === "localhost", JSON.stringify(c));

    await queue(asserted);
    r = await p.page("tryCall(() => navigator.credentials.get({ publicKey: { challenge: challenge(), rpId: location.hostname } }))");
    check("canned app: get() returns Aegis's assertion", r.ok && r.value.ours && r.value.kind === "assertion" && r.value.userHandle === "AQIDBA", JSON.stringify(r));

    await queue({ state: "error", name: "InvalidStateError" });
    r = await p.page("tryCall(() => navigator.credentials.create(createOptions()))");
    check("canned app: 'excluded' reaches the page as InvalidStateError", !r.ok && r.name === "InvalidStateError", JSON.stringify(r));

    await queue({ state: "fallback" });
    const before = await virtual();
    const asked = (await calls()).length;
    r = await p.page("tryCall(() => navigator.credentials.create(createOptions({ user: { id: new Uint8Array([9]), name: 'bob@check.test', displayName: 'Bob' } })))");
    check("canned app: refused in Aegis (fallback) -> the browser's authenticator", r.ok && !r.value.ours && (await calls()).length === asked + 1 && (await virtual()) === before + 1, JSON.stringify(r));

    const n = (await calls()).length;
    r = await p.page(`(async () => {
      const ctl = new AbortController();
      const pending = navigator.credentials.get({ mediation: "conditional", publicKey: { challenge: challenge() }, signal: ctl.signal }).then((c) => (describe(c).ours ? "aegis" : "browser"), (e) => e.name);
      await new Promise((r) => setTimeout(r, 300));
      ctl.abort();
      return pending;
    })()`);
    // The virtual authenticator answers a conditional request at once (presence simulated); a real browser waits for autofill.
    check("conditional mediation (autofill) goes to the browser, not to Aegis", (await calls()).length === n && (r === "browser" || r === "AbortError"), `${r}, calls ${(await calls()).length - n}`);

    await queue({ delayMs: 600, reply: asserted });
    r = await p.page(`(async () => {
      const ctl = new AbortController();
      const pending = navigator.credentials.get({ publicKey: { challenge: challenge() }, signal: ctl.signal }).then(() => "resolved", (e) => e.name);
      setTimeout(() => ctl.abort(), 100);
      return pending;
    })()`);
    check("AbortSignal: an Aegis request still waiting for the app rejects with AbortError", r === "AbortError", r);
    await new Promise((res) => setTimeout(res, 700));
    await queue(asserted);
    r = await p.page("tryCall(() => navigator.credentials.get({ publicKey: { challenge: challenge() } }))");
    check("... the late answer was dropped and the next request is served", r.ok && r.value.ours && r.value.kind === "assertion", JSON.stringify(r));
  } finally {
    await p.close();
  }
}

/** Firefox, over BiDi. No canned app (no evaluation in the content script's world). */
export async function firefoxPasskeyChecks({ open, origin, check, info }) {
  const p = await open(PAGE);
  try {
    await common(p, origin, { check, info });
    const r = await p.page("tryCall(() => navigator.credentials.create({ ...createOptions(), signal: AbortSignal.timeout(10000) }))");
    const seen = await replies(p);
    check("no app: create() reaches the relay and the background (ack, then fallback) across the Xray boundary", JSON.stringify(seen) === JSON.stringify([{ id: 1, ack: true }, { id: 1, reply: { state: "fallback" } }]), JSON.stringify(seen));
    check(
      "no app: then the browser's own create() answered (Firefox's message, not Aegis's; test token without authenticators)",
      !r.ok && r.name === "NotAllowedError" && !/timed out or was not allowed/.test(r.message),
      JSON.stringify(r),
    );
    const g = await p.page("tryCall(() => navigator.credentials.get({ publicKey: { challenge: challenge() }, signal: AbortSignal.timeout(10000) }))");
    check("no app: get() goes the same way", JSON.stringify((await replies(p)).slice(2)) === JSON.stringify([{ id: 2, ack: true }, { id: 2, reply: { state: "fallback" } }]) && !g.ok, JSON.stringify(g));
    // No canned app in Firefox: the page itself answers its own request, as a hostile page could (it only fools
    // itself). This checks that the page script builds a PublicKeyCredential in Firefox's main world.
    const b64 = (s) => Buffer.from(s).toString("base64");
    const created = {
      state: "created",
      credentialId: b64("aegis-credential-1"),
      clientDataJSON: b64(JSON.stringify({ type: "webauthn.create", challenge: "AAAA", origin, crossOrigin: false })),
      authenticatorData: b64("a".repeat(37)),
      attestationObject: b64("attestation"),
      publicKey: b64("spki"),
      algorithm: -7,
    };
    const forged = await p.page(`(async () => {
      const pending = navigator.credentials.create(createOptions({ extensions: { credProps: true } }));
      const id = JSON.parse(window.__replies.at(-1)).id;
      dispatchEvent(new CustomEvent("aegis-passkey-reply", { detail: JSON.stringify({ id, reply: ${JSON.stringify(created)} }) }));
      return tryCall(() => pending);
    })()`);
    check(
      "the page script builds a PublicKeyCredential in Firefox (instanceof, attestation response, credProps, toJSON)",
      forged.ok && forged.value.ours && forged.value.isPKC && forged.value.kind === "attestation" && forged.value.alg === -7 && forged.value.ext === '{"credProps":{"rk":true}}' && forged.value.rawIdMatches && forged.value.json?.includes("attestationObject"),
      JSON.stringify(forged),
    );
  } finally {
    await p.close();
  }
}
