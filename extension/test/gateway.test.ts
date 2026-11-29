// The background's gateway: who may ask, which URL is used, what the content script gets back.

import assert from "node:assert/strict";
import { test } from "node:test";

import { parseCredentialsReply, parseLoginsReply, parsePush, parseToBackground } from "../src/bridge.ts";
import type { Sender } from "../src/gateway.ts";
import { A, B, Browser, EXTENSION_ID, until } from "./ui-harness.ts";

const top = (url: string, tabId = 1): Sender => ({ id: EXTENSION_ID, url, frameId: 0, tab: { id: tabId } });
const logins = { kind: "aegis.logins", unlock: false };

test("the app is asked about the sender's URL, whatever the message says", async () => {
  const b = new Browser();
  const evil = { ...logins, url: "https://bank.test/", href: "https://bank.test/", origin: "https://bank.test" };
  const reply = await b.gateway.handle(evil, top("https://example.test/login?next=1"));
  assert.equal(reply?.state, "ok");
  assert.deepEqual(b.app.requests, [{ id: 1, type: "get_logins", url: "https://example.test/login?next=1" }]);
  await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "both", remember: false, url: "https://bank.test/" }, top("https://example.test/login"));
  assert.deepEqual(b.app.requests[1], { id: 2, type: "get_credentials", url: "https://example.test/login", entry: A });
});

test("the reply to the content script has titles and usernames, never a password", async () => {
  const b = new Browser();
  const reply = await b.gateway.handle(logins, top("https://example.test/"));
  assert.ok(reply && reply.state === "ok" && "logins" in reply);
  assert.deepEqual(Object.keys(reply.logins[0]!).sort(), ["entry", "match", "title", "totp", "username"]);
  assert.equal(reply.logins[0]!.totp, false, "only the flag, never a code");
  assert.equal(reply.logins[0]!.match, "host", "how well it matches, as the app said (D108/610)");
  assert.doesNotMatch(JSON.stringify(reply), /secret|password/);
});

test("D108/610: the page's host comes from the sender's URL, in Punycode, with the scheme's security", async () => {
  const b = new Browser();
  const site = async (url: string) => {
    const reply = await b.gateway.handle({ ...logins, host: "bank.test", secure: true }, top(url));
    assert.ok(reply && reply.state === "ok" && "site" in reply);
    return reply.site;
  };
  assert.deepEqual(await site("https://example.test/login"), { host: "example.test", secure: true });
  assert.deepEqual(await site("http://example.test:8080/login"), { host: "example.test:8080", secure: false });
  assert.deepEqual(await site("https://exаmple.test/"), { host: "xn--exmple-4nf.test", secure: true }, "a Cyrillic 'а' shows as Punycode");
  assert.deepEqual(await site("https://user:pw@login.example.test/"), { host: "login.example.test", secure: true }, "no userinfo");
});

test("credentials: only the part the step needs leaves the background", async () => {
  const b = new Browser();
  const ask = (part: string) => b.gateway.handle({ kind: "aegis.credentials", entry: B, part, remember: false }, top("https://example.test/"));
  assert.deepEqual(await ask("username"), { state: "ok", username: `user-of-${B[0]}` });
  assert.deepEqual(await ask("password"), { state: "ok", password: `secret-of-${B[0]}` });
  assert.deepEqual(await ask("both"), { state: "ok", username: `user-of-${B[0]}`, password: `secret-of-${B[0]}` });
});

test("frames other than the top frame, other URLs and other senders are not served", async () => {
  const b = new Browser();
  const frame: Sender = { id: EXTENSION_ID, url: "https://example.test/", frameId: 3, tab: { id: 1 } };
  assert.deepEqual(await b.gateway.handle(logins, frame), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(logins, top("about:blank")), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(logins, top("file:///etc/passwd")), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(logins, top("not a url")), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(logins, { id: EXTENSION_ID, url: "https://example.test/", frameId: 0 }), { state: "blocked" });
  assert.equal(await b.gateway.handle(logins, { ...top("https://example.test/"), id: "another-extension" }), null);
  assert.equal(await b.gateway.handle(logins, { url: "https://example.test/", frameId: 0, tab: { id: 1 } }), null);
  assert.equal(b.app.requests.length, 0);
  assert.equal(b.state.connects, 0, "not even a connection was opened");
});

test("messages that are not well formed are not ours", async () => {
  const b = new Browser();
  for (const m of [null, 5, "aegis.logins", [], {}, { kind: "aegis.logins" }, { kind: "aegis.logins", unlock: "yes" }, { kind: "aegis.credentials", entry: "x", part: "both", remember: false }, { kind: "aegis.credentials", entry: A, part: "all", remember: false }, { kind: "aegis.credentials", entry: A, part: "both" }, { kind: "aegis.other" }]) {
    assert.equal(await b.gateway.handle(m, top("https://example.test/")), null, JSON.stringify(m));
  }
  assert.equal(b.app.requests.length, 0);
});

test("app answers become states", async () => {
  const b = new Browser();
  const s = top("https://example.test/");
  b.state.locked = true;
  assert.deepEqual(await b.gateway.handle({ ...logins, unlock: true }, s), { state: "locked" });
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "unlock"]);
  assert.deepEqual(await b.gateway.handle(logins, s), { state: "locked" });
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "unlock", "get_logins"], "no unlock unless asked");
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "both", remember: false }, s), { state: "locked" });
  b.state.locked = false;
  b.state.respond = (r) => (r.type === "get_credentials" ? { type: "error", code: "url_mismatch" } : { type: "error", code: "not_found" });
  assert.deepEqual(await b.gateway.handle(logins, s), { state: "error" });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "both", remember: false }, s), { state: "error" });
  b.state.off = true;
  assert.deepEqual(await b.gateway.handle(logins, s), { state: "app_unavailable" });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "both", remember: false }, s), { state: "app_unavailable" });
});

test("a credentials answer for another entry is refused", async () => {
  const b = new Browser();
  b.state.respond = () => ({ type: "credentials", entry: B, username: "u", password: "p" });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "both", remember: false }, top("https://example.test/")), { state: "error" });
});

test("pushes go to the frames with an open menu until they close it", async () => {
  const b = new Browser();
  await b.gateway.handle(logins, top("https://example.test/", 7));
  await b.gateway.handle(logins, top("https://example.test/", 8));
  await b.app.sendSealed(null, { type: "locked" });
  await until(() => b.pushes.length === 2, "two pushes");
  assert.deepEqual(b.pushes.map((p) => [p.target.tabId, p.push.kind]), [[7, "aegis.locked"], [8, "aegis.locked"]]);
  await b.gateway.handle({ kind: "aegis.close" }, top("https://example.test/", 7));
  await b.app.sendSealed(null, { type: "unlocked" });
  await until(() => b.pushes.length === 3, "one more");
  assert.deepEqual(b.pushes[2]?.target, { tabId: 8, frameId: 0 });
  b.gateway.forgetTab(8);
  await b.app.sendSealed(null, { type: "unlocked" });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(b.pushes.length, 3);
});

test("bridge parsers are strict about what they accept", () => {
  assert.equal(parsePush({ kind: "aegis.unlocked", extra: 1 })?.kind, "aegis.unlocked");
  assert.equal(parsePush({ kind: "aegis.logins" }), null);
  assert.deepEqual(parseLoginsReply(null), { state: "error" });
  assert.deepEqual(parseLoginsReply({ state: "locked" }), { state: "locked" });
  assert.deepEqual(parseLoginsReply({ state: "weird" }), { state: "error" });
  const site = { host: "example.test", secure: true };
  assert.deepEqual(parseLoginsReply({ state: "ok", logins: [{ entry: A, title: "t", username: "u", match: "path", password: "leak" }], site }), {
    state: "ok",
    logins: [{ entry: A, title: "t", username: "u", totp: false, match: "path" }],
    remembered: null,
    site,
  });
  assert.equal(parseLoginsReply({ state: "ok", logins: [{ entry: A, title: "t", username: "u" }], site }).state, "ok");
  const weak = parseLoginsReply({ state: "ok", logins: [{ entry: A, title: "t", username: "u", match: "exact" }], site });
  assert.ok(weak.state === "ok" && weak.logins[0]!.match === "domain", "an unknown quality counts as the weakest");
  assert.deepEqual(parseLoginsReply({ state: "ok", logins: [] }), { state: "error" }, "no site: malformed");
  assert.deepEqual(parseLoginsReply({ state: "ok", logins: [], site: { host: "x", secure: "yes" } }), { state: "error" });
  assert.deepEqual(parseLoginsReply({ state: "ok", logins: [{ entry: A }] }), { state: "error" });
  assert.deepEqual(parseCredentialsReply({ state: "ok", password: "p", other: 1 }), { state: "ok", password: "p" });
  assert.deepEqual(parseCredentialsReply(undefined), { state: "error" });
  assert.equal(parseToBackground({ kind: "aegis.close", more: true })?.kind, "aegis.close");
});
