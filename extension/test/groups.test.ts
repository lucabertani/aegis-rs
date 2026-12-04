// Step 6.20 (D137): the group of a new login, chosen in the bar among the groups the app offers
// (`get_groups`), with the database's default selected. Real capture, bar, gateway, proposals and
// connection; the fake app at the far end.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { Sender } from "../src/gateway.ts";
import type { Request } from "../src/message.ts";
import { Browser, EXTENSION_ID, until, type Page } from "./ui-harness.ts";

const URL_A = "https://example.test/classic-form.html";
const ROOT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const MAIL = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const WORK = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const GROUPS = [
  { group: ROOT, path: "Passwords" },
  { group: MAIL, path: "Mail" },
  { group: WORK, path: "Mail/Work" },
];

/** A browser whose app knows groups (`default` the database's default); `null`: an app older than 6.20. */
function browser(groups: typeof GROUPS | null, fallback = MAIL): Browser {
  const b = new Browser();
  const respond = b.state.respond;
  b.state.respond = (request: Request) => {
    if (request.type === "get_groups") {
      if (groups === null) return { type: "error", code: "unknown_type" };
      return { type: "groups", groups, default: fallback };
    }
    return respond(request);
  };
  return b;
}

async function barAfterLogin(b: Browser, url?: string): Promise<Page> {
  const p = await b.open("classic-form.html");
  p.type("#u", "carol@new.test");
  p.type("#p", "pw-carol");
  p.submit("#login");
  await until(() => p.replies.length >= p.sent.length && p.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const next = await b.open("welcome.html", url ? { url } : {});
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  return next;
}

const select = (p: Page) => p.barRoot?.querySelector("select") ?? null;

test("the bar offers the groups with the default selected, and saves into the one chosen", async () => {
  const b = browser(GROUPS);
  const next = await barAfterLogin(b);
  const list = select(next);
  assert.ok(list, "a list of groups");
  assert.deepEqual([...list.options].map((o) => o.textContent), ["Passwords", "Mail", "Mail/Work"]);
  assert.equal(list.selectedIndex, 1, "the database's default");
  assert.match(next.barText, /Group/);
  assert.equal(list.closest("label")?.textContent?.startsWith("Group"), true, "the list has its caption");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "get_groups"]);

  list.selectedIndex = 2;
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-carol", group: WORK });
});

test("the default left as it is: save_login carries no group", async () => {
  const b = browser(GROUPS);
  const next = await barAfterLogin(b);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-carol" });
});

test("an app older than 6.20 (unknown_type), or a database with one group: no list, the app's default", async () => {
  for (const groups of [null, [GROUPS[0]!]]) {
    const b = browser(groups, ROOT);
    const next = await barAfterLogin(b);
    assert.equal(select(next), null);
    next.click(next.barButton(/^Save$/));
    await until(() => b.state.stored.length === 1, "saved");
    assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-carol" });
  }
});

test("D108/612: on a page of another host the bar offers no groups", async () => {
  const b = browser(GROUPS);
  const next = await barAfterLogin(b, "https://accounts.other.test/home");
  assert.equal(select(next), null);
  assert.doesNotMatch(next.barText, /Mail/);
});

test("the background saves only into a group it offered; anything else goes to the default", async () => {
  const b = browser(GROUPS);
  const where: Sender = { id: EXTENSION_ID, url: "https://example.test/signin", frameId: 0, tab: { id: 1 } };
  const capture = { kind: "aegis.capture", form: "login", username: "carol@new.test", password: "pw" } as const;
  await b.gateway.handle(capture, where);
  const view = (await b.gateway.handle({ kind: "aegis.pending" }, where)) as { view: { groups: unknown; group: unknown } };
  assert.deepEqual(view.view.groups, GROUPS);
  assert.equal(view.view.group, MAIL);
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.answer", answer: "accept", entry: null, group: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }, where), { state: "saved" });
  assert.equal((b.state.stored[0] as { group?: string }).group, undefined, "an unknown group is not sent");
  // a malformed group is no message at all
  await b.gateway.handle(capture, where);
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.answer", answer: "accept", entry: null, group: "Mail" }, where), null);
  assert.equal(b.state.stored.length, 1);
});

test("Try again after a failed save keeps the group chosen", async () => {
  const b = browser(GROUPS);
  const respond = b.state.respond;
  let fail = true;
  b.state.respond = (request: Request) => {
    if (request.type === "save_login" && fail) {
      fail = false;
      return { type: "error", code: "internal" };
    }
    return respond(request);
  };
  const next = await barAfterLogin(b);
  select(next)!.selectedIndex = 0;
  next.click(next.barButton(/^Save$/));
  await until(() => /Try again/.test(next.barText), "failed");
  next.click(next.barButton(/^Try again$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.equal((b.state.stored[0] as { group?: string }).group, ROOT);
});
