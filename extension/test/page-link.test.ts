// The port between a page and the background in Safari (src/page-link.ts).

import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { PAGE_PORT, PageLink, PagePorts, type PagePort } from "../src/page-link.ts";

const ID = "the-extension";
const turn = () => new Promise((resolve) => setTimeout(resolve, 5));

/** Both ends of a port. As in the browser, only the other end hears about a `disconnect`. */
function pair(sender: PagePort["sender"], name = PAGE_PORT): { page: PagePort; background: PagePort } {
  let open = true;
  const ends = [0, 1].map(() => ({ message: [] as ((m: unknown) => void)[], gone: [] as (() => void)[] }));
  const make = (mine: number): PagePort => ({
    name,
    sender,
    postMessage(message) {
      if (!open) throw new Error("the port is closed");
      const text = JSON.stringify(message);
      queueMicrotask(() => open && ends[1 - mine]!.message.forEach((l) => l(JSON.parse(text))));
    },
    disconnect() {
      if (!open) return;
      open = false;
      ends[1 - mine]!.gone.forEach((l) => l());
    },
    onMessage: { addListener: (l) => void ends[mine]!.message.push(l) },
    onDisconnect: { addListener: (l) => void ends[mine]!.gone.push(l) },
  });
  return { page: make(0), background: make(1) };
}

class Trial {
  readonly ports = new PagePorts(ID);
  readonly backgrounds: PagePort[] = [];
  readonly heard: unknown[] = [];

  page(tab: number, frame: number, receive: (m: unknown) => Promise<unknown> | null = () => null): PageLink {
    return new PageLink(
      () => {
        const both = pair({ id: ID, frameId: frame, tab: { id: tab } });
        this.backgrounds.push(both.background);
        this.ports.accept(both.background);
        return both.page;
      },
      (m) => {
        this.heard.push([tab, frame, m]);
        return receive(m);
      },
    );
  }
}

test("a message reaches the frame it is for, and its answer comes back", async () => {
  const t = new Trial();
  t.page(1, 0, () => Promise.resolve({ state: "ok" })).open();
  t.page(1, 7).open();
  t.page(2, 0).open();
  assert.deepEqual(await t.ports.send(1, 0, { kind: "aegis.fill", entry: "x" }), { state: "ok" });
  assert.deepEqual(t.heard, [[1, 0, { kind: "aegis.fill", entry: "x" }]]);
  assert.equal(await t.ports.send(1, 7, { kind: "aegis.locked" }), undefined, "a push has no answer, and does not wait for one");
});

test("a frame without a port is told apart: the caller uses `tabs.sendMessage`", () => {
  const t = new Trial();
  t.page(1, 0).open();
  assert.equal(t.ports.send(1, 3, {}), null);
  assert.equal(t.ports.send(9, 0, {}), null);
  assert.equal(t.ports.sendAll(9, {}), null);
});

test("every frame of the tab hears the keyboard command; the one that has something to say answers", async () => {
  const t = new Trial();
  t.page(1, 0).open();
  t.page(1, 4, () => Promise.resolve({ state: "ok" })).open();
  t.page(2, 0).open();
  assert.deepEqual(await t.ports.sendAll(1, { kind: "aegis.open-menu" }), { state: "ok" });
  assert.deepEqual(t.heard.map((h) => (h as unknown[]).slice(0, 2)), [[1, 0], [1, 4]]);
});

test("answers are matched by their number, whatever their order", async () => {
  const t = new Trial();
  const held: ((v: unknown) => void)[] = [];
  t.page(1, 0, () => new Promise((resolve) => held.push(resolve))).open();
  const first = t.ports.send(1, 0, "a");
  const second = t.ports.send(1, 0, "b");
  await turn();
  held[1]!("to b");
  held[0]!("to a");
  assert.deepEqual([await first, await second], ["to a", "to b"]);
});

test("a page that goes away while it is asked: the question fails, it does not stay open", async () => {
  const t = new Trial();
  const link = t.page(1, 0, () => new Promise(() => undefined));
  link.open();
  const asked = t.ports.send(1, 0, "x");
  await turn();
  link.close();
  await assert.rejects(asked!, /gone/);
  assert.equal(t.ports.send(1, 0, "y"), null, "its port is forgotten");
});

test("the new page of a tab takes the place of the old one, whose end comes late", async () => {
  const t = new Trial();
  const old = t.page(1, 0, () => Promise.resolve("old"));
  old.open();
  t.page(1, 0, () => Promise.resolve("new")).open();
  old.close();
  assert.equal(await t.ports.send(1, 0, "x"), "new");
});

test("only the pages of this extension, with a tab, a frame and the right name", () => {
  const ports = new PagePorts(ID);
  for (const [sender, name] of [
    [{ id: "another", frameId: 0, tab: { id: 1 } }, PAGE_PORT],
    [{ id: ID, frameId: 0 }, PAGE_PORT],
    [{ id: ID, tab: { id: 1 } }, PAGE_PORT],
    [{ id: ID, frameId: 0, tab: { id: 1 } }, "something else"],
    [undefined, PAGE_PORT],
  ] as const) {
    ports.accept(pair(sender, name).background);
    assert.equal(ports.send(1, 0, "x"), null);
  }
});

test("the port opens with the page, and again when the user comes back after Safari put the background away", async () => {
  const t = new Trial();
  const dom = new JSDOM("<p>hello", { url: "https://example.test/" });
  const view = dom.window as unknown as Window;
  // jsdom's own `pageshow` first: the ones below are the only ones the link sees
  if (view.document.readyState !== "complete") await new Promise((resolve) => view.addEventListener("pageshow", resolve, { once: true }));
  const link = t.page(1, 0, () => Promise.resolve("here"));
  const fire = (target: EventTarget, type: string) => void target.dispatchEvent(new dom.window.Event(type));
  Object.defineProperty(dom.window.document, "readyState", { configurable: true, value: "interactive" });
  link.start(view, true);
  assert.equal(t.backgrounds.length, 0, "the page is still loading");
  fire(view, "pageshow");
  fire(view, "focus");
  assert.equal(t.backgrounds.length, 1, "one port, whatever happens while it is open");

  for (const [target, type] of [[view, "focus"], [view, "blur"], [view.document.documentElement, "mouseleave"]] as const) {
    const before: number = t.backgrounds.length;
    t.backgrounds.at(-1)!.disconnect();
    await turn();
    assert.equal(t.backgrounds.length, before, "not at once: it would keep the background awake");
    fire(target, type);
    assert.equal(t.backgrounds.length, before + 1, type);
    assert.equal(await t.ports.send(1, 0, "x"), "here");
  }

  fire(view, "pagehide");
  assert.equal(t.ports.send(1, 0, "x"), null, "kept for Back: no port");
  fire(view, "pageshow");
  assert.equal(await t.ports.send(1, 0, "x"), "here");
});

test("a frame inside the page opens its port only when it is used", () => {
  const t = new Trial();
  const dom = new JSDOM("<p>an ad", { url: "https://ads.test/" });
  t.page(1, 5).start(dom.window as unknown as Window, false);
  dom.window.dispatchEvent(new dom.window.Event("pageshow"));
  assert.equal(t.backgrounds.length, 0);
  dom.window.dispatchEvent(new dom.window.Event("focus"));
  assert.equal(t.backgrounds.length, 1);
});

test("an extension that was updated leaves the old page in peace", () => {
  const link = new PageLink(
    () => {
      throw new Error("Extension context invalidated.");
    },
    () => null,
  );
  assert.doesNotThrow(() => link.open());
});
