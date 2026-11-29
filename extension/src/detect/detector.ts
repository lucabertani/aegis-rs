// The detector: keeps the list of login groups of a document up to date as the page
// changes, and answers "is this field a login field, and of which kind".
//
// Cost control: mutations only arm a timer (debounce, with a maximum wait so a page that
// mutates continuously is still scanned); a scan is a single bounded walk of the tree,
// and consecutive scans are spaced by at least four times the duration of the last one.
//
// Nothing here talks to the page: no events dispatched, no globals, no messages.

import { classifyAll, type ClassifyOptions, type LoginGroup, type LoginStep, type OtpGroup, type PasswordForm } from "./classify.ts";
import { collect, type CollectOptions } from "./collect.ts";

export type FieldRole = "username" | "password";

export interface FieldInfo {
  role: FieldRole;
  step: LoginStep;
  group: LoginGroup;
}

export interface DetectorOptions extends CollectOptions {
  /** Quiet time after the last mutation before scanning. */
  debounceMs?: number;
  /** Longest a scan can be postponed by continuous mutations. */
  maxWaitMs?: number;
  /** Test hook: override how the page path is read. */
  pathname?: () => string;
}

export type Listener = (groups: readonly LoginGroup[]) => void;

const ATTRS = [
  "type", "disabled", "readonly", "hidden", "style", "class", "autocomplete", "name", "id", "open", "maxlength", "inputmode",
  "placeholder",
];

export class FieldDetector {
  private readonly doc: Document;
  private readonly view: Window & typeof globalThis;
  private readonly opts: Required<Pick<DetectorOptions, "debounceMs" | "maxWaitMs">> & DetectorOptions;
  private readonly observer: MutationObserver;
  private readonly observed = new WeakSet<Node>();
  private readonly known = new WeakSet<Element>();
  private readonly listeners = new Set<Listener>();
  private current: LoginGroup[] = [];
  private currentForms: PasswordForm[] = [];
  private currentOtps: OtpGroup[] = [];
  private otpByElement = new Map<Element, OtpGroup>();
  private byElement = new Map<Element, FieldInfo>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private firstPending = 0;
  private lastScanEnd = 0;
  private lastScanCost = 0;
  private running = false;
  private inputsSeen = false;

  constructor(doc: Document, opts: DetectorOptions = {}) {
    const view = doc.defaultView;
    if (!view) throw new Error("document without a window");
    this.doc = doc;
    this.view = view as Window & typeof globalThis;
    this.opts = { debounceMs: 150, maxWaitMs: 1000, ...opts };
    this.observer = new this.view.MutationObserver((records) => this.onMutations(records));
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const o = { capture: true, passive: true } as const;
    this.doc.addEventListener("load", this.poke, o); // iframes finishing loading
    this.doc.addEventListener("focusin", this.onFocus, o);
    this.view.addEventListener("popstate", this.poke, o);
    this.view.addEventListener("hashchange", this.poke, o);
    this.scanNow();
  }

  stop(): void {
    if (!this.running) return;
    this.running = false;
    this.observer.disconnect();
    this.doc.removeEventListener("load", this.poke, true);
    this.doc.removeEventListener("focusin", this.onFocus, true);
    this.view.removeEventListener("popstate", this.poke, true);
    this.view.removeEventListener("hashchange", this.poke, true);
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    this.listeners.clear();
  }

  /** The login groups found by the last scan. */
  groups(): readonly LoginGroup[] {
    return this.current;
  }

  /** The registration and change-password forms found by the last scan (not login fields, no icon: step 6.6). */
  forms(): readonly PasswordForm[] {
    return this.currentForms;
  }

  /** The fields for the code of a second factor found by the last scan (step 6.7). */
  otpGroups(): readonly OtpGroup[] {
    return this.currentOtps;
  }

  /** The code group a field belongs to (any of its boxes), or null. */
  otpFor(el: Element): OtpGroup | null {
    return this.otpByElement.get(el) ?? null;
  }

  /** Role of a field, or null when it is not a login field. */
  infoFor(el: Element): FieldInfo | null {
    return this.byElement.get(el) ?? null;
  }

  onChange(cb: Listener): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }

  /** Scans immediately. Returns true when the set of login fields changed. */
  scanNow(): boolean {
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    this.firstPending = 0;
    const t0 = Date.now();
    const found = collect(this.doc, this.opts);
    this.inputsSeen = found.documents.some((d) => d.inputs.length > 0);

    const groups: LoginGroup[] = [];
    const forms: PasswordForm[] = [];
    const otps: OtpGroup[] = [];
    const pathname = this.opts.pathname?.() ?? safePathname(this.doc);
    for (const d of found.documents) {
      if (d.inputs.length === 0) continue;
      const cls: ClassifyOptions = { pathname: d.doc === this.doc ? pathname : safePathname(d.doc), knownPasswords: this.known };
      const found = classifyAll(d.inputs, cls);
      groups.push(...found.logins);
      forms.push(...found.forms);
      otps.push(...found.otps);
    }

    if (this.running) {
      for (const r of found.shadowRoots) this.observe(r);
      for (const f of found.frames) this.observe(f);
      this.observe(this.doc);
    }

    const map = new Map<Element, FieldInfo>();
    for (const g of groups) {
      if (g.username) map.set(g.username, { role: "username", step: g.step, group: g });
      if (g.password) {
        map.set(g.password, { role: "password", step: g.step, group: g });
        this.known.add(g.password);
      }
    }
    for (const f of forms) this.known.add(f.fresh);
    const otpMap = new Map<Element, OtpGroup>();
    for (const g of otps) for (const f of g.fields) otpMap.set(f, g);
    const changed = !sameFields(this.byElement, map) || !sameForms(this.currentForms, forms) || !sameOtps(this.currentOtps, otps);
    this.current = groups;
    this.currentForms = forms;
    this.currentOtps = otps;
    this.byElement = map;
    this.otpByElement = otpMap;
    this.lastScanEnd = Date.now();
    this.lastScanCost = this.lastScanEnd - t0;
    if (changed) for (const cb of [...this.listeners]) cb(groups);
    return changed;
  }

  private observe(root: Node): void {
    if (this.observed.has(root)) return;
    this.observed.add(root);
    this.observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ATTRS });
  }

  private readonly poke = (): void => this.schedule();

  private readonly onFocus = (e: Event): void => {
    const t = e.target as Element | null;
    if (t && t.localName === "input" && !this.byElement.has(t) && !this.otpByElement.has(t)) this.schedule();
  };

  private onMutations(records: MutationRecord[]): void {
    if (!this.running) return;
    let relevant = false;
    const limit = Math.min(records.length, 100);
    for (let i = 0; i < limit && !relevant; i++) {
      const r = records[i]!;
      if (r.type === "attributes") {
        // Attribute noise on a page without any input (animations, counters) is ignored.
        relevant = this.inputsSeen || (r.target as Element).localName === "input";
      } else {
        relevant = touchesFields(r.addedNodes) || touchesFields(r.removedNodes) || this.current.length > 0;
      }
    }
    if (records.length > limit) relevant = true; // a big batch: look, but once
    if (relevant) this.schedule();
  }

  private schedule(): void {
    if (!this.running) return;
    const now = Date.now();
    if (this.firstPending === 0) this.firstPending = now;
    if (this.timer !== null) clearTimeout(this.timer);
    const spacing = Math.max(0, this.lastScanEnd + this.lastScanCost * 4 - now);
    const quiet = Math.max(this.opts.debounceMs, spacing);
    const wait = Math.min(quiet, Math.max(0, this.firstPending + this.opts.maxWaitMs - now));
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.running) this.scanNow();
    }, wait);
  }
}

/** Cheap relevance test: does a batch of added/removed nodes contain an input, an iframe or a shadow host? */
function touchesFields(nodes: NodeList): boolean {
  const n = Math.min(nodes.length, 20);
  for (let i = 0; i < n; i++) {
    const node = nodes[i]!;
    if (node.nodeType !== 1) continue;
    const el = node as Element;
    if (el.localName === "input" || el.localName === "iframe" || el.shadowRoot) return true;
    if (el.childElementCount > 0 && el.querySelector("input, iframe")) return true;
    if (el.childElementCount > 0 && el.localName.includes("-")) return true; // custom element: may attach its shadow later
  }
  return nodes.length > n;
}

function safePathname(doc: Document): string {
  try {
    return doc.location?.pathname ?? "";
  } catch {
    return "";
  }
}

function sameFields(a: Map<Element, FieldInfo>, b: Map<Element, FieldInfo>): boolean {
  if (a.size !== b.size) return false;
  for (const [el, info] of b) {
    const old = a.get(el);
    if (!old || old.role !== info.role || old.step !== info.step) return false;
  }
  return true;
}

function sameOtps(a: readonly OtpGroup[], b: readonly OtpGroup[]): boolean {
  return a.length === b.length && b.every((g, i) => a[i]!.fields.length === g.fields.length && g.fields.every((f, n) => a[i]!.fields[n] === f));
}

function sameForms(a: readonly PasswordForm[], b: readonly PasswordForm[]): boolean {
  return a.length === b.length && b.every((f, i) => a[i]!.fresh === f.fresh && a[i]!.kind === f.kind);
}
