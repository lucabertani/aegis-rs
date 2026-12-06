// The detector: keeps the list of login groups of a document up to date as the page
// changes, and answers "is this field a login field, and of which kind".
//
// Cost control: mutations only arm a timer (debounce, with a maximum wait so a page that
// mutates continuously is still scanned); a scan uses a 2-level strategy (composed walk when
// ShadowRoots/frames exist, native `querySelectorAll` fast-path once verified shadow-free),
// attribute mutations are filtered O(1) via `watchedAncestors` (other attribute changes, while some fillable
// input is hidden or not usable, lead to a scan at most every second), and consecutive scans are
// spaced by at least four times the duration of the last one (capped at 3s).
//
// Nothing here talks to the page: no events dispatched, no globals, no messages.

import { classifyAll, type ClassifyOptions, type LoginGroup, type LoginStep, type OtpGroup, type PasswordForm } from "./classify.ts";
import { collect, FILLABLE_INPUT_SELECTOR, isFillableInput, type CollectOptions } from "./collect.ts";
import { isUsable } from "./visibility.ts";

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

const MAX_BACKOFF_MS = 3000;
/**
 * Longest wait for a scan after an attribute change outside the watched ancestors, while the page has fillable inputs
 * that are hidden or not usable yet: a login shown by a class on a sibling, an element far up the tree, a stylesheet
 * rule, or a fieldset enabled after loading is still found within this time (the cheap filter alone would miss it).
 */
const LAZY_ATTR_SCAN_MS = 1000;
const FILLABLE_OR_FRAME_SELECTOR = `${FILLABLE_INPUT_SELECTOR}, iframe, frame`;

export class FieldDetector {
  private readonly doc: Document;
  private readonly view: Window & typeof globalThis;
  private readonly opts: Required<Pick<DetectorOptions, "debounceMs" | "maxWaitMs">> & DetectorOptions;
  private readonly observer: MutationObserver;
  private observed = new WeakSet<Node>();
  private readonly known = new WeakSet<Element>();
  private readonly listeners = new Set<Listener>();
  private current: LoginGroup[] = [];
  private currentForms: PasswordForm[] = [];
  private currentOtps: OtpGroup[] = [];
  private otpByElement = new Map<Element, OtpGroup>();
  private byElement = new Map<Element, FieldInfo>();
  private trackedFormFields = new Set<Element>();
  private watchedAncestors = new Set<Element>();
  private scannedVisibleInputs = new Set<Element>();
  /** The last scan found fillable inputs that are hidden or not usable: other attribute changes may reveal them. */
  private hiddenFillable = false;
  /** The last full walk found custom elements not defined yet (their shadow root, with a form, may come later). */
  private undefinedCustom = false;
  private readonly seenLightCustomTags = new Set<string>();
  private readonly pendingLightCustomTags = new Set<string>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private firstPending = 0;
  private lastScanEnd = 0;
  private lastScanCost = 0;
  private running = false;
  private inputsSeen = false;
  private canUseFastPath = false;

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
    if (this.opts.descendFrames) this.doc.addEventListener("load", this.onLoad, o);
    this.doc.addEventListener("focusin", this.onFocus, o);
    this.view.addEventListener("popstate", this.poke, o);
    this.view.addEventListener("hashchange", this.poke, o);
    this.scanNow();
  }

  stop(): void {
    if (!this.running) return;
    this.running = false;
    this.observer.disconnect();
    this.observed = new WeakSet<Node>();
    if (this.opts.descendFrames) this.doc.removeEventListener("load", this.onLoad, true);
    this.doc.removeEventListener("focusin", this.onFocus, true);
    this.view.removeEventListener("popstate", this.poke, true);
    this.view.removeEventListener("hashchange", this.poke, true);
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    this.firstPending = 0;
    this.canUseFastPath = false;
    this.inputsSeen = false;
    this.current = [];
    this.currentForms = [];
    this.currentOtps = [];
    this.byElement.clear();
    this.otpByElement.clear();
    this.trackedFormFields.clear();
    this.watchedAncestors.clear();
    this.scannedVisibleInputs.clear();
    this.hiddenFillable = false;
    this.undefinedCustom = false;
    this.seenLightCustomTags.clear();
    this.pendingLightCustomTags.clear();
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
    const t0 = this.now();
    const usedFastPath = this.canUseFastPath;
    const found = collect(this.doc, usedFastPath ? { ...this.opts, fastPath: true } : { ...this.opts, fastPath: false });
    this.inputsSeen = found.documents.some((d) => d.inputs.length > 0);

    if (!usedFastPath) {
      const noShadowsOrFrames = found.shadowRoots.length === 0 && (!this.opts.descendFrames || found.frames.length === 0);
      // A custom element not defined yet may attach a shadow root later, which no mutation of the light DOM reports:
      // the fast path (which does not enter shadow roots) waits until every custom element on the page is defined.
      this.undefinedCustom = hasUndefinedCustomElements(this.doc);
      this.canUseFastPath = noShadowsOrFrames && !this.undefinedCustom;
      if (this.pendingLightCustomTags.size > 0) {
        if (found.shadowRoots.length === 0) {
          for (const tag of this.pendingLightCustomTags) this.seenLightCustomTags.add(tag);
        }
        this.pendingLightCustomTags.clear();
      }
    }

    const groups: LoginGroup[] = [];
    const forms: PasswordForm[] = [];
    const otps: OtpGroup[] = [];
    const watched = new Set<Element>();
    const scannedVisible = new Set<Element>();
    let hiddenFillable = false;
    const pathname = this.opts.pathname?.() ?? safePathname(this.doc);
    for (const d of found.documents) {
      if (d.inputs.length === 0) continue;
      const cls: ClassifyOptions = { pathname: d.doc === this.doc ? pathname : safePathname(d.doc), knownPasswords: this.known };
      const res = classifyAll(d.inputs, cls);
      groups.push(...res.logins);
      forms.push(...res.forms);
      otps.push(...res.otps);

      const invisibleSet = new Set<Element>(res.invisible);
      for (const el of res.invisible) addAncestors(el, watched);
      // A class on <body> or <html> often reveals a login (`body.login-open .modal`, a first step with only the
      // username, a code field): watched whenever a fillable input is hidden, not only a password.
      if (res.invisible.length > 0) {
        hiddenFillable = true;
        if (d.doc.body) watched.add(d.doc.body);
        if (d.doc.documentElement) watched.add(d.doc.documentElement);
      }
      for (const el of d.inputs) {
        if (invisibleSet.has(el)) continue;
        if (isFillableInput(el) && !isUsable(el)) {
          // visible but disabled or read-only (a `<fieldset disabled>` enabled after hydration): its focus and the
          // changes around it must still lead to a scan
          hiddenFillable = true;
          addAncestors(el, watched);
          continue;
        }
        scannedVisible.add(el);
      }
    }

    if (this.running) {
      for (const r of found.shadowRoots) this.observe(r);
      for (const f of found.frames) this.observe(f);
      this.observe(this.doc);
    }

    const map = new Map<Element, FieldInfo>();
    for (const g of groups) {
      if (g.username) {
        map.set(g.username, { role: "username", step: g.step, group: g });
        addAncestors(g.username, watched);
      }
      if (g.password) {
        map.set(g.password, { role: "password", step: g.step, group: g });
        this.known.add(g.password);
        addAncestors(g.password, watched);
      }
    }
    const formFields = new Set<Element>();
    for (const f of forms) {
      this.known.add(f.fresh);
      for (const el of [f.username, f.current, f.fresh, f.confirm]) {
        if (el) {
          formFields.add(el);
          addAncestors(el, watched);
        }
      }
    }
    const otpMap = new Map<Element, OtpGroup>();
    for (const g of otps) {
      for (const f of g.fields) {
        otpMap.set(f, g);
        addAncestors(f, watched);
      }
    }
    const changed = !sameFields(this.byElement, map) || !sameForms(this.currentForms, forms) || !sameOtps(this.currentOtps, otps);
    this.current = groups;
    this.currentForms = forms;
    this.currentOtps = otps;
    this.byElement = map;
    this.otpByElement = otpMap;
    this.trackedFormFields = formFields;
    this.watchedAncestors = watched;
    this.scannedVisibleInputs = scannedVisible;
    this.hiddenFillable = hiddenFillable;
    this.lastScanEnd = this.now();
    this.lastScanCost = Math.max(0, this.lastScanEnd - t0);
    if (changed) for (const cb of [...this.listeners]) cb(groups);
    return changed;
  }

  private now(): number {
    return (this.view.performance ?? globalThis.performance).now();
  }

  private observe(root: Node): void {
    if (this.observed.has(root)) return;
    this.observed.add(root);
    this.observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ATTRS });
  }

  private readonly poke = (): void => this.schedule();

  private readonly onLoad = (e: Event): void => {
    const tag = (e.target as Element | null)?.localName;
    if (tag === "iframe" || tag === "frame") {
      this.canUseFastPath = false;
      this.schedule();
    }
  };

  private readonly onFocus = (e: Event): void => {
    const raw = (typeof e.composedPath === "function" ? e.composedPath()[0] : null) ?? e.target;
    if (!raw || (raw as Node).nodeType !== 1) return;
    const t = raw as Element;
    if (t.localName !== "input") return;
    if (!isFillableInput(t as HTMLInputElement)) return;
    const root = t.getRootNode();
    const inShadow = isShadowRoot(root);
    if (inShadow && !this.observed.has(root)) {
      this.canUseFastPath = false;
    }
    if (this.byElement.has(t) || this.otpByElement.has(t) || this.trackedFormFields.has(t)) return;
    if (this.scannedVisibleInputs.has(t)) return;
    if (inShadow) this.canUseFastPath = false;
    this.schedule();
  };

  private onMutations(records: MutationRecord[]): void {
    if (!this.running) return;
    let relevant = false;
    let lazy = false;
    const limit = Math.min(records.length, 100);
    for (let i = 0; i < limit && !relevant; i++) {
      const r = records[i]!;
      if (r.type === "attributes") {
        const target = r.target as Element;
        if (target.localName === "input") {
          relevant = r.attributeName === "type" || isFillableInput(target as HTMLInputElement);
        } else if (this.inputsSeen) {
          relevant = this.watchedAncestors.has(target);
          if (!relevant && (this.hiddenFillable || this.undefinedCustom)) lazy = true;
        }
      } else {
        relevant =
          this.touchesAdded(r.addedNodes) ||
          this.touchesRemoved(r.removedNodes) ||
          (r.removedNodes.length > 0 && this.hasDisconnectedTracked());
      }
    }
    if (records.length > limit) {
      this.canUseFastPath = false;
      relevant = true; // a big batch: look, but once
    }
    if (relevant) this.schedule();
    else if (lazy) this.scheduleLazy();
  }

  /** A scan at most every `LAZY_ATTR_SCAN_MS` for attribute changes that might reveal a hidden field (see there). */
  private scheduleLazy(): void {
    if (!this.running || this.timer !== null) return;
    const delay = this.lastScanEnd + LAZY_ATTR_SCAN_MS - this.now();
    if (delay <= 0) {
      this.schedule();
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.running) this.scanNow();
    }, delay);
  }

  private touchesAdded(nodes: NodeList): boolean {
    const len = nodes.length;
    if (len === 0) return false;
    const descend = Boolean(this.opts.descendFrames);
    const selector = descend ? FILLABLE_OR_FRAME_SELECTOR : FILLABLE_INPUT_SELECTOR;
    const n = Math.min(len, 20);
    for (let i = 0; i < n; i++) {
      const node = nodes[i]!;
      if (node.nodeType !== 1) continue;
      const el = node as Element;
      const tag = el.localName;
      if (tag === "input") {
        if (isFillableInput(el as HTMLInputElement)) return true;
        continue;
      }
      if (descend && (tag === "iframe" || tag === "frame")) {
        this.canUseFastPath = false;
        return true;
      }
      const shadow = el.shadowRoot;
      if (shadow) {
        this.canUseFastPath = false;
        if (shadow.querySelector(selector)) return true;
        if (!this.observed.has(shadow)) {
          this.observe(shadow);
          if (hasNestedShadowCandidate(shadow)) return true;
        }
      }
      if (el.firstElementChild?.shadowRoot) {
        this.canUseFastPath = false;
        return true;
      }
      if (el.childElementCount > 0 && el.querySelector(selector)) {
        if (descend && el.querySelector("iframe, frame")) this.canUseFastPath = false;
        return true;
      }
      if (!shadow && tag.includes("-") && !this.seenLightCustomTags.has(tag)) {
        // only a defined element tells that the tag has no shadow root (`customElements` is null in content scripts)
        if (isDefined(el)) this.pendingLightCustomTags.add(tag);
        this.canUseFastPath = false;
        return true;
      }
    }
    if (len > n) {
      this.canUseFastPath = false;
      return true;
    }
    return false;
  }

  private touchesRemoved(nodes: NodeList): boolean {
    const len = nodes.length;
    if (len === 0) return false;
    const descend = Boolean(this.opts.descendFrames);
    const selector = descend ? FILLABLE_OR_FRAME_SELECTOR : FILLABLE_INPUT_SELECTOR;
    const n = Math.min(len, 20);
    for (let i = 0; i < n; i++) {
      const node = nodes[i]!;
      if (node.nodeType !== 1) continue;
      const el = node as Element;
      if (this.byElement.has(el) || this.otpByElement.has(el) || this.trackedFormFields.has(el)) return true;
      const tag = el.localName;
      if (tag === "input") {
        if (isFillableInput(el as HTMLInputElement)) return true;
        continue;
      }
      if (descend && (tag === "iframe" || tag === "frame")) return true;
      if (el.shadowRoot && el.shadowRoot.querySelector(selector)) return true;
      if (el.childElementCount > 0 && el.querySelector(selector)) return true;
    }
    return len > n;
  }

  private hasDisconnectedTracked(): boolean {
    for (const el of this.byElement.keys()) if (!el.isConnected) return true;
    for (const el of this.otpByElement.keys()) if (!el.isConnected) return true;
    for (const el of this.trackedFormFields) if (!el.isConnected) return true;
    return false;
  }

  private schedule(): void {
    if (!this.running) return;
    const now = this.now();
    if (this.firstPending === 0) this.firstPending = now;
    if (this.timer !== null) clearTimeout(this.timer);
    const spacing = Math.max(0, this.lastScanEnd + this.lastScanCost * 4 - now);
    const cappedSpacing = Math.min(spacing, MAX_BACKOFF_MS);
    const wait = Math.max(
      cappedSpacing,
      Math.min(this.opts.debounceMs, Math.max(0, this.firstPending + this.opts.maxWaitMs - now)),
    );
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.running) this.scanNow();
    }, wait);
  }
}

function isShadowRoot(node: Node): node is ShadowRoot {
  return (node as Partial<ShadowRoot>).host !== undefined;
}

function parentAcrossShadow(n: Element): Element | null {
  if (n.parentElement) return n.parentElement;
  const root = n.getRootNode() as Partial<ShadowRoot>;
  return root.host ?? null;
}

/** Adds composed ancestors of `el` up to (excluding) `<body>` / `<html>`. */
function addAncestors(el: Element, out: Set<Element>): void {
  for (let n = parentAcrossShadow(el); n; n = parentAcrossShadow(n)) {
    const tag = n.localName;
    if (tag === "body" || tag === "html") break;
    if (out.has(n)) break;
    out.add(n);
  }
}

/** True when the document has a custom element that is not defined yet (it may attach a shadow root once defined). */
function hasUndefinedCustomElements(doc: Document): boolean {
  try {
    return doc.querySelector(":not(:defined)") !== null;
  } catch {
    return true; // a selector engine without `:defined`: stay on the full walk
  }
}

function isDefined(el: Element): boolean {
  try {
    return el.matches(":defined");
  } catch {
    return false;
  }
}

function hasNestedShadowCandidate(shadow: ShadowRoot): boolean {
  const children = shadow.children;
  for (let i = 0; i < children.length; i++) {
    const c = children[i]!;
    if (c.shadowRoot || c.localName.includes("-")) return true;
  }
  return false;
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
