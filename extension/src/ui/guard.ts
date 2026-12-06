// Clickjacking guard for the UI drawn in the page (icon, menu, bar), step 6.8.
//
// The shadow root is closed and the host's own style is `all: initial !important`, so the page can
// neither read nor restyle the overlay. It can still make it see-through FROM OUTSIDE: `opacity`,
// `filter: opacity()` or a `mask` on an ancestor (the host is a child of `<html>`, and the page can move
// it inside an element of its own). The overlay would then be invisible but still take clicks: the user
// clicks what looks like the page's button and fills the page with a login (the "DOM-based extension
// clickjacking" of 2025). Before acting on a click or a key, the overlay checks here that it is really
// drawn: still a child of `<html>` (or of the page's open modal `<dialog>` the overlay itself chose, step
// 6.13), and no ancestor (nor the host) see-through.
//
// Since step 6.13 the host is also in the top layer (`layer.ts`): in Chrome and Edge that already keeps
// `opacity`/`mask` on `<html>` and decoys drawn above (S2) away from it, but NOT in Firefox for a `filter`
// on `<html>`, and in no browser for a host the page moved inside an element of its own (it leaves the top
// layer). So every check here stays, on every ancestor, whatever the browser. See docs/security-review-6.8.md.
//
// Step 6.14 (D112/666): where the Popover API exists the host must also be in the top layer (`:popover-open`)
// for a click or a key to act. A page that hid our popover, cancelled its `beforetoggle` or took its attribute
// away would otherwise get the host drawn as before 6.13, below a decoy with `pointer-events: none` (S2); the
// overlay then shows it again and ignores that event. Since 6.14 the host can also sit in a modal `<dialog>` inside
// one of the page's shadow roots (663): the ancestors are walked in the flat tree, across shadow roots.
//
// Step 6.16 (D113/700): the host can be open in the top layer and still be BELOW one of the page's own
// elements there: a page that shows its popover again at every `toggle` of ours wins after the RESHOW_MAX raises
// of `layer.ts`, and a decoy with `pointer-events: none` then sits above the icon while the click goes through to
// it. `layer.ts` knows when that happened (a raise denied by the limit: `covered`); `mayAct()` refuses the click
// or the key then, and puts the host back on top once (`raiseForUser()`): the next click acts if the page did not
// cover it again.
//
// Step 6.17 (D113/701): with the page's element in fullscreen the host goes inside it (`layer.ts`), like in a modal
// dialog: `fullscreen` is the second parent the guard accepts, and only while it really is the page's fullscreen
// element (`fullscreenTarget`), so the page cannot make the guard accept any element of its own.

/** What `mayAct()` needs of the host's layer (`layer.ts`). */
export interface GuardedLayer {
  /** The page's open modal dialog the host belongs in, or null. */
  readonly modal: Element | null;
  /** The page's fullscreen element the host belongs in (step 6.17, D113/701), or null. */
  readonly fullscreen?: Element | null;
  /** A raise was denied by the limit and none succeeded since: the page is above the host (step 6.16). */
  readonly covered: boolean;
  /** Puts the host back where it belongs (the page moved it, or closed it). */
  attach(): void;
  /** Shows the host again on top for a refused event of the user (step 6.16). */
  raiseForUser(): void;
}

/** Below this, an opacity counts as see-through. */
const OPAQUE = 1;

function opacityOf(value: string): number {
  const n = Number.parseFloat(value);
  return Number.isFinite(n) ? n : 1;
}

/** Below this, brightness() or contrast() obscures the overlay into flat black/gray. */
const MIN_VISIBLE_FACTOR = 0.05;
/** Above this blur radius (in CSS px), the overlay is unreadable. */
const MAX_BLUR_PX = 5;

const BLUR_UNIT_PX: Record<string, number> = {
  "": 1,
  px: 1,
  em: 16,
  rem: 16,
  pt: 4 / 3,
  pc: 16,
  cm: 96 / 2.54,
  mm: 96 / 25.4,
  in: 96,
};

/**
 * Obscuring CSS filters that hide the overlay without blocking benign themes (Dark Reader, grayscale, invert, etc.):
 * - `opacity(x)` with x < 1
 * - `brightness(x)` or `contrast(x)` with x < 0.05 (e.g. `brightness(0)`, `contrast(0)`)
 * - `blur(x)` with radius > 5px
 */
function filterSeeThrough(filter: string): boolean {
  for (const m of filter.matchAll(/opacity\(\s*([0-9]*\.?[0-9]+)(%?)\s*\)/gi)) {
    const n = Number.parseFloat(m[1] ?? "");
    if (!Number.isFinite(n)) return true;
    if ((m[2] === "%" ? n / 100 : n) < OPAQUE) return true;
  }
  for (const m of filter.matchAll(/(?:brightness|contrast)\(\s*([0-9]*\.?[0-9]+)(%?)\s*\)/gi)) {
    const n = Number.parseFloat(m[1] ?? "");
    if (!Number.isFinite(n)) return true;
    if ((m[2] === "%" ? n / 100 : n) < MIN_VISIBLE_FACTOR) return true;
  }
  for (const m of filter.matchAll(/blur\(\s*([0-9]*\.?[0-9]+)\s*([a-z%]*)\s*\)/gi)) {
    const n = Number.parseFloat(m[1] ?? "");
    if (!Number.isFinite(n)) return true;
    const unit = (m[2] ?? "").toLowerCase();
    if (unit === "vw" || unit === "vh" || unit === "vmin" || unit === "vmax") {
      if (n > 0.5) return true;
      continue;
    }
    const px = n * (BLUR_UNIT_PX[unit] ?? 1);
    if (px > MAX_BLUR_PX) return true;
  }
  return false;
}

function masked(style: CSSStyleDeclaration): boolean {
  // Longhands only: their computed value is "none" when unset, in every browser (a shorthand is not).
  for (const name of ["mask-image", "-webkit-mask-image"]) {
    const v = style.getPropertyValue(name).trim();
    if (v !== "" && v !== "none" && v !== "initial") return true;
  }
  return false;
}

/**
 * The parent of `node` in the flat tree, as the browser draws it: the slot it is assigned to (open shadow
 * roots only: a closed one hides it, and then the shadow host stands in), else its parent element, else the
 * host of the shadow root it is the top of. Null at the top of the document.
 */
export function flatParent(node: Node): Element | null {
  const slot = (node as Partial<Element>).assignedSlot;
  if (slot) return slot;
  const parent = node.parentNode;
  if (!parent) return null;
  if (parent.nodeType === 1) return parent as Element;
  if (parent.nodeType === 11) return (parent as ShadowRoot).host ?? null;
  return null;
}

/** Whether the host is in the top layer, where the Popover API exists; true where it does not (as before 6.13). */
function inTopLayerIfAny(host: Element): boolean {
  if (typeof (host as Partial<{ showPopover: unknown }>).showPopover !== "function") return true;
  try {
    return host.matches(":popover-open");
  } catch {
    return false;
  }
}

/**
 * An open MODAL `<dialog>` (shown with `showModal()`), still in the document. A dialog opened with
 * `show()` is not modal: the page around it stays usable and the overlay stays under `<html>`.
 */
export function isOpenModal(el: Element | null): el is HTMLDialogElement {
  if (!el || el.localName !== "dialog" || el.namespaceURI !== "http://www.w3.org/1999/xhtml" || !el.isConnected) return false;
  if (!(el as HTMLDialogElement).open) return false;
  try {
    return el.matches(":modal");
  } catch {
    return false; // no `:modal` here: treated as not modal (the overlay stays under <html>, as before 6.13)
  }
}

/**
 * The element the page has in fullscreen (Fullscreen API, also the `webkit` one of Chrome and Edge), looking through
 * open shadow roots to the real element (the document only gives the shadow host), or null (step 6.17, D113/701).
 */
export function fullscreenTarget(doc: Document): Element | null {
  type Fs = { fullscreenElement?: Element | null; webkitFullscreenElement?: Element | null };
  const of = (x: unknown): Element | null => {
    const f = x as Fs;
    return f.fullscreenElement ?? f.webkitFullscreenElement ?? null;
  };
  let el = of(doc);
  for (let depth = 0; el && depth < 32; depth++) {
    const inner = el.shadowRoot ? of(el.shadowRoot) : null;
    if (!inner) break;
    el = inner;
  }
  return el?.isConnected ? el : null;
}

/** Elements that cannot hold the host as a child that is drawn: replaced or void elements, and non-HTML ones (an `<svg>`). */
const NO_CHILDREN = new Set([
  "video", "audio", "img", "picture", "canvas", "iframe", "frame", "embed", "object", "input", "select", "textarea",
  "br", "hr", "meter", "progress", "area", "base", "col", "link", "meta", "param", "source", "track", "wbr",
]);

/**
 * Whether the host can go inside `el` and be drawn: an HTML element that takes children (not a `<video>`, say), and,
 * if it has an open shadow root, one with a default `<slot>` (a closed one never holds it: question 742, step 6.19).
 */
export function canHold(el: Element): boolean {
  if (el.namespaceURI !== "http://www.w3.org/1999/xhtml" || NO_CHILDREN.has(el.localName)) return false;
  const root = shadowRootOf(el);
  if (!root) return true;
  if (root.mode === "closed") return false; // step 6.19, question 742: a closed root is never trusted to draw the host
  return root.querySelector("slot:not([name])") !== null;
}

/**
 * The shadow root of `el`, OPEN OR CLOSED: the content script sees a closed one as `null` through `el.shadowRoot`, but
 * the extension APIs read it (Firefox: `el.openOrClosedShadowRoot`; Chrome and Edge: `chrome.dom.openOrClosedShadowRoot`).
 * Without either (jsdom) it is the open one, if any (step 6.19, D116/742).
 */
export function shadowRootOf(el: Element): ShadowRoot | null {
  try {
    const fx = (el as Element & { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
    if (fx !== undefined) return fx;
    const dom = (globalThis as unknown as { chrome?: { dom?: { openOrClosedShadowRoot?: (e: Element) => ShadowRoot | null } } }).chrome?.dom;
    if (typeof dom?.openOrClosedShadowRoot === "function") return dom.openOrClosedShadowRoot(el);
  } catch {
    // fall through to the open one
  }
  return el.shadowRoot;
}

/**
 * True when `host` is drawn as the user would expect: attached to `<html>` (or to `modal`, the page's open
 * modal dialog the overlay moved into, or to `fullscreen`, the page's fullscreen element the overlay moved into
 * (step 6.17), and only those) and not made see-through by itself or an
 * ancestor. Where the Popover API exists it must also be in the top layer (step 6.14, D112/666). Ancestors are
 * walked in the flat tree (through shadow roots). A false answer means "do not act on this event".
 */
export function drawnForUser(host: Element, modal: Element | null = null, fullscreen: Element | null = null): boolean {
  const doc = host.ownerDocument;
  const win = doc.defaultView;
  if (!win) return false;
  const parent = host.parentNode;
  const inModal = modal !== null && parent === modal && isOpenModal(modal);
  const inFullscreen = fullscreen !== null && parent === fullscreen && fullscreenTarget(doc) === fullscreen;
  if (parent !== doc.documentElement && !inModal && !inFullscreen) return false;
  if (!inTopLayerIfAny(host)) return false;
  for (let el: Element | null = host; el; el = flatParent(el)) {
    let style: CSSStyleDeclaration;
    try {
      style = win.getComputedStyle(el);
    } catch {
      return false;
    }
    if (opacityOf(style.opacity) < OPAQUE) return false;
    if (filterSeeThrough(style.filter ?? "")) return false;
    if (masked(style)) return false;
  }
  return true;
}

/**
 * Whether a trusted click or key of the user on the host may act (the caller checked `isTrusted`). False when the
 * host is not drawn as the user expects (`drawnForUser`: then it is put back where it belongs) or when the page is
 * above it in the top layer (`covered`, step 6.16, D113/700: then it is raised once). Either way this event does
 * nothing: the user saw something else where they clicked.
 */
export function mayAct(host: Element, layer: GuardedLayer): boolean {
  if (!drawnForUser(host, layer.modal, layer.fullscreen ?? null)) {
    layer.attach();
    return false;
  }
  if (layer.covered) {
    layer.raiseForUser();
    return false;
  }
  return true;
}
