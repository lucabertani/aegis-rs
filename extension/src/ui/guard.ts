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

/** Below this, an opacity counts as see-through. */
const OPAQUE = 1;

function opacityOf(value: string): number {
  const n = Number.parseFloat(value);
  return Number.isFinite(n) ? n : 1;
}

/** `filter: opacity(x)` with x < 1 (any number of them, in % or as a number). */
function filterSeeThrough(filter: string): boolean {
  for (const m of filter.matchAll(/opacity\(\s*([0-9.]+)(%?)\s*\)/gi)) {
    const n = Number.parseFloat(m[1] ?? "");
    if (!Number.isFinite(n)) return true;
    if ((m[2] === "%" ? n / 100 : n) < OPAQUE) return true;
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
 * True when `host` is drawn as the user would expect: attached to `<html>` (or to `modal`, the page's open
 * modal dialog the overlay moved into, and only that one) and not made see-through by itself or an
 * ancestor. A false answer means "do not act on this event".
 */
export function drawnForUser(host: Element, modal: Element | null = null): boolean {
  const doc = host.ownerDocument;
  const win = doc.defaultView;
  if (!win) return false;
  const parent = host.parentNode;
  if (parent !== doc.documentElement && !(modal !== null && parent === modal && isOpenModal(modal))) return false;
  for (let el: Element | null = host; el; el = el.parentElement) {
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
