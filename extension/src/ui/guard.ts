// Clickjacking guard for the UI drawn in the page (icon, menu, bar), step 6.8.
//
// The shadow root is closed and the host's own style is `all: initial !important`, so the page can
// neither read nor restyle the overlay. It can still make it see-through FROM OUTSIDE: `opacity`,
// `filter: opacity()` or a `mask` on an ancestor (the host is a child of `<html>`, and the page can move
// it inside an element of its own). The overlay would then be invisible but still take clicks: the user
// clicks what looks like the page's button and fills the page with a login (the "DOM-based extension
// clickjacking" of 2025). Before acting on a click or a key, the overlay checks here that it is really
// drawn: still a child of `<html>`, and no ancestor (nor the host) see-through.
//
// What this does not catch: an element of the page drawn ABOVE the overlay with `pointer-events: none`
// (a decoy the click goes through). See docs/security-review-6.8.md.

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
 * True when `host` is drawn as the user would expect: attached to `<html>` and not made see-through
 * by itself or an ancestor. A false answer means "do not act on this event".
 */
export function drawnForUser(host: Element): boolean {
  const doc = host.ownerDocument;
  const win = doc.defaultView;
  if (!win || host.parentNode !== doc.documentElement) return false;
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
