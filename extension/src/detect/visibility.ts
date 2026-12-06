// Whether an input can be seen and used by the user. Uses `checkVisibility` where the
// browser has it, otherwise walks the ancestors with computed styles. Also catches
// zero-sized / clipped honeypot inputs without breaking jsdom (where layout rects are
// 0x0 for all elements) or normal single-axis CSS transitions.

type Checkable = Element & {
  checkVisibility?: (o?: { checkOpacity?: boolean; checkVisibilityCSS?: boolean }) => boolean;
};

const ZERO_SIZE = /^0(?:px|em|rem|%|pt|vw|vh)?$/i;
const CLIP_ZERO = /^rect\(\s*0(?:px)?(?:[\s,]+0(?:px)?){3}\s*\)$/i;
const CLIP_PATH_HIDDEN =
  /^(?:inset\(\s*(?:50|100)%(?:\s+(?:50|100)%){0,3}\s*\)|circle\(\s*0(?:px|%)?(?:\s+at\b[^)]*)?\s*\)|polygon\(\s*0(?:px|%)?\s+0(?:px|%)?(?:\s*,\s*0(?:px|%)?\s+0(?:px|%)?)*\s*\))$/i;

function isClipHidden(s: CSSStyleDeclaration): boolean {
  if (s.clip && CLIP_ZERO.test(s.clip.trim())) return true;
  const clipPath = s.clipPath || s.getPropertyValue("clip-path");
  if (clipPath && CLIP_PATH_HIDDEN.test(clipPath.trim())) return true;
  return false;
}

function isZeroSize(s: CSSStyleDeclaration): boolean {
  return ZERO_SIZE.test(s.width.trim()) && ZERO_SIZE.test(s.height.trim());
}

function hasActiveLayout(doc: Document): boolean {
  const root = doc.documentElement;
  if (!root) return false;
  const r = root.getBoundingClientRect();
  return r.width > 0 || r.height > 0;
}

export function isVisible(el: Element): boolean {
  const view = el.ownerDocument.defaultView;
  if (!view) return false;
  const c = el as Checkable;
  if (typeof c.checkVisibility === "function") {
    if (!c.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const s = view.getComputedStyle(el);
    if (isZeroSize(s) || isClipHidden(s)) return false;
    const parent = parentAcrossShadow(el);
    if (parent) {
      const ps = view.getComputedStyle(parent);
      if (isClipHidden(ps) || (isZeroSize(ps) && (ps.overflow === "hidden" || ps.overflow === "clip"))) return false;
    }
    if (hasActiveLayout(el.ownerDocument)) {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) return false;
    }
    return true;
  }
  for (let n: Element | null = el; n; n = parentAcrossShadow(n)) {
    if ((n as HTMLElement).hidden) return false;
    const s = view.getComputedStyle(n);
    if (s.display === "none" || s.opacity === "0") return false;
    if (n === el && (s.visibility === "hidden" || s.visibility === "collapse")) return false;
    if (isClipHidden(s)) return false;
    if (isZeroSize(s) && (n === el || s.overflow === "hidden" || s.overflow === "clip")) return false;
  }
  if (hasActiveLayout(el.ownerDocument)) {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
  }
  return true;
}

function parentAcrossShadow(n: Element): Element | null {
  if (n.parentElement) return n.parentElement;
  const root = n.getRootNode() as Partial<ShadowRoot>;
  return root.host ?? null;
}

/** Enabled (also through a disabled fieldset) and not read-only. Visibility is checked separately via `isVisible`. */
export function isUsable(el: HTMLInputElement): boolean {
  return !el.readOnly && !el.matches(":disabled");
}
