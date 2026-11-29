// Whether an input can be seen and used by the user. Uses `checkVisibility` where the
// browser has it, otherwise walks the ancestors with computed styles.

type Checkable = Element & {
  checkVisibility?: (o?: { checkOpacity?: boolean; checkVisibilityCSS?: boolean }) => boolean;
};

export function isVisible(el: Element): boolean {
  const view = el.ownerDocument.defaultView;
  if (!view) return false;
  const c = el as Checkable;
  if (typeof c.checkVisibility === "function") {
    return c.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
  }
  for (let n: Element | null = el; n; n = parentAcrossShadow(n)) {
    if ((n as HTMLElement).hidden) return false;
    const s = view.getComputedStyle(n);
    if (s.display === "none") return false;
    if (n === el && (s.visibility === "hidden" || s.visibility === "collapse")) return false;
  }
  return true;
}

function parentAcrossShadow(n: Element): Element | null {
  if (n.parentElement) return n.parentElement;
  const root = n.getRootNode() as Partial<ShadowRoot>;
  return root.host ?? null;
}

/** Visible, enabled (also through a disabled fieldset) and not read-only: fillable. */
export function isUsable(el: HTMLInputElement): boolean {
  return !el.readOnly && !el.matches(":disabled") && isVisible(el);
}
