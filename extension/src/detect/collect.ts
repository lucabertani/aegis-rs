// Collects the fillable inputs of a document in composed tree order, descending into open
// shadow roots and, if asked, into same-origin iframes. Bounded: stops after `maxElements`.
// Supports a 2-level strategy: composed walk when ShadowRoots/frames may exist, and native
// `querySelectorAll` fast-path on subsequent scans once verified shadow-free.

export const NON_FILLABLE_TYPES: ReadonlySet<string> = new Set([
  "hidden", "checkbox", "radio", "range", "button", "submit", "file", "color", "image", "reset",
]);

export const FILLABLE_INPUT_SELECTOR =
  'input:not([type="hidden" i]):not([type="checkbox" i]):not([type="radio" i]):not([type="range" i]):not([type="button" i]):not([type="submit" i]):not([type="file" i]):not([type="color" i]):not([type="image" i]):not([type="reset" i])';

const SKIP_TAGS: ReadonlySet<string> = new Set([
  "svg", "math", "script", "style", "noscript", "template", "head", "picture", "canvas", "video", "audio",
]);

/** True when an `<input>` is a fillable type (excludes hidden, checkbox, radio, buttons, etc.). */
export function isFillableInput(el: HTMLInputElement): boolean {
  const type = (el.getAttribute("type") ?? "").trim().toLowerCase();
  return !NON_FILLABLE_TYPES.has(type);
}

export interface Collected {
  /** One entry per document (the main one and, optionally, each reachable iframe). */
  documents: { doc: Document; inputs: HTMLInputElement[] }[];
  /** Every open shadow root met on the way (the detector observes them). */
  shadowRoots: ShadowRoot[];
  /** Same-origin iframe documents that were reached. */
  frames: Document[];
  truncated: boolean;
}

export interface CollectOptions {
  /** Also read same-origin iframes from this frame. Off in the content script (each frame runs its own). */
  descendFrames?: boolean;
  maxElements?: number;
  maxInputs?: number;
  maxFrameDepth?: number;
  /**
   * Native `querySelectorAll` fast path. Only set by callers that already verified the document
   * has no open `ShadowRoot`s (and no reachable frames to descend).
   */
  fastPath?: boolean;
}

export function collect(doc: Document, opts: CollectOptions = {}): Collected {
  const maxInputs = opts.maxInputs ?? 300;
  if (opts.fastPath) {
    return collectFast(doc, maxInputs);
  }
  const state: State = {
    budget: opts.maxElements ?? 30000,
    maxInputs,
    descend: opts.descendFrames ?? false,
    maxDepth: opts.maxFrameDepth ?? 4,
    out: { documents: [], shadowRoots: [], frames: [], truncated: false },
  };
  walkDocument(doc, state, 0);
  return state.out;
}

function collectFast(doc: Document, maxInputs: number): Collected {
  const inputs: HTMLInputElement[] = [];
  let truncated = false;
  const list = doc.querySelectorAll<HTMLInputElement>(FILLABLE_INPUT_SELECTOR);
  for (let i = 0; i < list.length; i++) {
    const el = list[i]!;
    if (!isFillableInput(el)) continue; // catches whitespace-padded types like type=" hidden "
    if (inputs.length >= maxInputs) {
      truncated = true;
      break;
    }
    inputs.push(el);
  }
  return {
    documents: [{ doc, inputs }],
    shadowRoots: [],
    frames: [],
    truncated,
  };
}

interface State {
  budget: number;
  maxInputs: number;
  descend: boolean;
  maxDepth: number;
  out: Collected;
}

function walkDocument(doc: Document, st: State, depth: number): void {
  const entry = { doc, inputs: [] as HTMLInputElement[] };
  st.out.documents.push(entry);
  if (doc.documentElement) walkNode(doc.documentElement, entry.inputs, st, depth);
}

function walkNode(root: Element, inputs: HTMLInputElement[], st: State, depth: number): void {
  const stack: Element[] = [root];
  while (stack.length > 0) {
    if (st.budget-- <= 0 || inputs.length >= st.maxInputs) {
      st.out.truncated = true;
      return;
    }
    const el = stack.pop()!;
    const tag = el.localName;
    if (SKIP_TAGS.has(tag)) continue;
    if (tag === "input") {
      const input = el as HTMLInputElement;
      if (isFillableInput(input)) inputs.push(input);
      continue;
    }
    if (tag === "iframe" || tag === "frame") {
      if (st.descend && depth < st.maxDepth) {
        const inner = sameOriginDocument(el as HTMLIFrameElement);
        if (inner) {
          st.out.frames.push(inner);
          walkDocument(inner, st, depth + 1);
        }
      }
      continue;
    }
    // Children are pushed reversed so they pop in document order; the shadow tree of a
    // host comes before its light children (the order in which it is rendered).
    const children = el.children;
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
    const shadow = el.shadowRoot; // open roots only; closed ones are invisible to us by design
    if (shadow) {
      st.out.shadowRoots.push(shadow);
      const sc = shadow.children;
      for (let i = sc.length - 1; i >= 0; i--) stack.push(sc[i]!);
    }
  }
}

function sameOriginDocument(frame: HTMLIFrameElement): Document | null {
  try {
    const d = frame.contentDocument; // null or a thrown SecurityError for other origins
    return d && d.documentElement ? d : null;
  } catch {
    return null;
  }
}
