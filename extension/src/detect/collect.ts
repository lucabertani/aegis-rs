// Collects the inputs of a document in composed tree order, descending into open shadow
// roots and, if asked, into same-origin iframes. Bounded: stops after `maxElements`.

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
}

export function collect(doc: Document, opts: CollectOptions = {}): Collected {
  const state = {
    budget: opts.maxElements ?? 30000,
    maxInputs: opts.maxInputs ?? 300,
    descend: opts.descendFrames ?? false,
    maxDepth: opts.maxFrameDepth ?? 4,
    out: { documents: [], shadowRoots: [], frames: [], truncated: false } as Collected,
  };
  walkDocument(doc, state, 0);
  return state.out;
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
    if (tag === "input") inputs.push(el as HTMLInputElement);
    else if (tag === "iframe" || tag === "frame") {
      if (st.descend && depth < st.maxDepth) {
        const inner = sameOriginDocument(el as HTMLIFrameElement);
        if (inner) {
          st.out.frames.push(inner);
          walkDocument(inner, st, depth + 1);
        }
      }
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
