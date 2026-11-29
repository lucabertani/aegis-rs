// jsdom ships no types; only what the detection tests use.
declare module "jsdom" {
  export class JSDOM {
    constructor(html?: string, options?: { url?: string; runScripts?: "dangerously" | "outside-only"; pretendToBeVisual?: boolean });
    static fromFile(
      path: string,
      options?: { url?: string; runScripts?: "dangerously" | "outside-only"; pretendToBeVisual?: boolean },
    ): Promise<JSDOM>;
    readonly window: Window & typeof globalThis & Record<string, unknown>;
  }
}
