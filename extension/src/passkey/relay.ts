// The content script's side of passkeys (step 7.3), in the extension's isolated world of the TOP frame only:
// listens for the page script's requests (`REQUEST_EVENT`), checks that the document has the focus (as the browsers
// require for WebAuthn, so a tab in the background cannot open Windows Hello), forwards them to the background and
// dispatches the answer back (`REPLY_EVENT`). It adds no URL: the background takes it from the sender.

import { REPLY_EVENT, REQUEST_EVENT, parsePageRequest, parsePasskeyReply, type PageReply, type PasskeyAsk, type PasskeyCancel, type PasskeyReply } from "./channel.ts";

export interface RelayOptions {
  win: Window;
  /** `runtime.sendMessage`: resolves with the background's answer. May throw at once (extension reloaded). */
  send: (message: PasskeyAsk | PasskeyCancel) => Promise<unknown>;
}

export class Relay {
  readonly #win: Window;
  readonly #send: RelayOptions["send"];
  readonly #Custom: typeof CustomEvent;
  readonly #dispatch: EventTarget["dispatchEvent"];
  /** The one request in flight (WebAuthn allows one at a time per document). */
  #pending: number | null = null;

  constructor(options: RelayOptions) {
    this.#win = options.win;
    this.#send = options.send;
    // Taken at document_start, before the page's scripts run (in Chrome the isolated world has its own anyway).
    this.#Custom = (options.win as unknown as { CustomEvent: typeof CustomEvent }).CustomEvent;
    this.#dispatch = options.win.dispatchEvent;
  }

  start(): void {
    if (!this.#win.isSecureContext) return;
    this.#win.addEventListener(REQUEST_EVENT, (event) => this.#onRequest(event), true);
    // The document is left (navigation, reload, closed): a request still waiting in the app is given up. Not on the
    // tab's "loading" status, which in Chrome also changes for an iframe or a same-document navigation.
    this.#win.addEventListener("pagehide", () => this.#abandon(), true);
  }

  #abandon(): void {
    if (this.#pending === null) return;
    this.#pending = null;
    this.#cancel();
  }

  /** The app may be asking the user: it learns that nobody waits (D126). Best effort. */
  #cancel(): void {
    try {
      this.#send({ kind: "aegis.passkey.cancel" }).catch(() => undefined);
    } catch {
      // the extension was reloaded: nobody to tell
    }
  }

  #reply(message: PageReply): void {
    Reflect.apply(this.#dispatch, this.#win, [new this.#Custom(REPLY_EVENT, { detail: JSON.stringify(message) })]);
  }

  #onRequest(event: Event): void {
    const request = parsePageRequest((event as CustomEvent).detail);
    // Not ours or malformed: no acknowledgement, so the page script calls the browser's own function.
    if (!request) return;
    if (request.op === "cancel") {
      if (this.#pending === request.id) {
        this.#pending = null;
        this.#cancel();
      }
      return;
    }
    this.#reply({ id: request.id, ack: true });
    const doc = this.#win.document;
    if (this.#pending !== null) return this.#answer(request.id, { state: "error", name: "NotAllowedError" });
    // The browsers refuse WebAuthn in a document without the focus; let the browser say so.
    if (!doc.hasFocus() || doc.visibilityState !== "visible") return this.#answer(request.id, { state: "fallback" });
    const ask: PasskeyAsk = request.op === "create" ? { kind: "aegis.passkey", op: "create", options: request.options } : { kind: "aegis.passkey", op: "get", options: request.options };
    let sent: Promise<unknown>;
    try {
      sent = this.#send(ask);
    } catch {
      // Not sent at all (the extension was reloaded): the browser's authenticator.
      return this.#answer(request.id, { state: "fallback" });
    }
    this.#pending = request.id;
    sent.then(
      (reply) => this.#settle(request.id, parsePasskeyReply(reply)),
      // Sent, but no answer: the app may be asking the user, so no second dialog.
      () => this.#settle(request.id, { state: "error", name: "NotAllowedError" }),
    );
  }

  #settle(id: number, reply: PasskeyReply): void {
    if (this.#pending !== id) return; // cancelled by the page
    this.#pending = null;
    this.#answer(id, reply);
  }

  #answer(id: number, reply: PasskeyReply): void {
    // Asynchronously, as an answer from the background would be.
    void Promise.resolve().then(() => this.#reply({ id, reply }));
  }
}
