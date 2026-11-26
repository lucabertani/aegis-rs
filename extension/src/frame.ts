// Frames: a 4-byte little-endian length, then the payload (docs/protocol.md, section 2).
//
// Over native messaging the browser adds and removes this framing itself, so the background
// script posts and receives whole JSON objects. The helpers below are the same framing for byte
// streams (tests, tools) and keep the limits in one place.

import { concat, type Bytes } from "./bytes.ts";

/** Largest frame payload, in bytes: the browser's limit for host to extension messages. */
export const MAX_FRAME_LEN = 1024 * 1024;

export class FrameError extends Error {}

export function encodeFrame(payload: Uint8Array): Bytes {
  if (payload.length < 1 || payload.length > MAX_FRAME_LEN) {
    throw new FrameError(`frame length ${payload.length} is out of range`);
  }
  const head = new Uint8Array(4);
  new DataView(head.buffer).setUint32(0, payload.length, true);
  return concat(head, payload);
}

/** Reassembles frames from chunks of a byte stream. */
export class FrameDecoder {
  #buffer: Bytes = new Uint8Array(0);

  /** Adds bytes; returns the complete frame payloads. Throws on a bad length (unrecoverable). */
  push(chunk: Uint8Array): Bytes[] {
    this.#buffer = concat(this.#buffer, chunk);
    const frames: Bytes[] = [];
    for (;;) {
      if (this.#buffer.length < 4) break;
      const len = new DataView(this.#buffer.buffer).getUint32(0, true);
      if (len < 1 || len > MAX_FRAME_LEN) throw new FrameError(`frame length ${len} is out of range`);
      if (this.#buffer.length < 4 + len) break;
      frames.push(this.#buffer.slice(4, 4 + len));
      this.#buffer = this.#buffer.slice(4 + len);
    }
    return frames;
  }
}
