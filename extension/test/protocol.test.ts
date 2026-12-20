// Frames, base64, envelope and message decoding: what must be accepted and what refused.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fromBase64, fromHex, toBase64 } from "../src/bytes.ts";
import { FrameDecoder, FrameError, MAX_FRAME_LEN, encodeFrame } from "../src/frame.ts";
import { decodeInbound, encodeRequest } from "../src/message.ts";
import { ProtocolError, decodeEnvelope, encodeEnvelope } from "../src/wire.ts";

const utf8 = (s: string) => new TextEncoder().encode(s);
const code = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return (e as ProtocolError).code;
  }
  return "no error";
};

test("base64: RFC 4648 vectors, canonical form only", () => {
  for (const [plain, enc] of [["", ""], ["f", "Zg=="], ["fo", "Zm8="], ["foo", "Zm9v"], ["foob", "Zm9vYg=="], ["fooba", "Zm9vYmE="], ["foobar", "Zm9vYmFy"]] as const) {
    assert.equal(toBase64(utf8(plain)), enc);
    assert.deepEqual(fromBase64(enc), utf8(plain));
  }
  assert.equal(fromBase64("Zg"), null, "padding required");
  assert.equal(fromBase64("Zh=="), null, "non-zero padding bits");
  assert.equal(fromBase64("Zm9v\n"), null);
  assert.equal(fromBase64("Zm9-"), null, "URL-safe alphabet");
});

test("hex: lowercase only", () => {
  assert.deepEqual(fromHex("007fabff"), Uint8Array.of(0, 0x7f, 0xab, 0xff));
  assert.equal(fromHex("007FABFF"), null);
  assert.equal(fromHex("007fab0"), null);
  assert.equal(fromHex("0g"), null);
});

test("frames: little-endian length, split chunks, limits", () => {
  const frame = encodeFrame(utf8("abc"));
  assert.deepEqual(frame, Uint8Array.of(3, 0, 0, 0, 97, 98, 99));
  const decoder = new FrameDecoder();
  const two = new Uint8Array([...frame, ...encodeFrame(utf8("de"))]);
  const got = [];
  for (const b of two) got.push(...decoder.push(Uint8Array.of(b)));
  assert.deepEqual(got.map((p) => new TextDecoder().decode(p)), ["abc", "de"]);
  assert.throws(() => encodeFrame(new Uint8Array(0)), FrameError);
  assert.throws(() => encodeFrame(new Uint8Array(MAX_FRAME_LEN + 1)), FrameError);
  assert.equal(encodeFrame(new Uint8Array(MAX_FRAME_LEN)).length, MAX_FRAME_LEN + 4);
  assert.throws(() => new FrameDecoder().push(Uint8Array.of(0, 0, 0, 0)), FrameError);
  assert.throws(() => new FrameDecoder().push(Uint8Array.of(1, 0, 16, 0)), FrameError);
});

test("envelopes: wire form of the documented examples", () => {
  const sealed = { type: "sealed", v: 1, seq: 3, data: "////" };
  const { v, env } = decodeEnvelope(sealed);
  assert.equal(v, 1);
  assert.equal(env.type, "sealed");
  assert.equal(JSON.stringify(encodeEnvelope(env, 1)), JSON.stringify(sealed));
  const hello = { type: "hello", versions: [1], browser: "firefox", extension: "0.1.0", nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" };
  assert.equal(JSON.stringify(encodeEnvelope(decodeEnvelope(hello).env, 0)), JSON.stringify(hello));
  assert.equal(decodeEnvelope(hello).v, null);
});

test("envelopes: refused", () => {
  const nonce = toBase64(new Uint8Array(32));
  assert.equal(code(() => decodeEnvelope([])), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "welcome", app: "x", nonce })), "malformed", "missing v");
  assert.equal(code(() => decodeEnvelope({ type: "welcome", v: 1.5, app: "x", nonce })), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "welcome", v: 1, app: "x", nonce: toBase64(new Uint8Array(31)) })), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "welcome", v: 1, app: "x\ny", nonce })), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "welcome", v: 1, app: "x".repeat(65), nonce })), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "associated", v: 1, id: "A".repeat(32) })), "malformed");
  assert.equal(code(() => decodeEnvelope({ type: "nope", v: 1 })), "unknown_type");
  assert.equal(code(() => decodeEnvelope({ type: "hello", versions: new Array(17).fill(1), browser: "b", extension: "e", nonce })), "malformed");
  // Unknown fields are ignored; an unknown error code reads as internal.
  assert.deepEqual(decodeEnvelope({ type: "error", v: 1, code: "from_the_future", extra: 1 }).env, { type: "error", code: "internal", versions: [] });
});

const E = "12345678-9abc-def0-0123-456789abcdef";

test("requests are written in the Rust field order", () => {
  assert.equal(encodeRequest(7, { type: "get_logins", url: "https://a.example/" }), '{"id":7,"type":"get_logins","url":"https://a.example/"}');
  assert.equal(
    encodeRequest(1, { type: "save_login", url: "https://a.example/", title: "A", username: "u", password: "p" }),
    '{"id":1,"type":"save_login","url":"https://a.example/","title":"A","username":"u","password":"p"}',
  );
  assert.equal(
    encodeRequest(3, { type: "check_password", url: "https://a.example/", entry: E, password: "p" }),
    `{"id":3,"type":"check_password","url":"https://a.example/","entry":"${E}","password":"p"}`,
  );
  assert.equal(encodeRequest(4, { type: "generate_password" }), '{"id":4,"type":"generate_password"}');
});

test("inbound messages: responses, events, refusals", () => {
  assert.deepEqual(decodeInbound(utf8('{"type":"locked"}')), { kind: "event", event: { type: "locked" } });
  assert.deepEqual(decodeInbound(utf8('{"id":2,"type":"unlock_shown"}')), { kind: "response", id: 2, response: { type: "unlock_shown" } });
  assert.deepEqual(decodeInbound(utf8('{"id":2,"type":"totp","code":"123456","expires_in":9}')), { kind: "response", id: 2, response: { type: "totp", code: "123456", expires_in: 9 } });
  assert.deepEqual(decodeInbound(utf8('{"id":2,"type":"error","code":"locked"}')), { kind: "response", id: 2, response: { type: "error", code: "locked" } });
  assert.equal(code(() => decodeInbound(utf8('{"type":"rebooted"}'))), "unknown_type");
  assert.equal(code(() => decodeInbound(utf8('{"id":0,"type":"status","locked":true}'))), "malformed");
  assert.equal(code(() => decodeInbound(utf8('{"id":1,"type":"status"}'))), "malformed");
  assert.equal(code(() => decodeInbound(utf8('{"id":1,"type":"saved","entry":"nope"}'))), "malformed");
  assert.deepEqual(decodeInbound(utf8(`{"id":3,"type":"password_checked","entry":"${E}","same":false}`)), {
    kind: "response",
    id: 3,
    response: { type: "password_checked", entry: E, same: false },
  });
  assert.equal(code(() => decodeInbound(utf8(`{"id":3,"type":"password_checked","entry":"${E}"}`))), "malformed");
  assert.equal(code(() => decodeInbound(utf8(`{"id":3,"type":"password_checked","entry":"${E}","same":1}`))), "malformed");
  // D151
  assert.deepEqual(decodeInbound(utf8('{"id":4,"type":"generated","password":"Fresh-1"}')), { kind: "response", id: 4, response: { type: "generated", password: "Fresh-1" } });
  assert.equal(code(() => decodeInbound(utf8('{"id":4,"type":"generated"}'))), "malformed");
  assert.equal(code(() => decodeInbound(utf8('{"id":4,"type":"generated","password":7}'))), "malformed");
  assert.equal(code(() => decodeInbound(utf8("[1]"))), "malformed");
  assert.equal(code(() => decodeInbound(Uint8Array.of(0xff, 0xfe))), "malformed");
});
