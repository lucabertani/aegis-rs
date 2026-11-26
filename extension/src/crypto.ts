// Session cryptography with WebCrypto only (docs/protocol.md, sections 4.1, 4.3, 4.4).
// Same construction as crates/ipc/src/crypto.rs: HKDF-SHA-256, AES-256-CTR, HMAC-SHA-256.

import { concat, utf8, type Bytes } from "./bytes.ts";

export const KEY_LEN = 32;
export const NONCE_LEN = 32;
export const TAG_LEN = 32;
export const PAIRING_ID_LEN = 16;
/** Largest decrypted message, in bytes. */
export const MAX_PLAINTEXT_LEN = 512 * 1024;
/** Largest sequence number: 2^53 - 1. */
export const MAX_SEQ = Number.MAX_SAFE_INTEGER;

/** Which way a sealed message travels; each direction has its own keys. */
export type Direction = "c2s" | "s2c";

export class AuthError extends Error {}

const subtle = globalThis.crypto.subtle;

export function randomBytes(length: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

async function hmacKey(raw: Uint8Array<ArrayBuffer>, usages: KeyUsage[]): Promise<CryptoKey> {
  return subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, usages);
}

export async function hmacSha256(key: Uint8Array<ArrayBuffer>, ...parts: Uint8Array[]): Promise<Bytes> {
  return new Uint8Array(await subtle.sign("HMAC", await hmacKey(key, ["sign"]), concat(...parts)));
}

/** The confirmation code shown by the extension and the app during an association: `1234 5678`. */
export async function pairingCode(key: Uint8Array<ArrayBuffer>, clientNonce: Uint8Array, serverNonce: Uint8Array): Promise<string> {
  const mac = await hmacSha256(key, utf8("aegis-ipc pairing code"), clientNonce, serverNonce);
  const n = new DataView(mac.buffer).getBigUint64(0, false) % 100_000_000n;
  const pad = (x: bigint) => x.toString().padStart(4, "0");
  return `${pad(n / 10_000n)} ${pad(n % 10_000n)}`;
}

/** SHA-256 of the handshake transcript, the HKDF salt. */
export async function transcriptHash(version: number, clientNonce: Uint8Array, serverNonce: Uint8Array, id: Uint8Array): Promise<Bytes> {
  const v = new Uint8Array(4);
  new DataView(v.buffer).setUint32(0, version, false);
  return new Uint8Array(await subtle.digest("SHA-256", concat(utf8("aegis-ipc transcript"), v, clientNonce, serverNonce, id)));
}

function u64be(n: number): Bytes {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
  return out;
}

/** The keys of one session; the imported CryptoKeys cannot be read back. */
export class SessionKeys {
  readonly #enc: Record<Direction, CryptoKey>;
  readonly #mac: Record<Direction, CryptoKey>;
  readonly #auth: CryptoKey;

  private constructor(enc: Record<Direction, CryptoKey>, mac: Record<Direction, CryptoKey>, auth: CryptoKey) {
    this.#enc = enc;
    this.#mac = mac;
    this.#auth = auth;
  }

  static async derive(key: Uint8Array<ArrayBuffer>, version: number, clientNonce: Uint8Array, serverNonce: Uint8Array, id: Uint8Array): Promise<SessionKeys> {
    const salt = await transcriptHash(version, clientNonce, serverNonce, id);
    const ikm = await subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
    const okm = new Uint8Array(
      await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8("aegis-ipc session keys") }, ikm, 5 * KEY_LEN * 8),
    );
    const part = (i: number) => okm.slice(i * KEY_LEN, (i + 1) * KEY_LEN);
    const aes = (i: number) => subtle.importKey("raw", part(i), "AES-CTR", false, ["encrypt", "decrypt"]);
    const [c2sEnc, c2sMac, s2cEnc, s2cMac, auth] = await Promise.all([
      aes(0),
      hmacKey(part(1), ["sign", "verify"]),
      aes(2),
      hmacKey(part(3), ["sign", "verify"]),
      hmacKey(part(4), ["sign", "verify"]),
    ]);
    okm.fill(0);
    return new SessionKeys({ c2s: c2sEnc, s2c: s2cEnc }, { c2s: c2sMac, s2c: s2cMac }, auth);
  }

  /** The proof the client sends in `open`. */
  async clientProof(): Promise<Bytes> {
    return new Uint8Array(await subtle.sign("HMAC", this.#auth, utf8("aegis-ipc client proof")));
  }

  /** The proof the server sends in `opened`. */
  async serverProof(): Promise<Bytes> {
    return new Uint8Array(await subtle.sign("HMAC", this.#auth, utf8("aegis-ipc server proof")));
  }

  /** Checks a proof; `verify` compares in constant time. */
  async verifyProof(from: Direction, proof: Uint8Array<ArrayBuffer>): Promise<boolean> {
    const label = from === "c2s" ? "aegis-ipc client proof" : "aegis-ipc server proof";
    return subtle.verify("HMAC", this.#auth, proof, utf8(label));
  }

  #counter(seq: number): Bytes {
    // seq (u64 BE) then a 64-bit block counter from zero: AES-CTR with length 64.
    return concat(u64be(seq), new Uint8Array(8));
  }

  async #ctr(dir: Direction, seq: number, data: Uint8Array<ArrayBuffer>): Promise<Bytes> {
    return new Uint8Array(await subtle.encrypt({ name: "AES-CTR", counter: this.#counter(seq), length: 64 }, this.#enc[dir], data));
  }

  /** Encrypts and authenticates `plaintext` as message `seq` of `dir`; returns ciphertext then tag. */
  async seal(dir: Direction, seq: number, plaintext: Uint8Array<ArrayBuffer>): Promise<Bytes> {
    if (!Number.isSafeInteger(seq) || seq < 0) throw new RangeError("bad sequence number");
    if (plaintext.length > MAX_PLAINTEXT_LEN) throw new RangeError("message too large");
    const ct = plaintext.length === 0 ? new Uint8Array(0) : await this.#ctr(dir, seq, plaintext);
    const tag = new Uint8Array(await subtle.sign("HMAC", this.#mac[dir], concat(u64be(seq), ct)));
    return concat(ct, tag);
  }

  /** Verifies the tag first, then decrypts what `seal` produced. Throws AuthError on a bad tag. */
  async open(dir: Direction, seq: number, sealed: Uint8Array<ArrayBuffer>): Promise<Bytes> {
    if (sealed.length < TAG_LEN) throw new AuthError("sealed data shorter than a tag");
    const ct = sealed.slice(0, sealed.length - TAG_LEN);
    const tag = sealed.slice(sealed.length - TAG_LEN);
    if (!(await subtle.verify("HMAC", this.#mac[dir], tag, concat(u64be(seq), ct)))) {
      throw new AuthError("bad authentication tag");
    }
    return ct.length === 0 ? ct : this.#ctr(dir, seq, ct);
  }
}
