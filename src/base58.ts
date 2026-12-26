/**
 * Base58 and Decred's base58check.
 *
 * The alphabet is the standard Bitcoin one, but the check variant differs in a
 * consensus-critical way: the 4-byte checksum is the first four bytes of the
 * **double BLAKE-256** of the payload, not double SHA-256. Everything encoded
 * for humans on Decred — addresses, WIF private keys and `dprv`/`dpub` extended
 * keys — rides on {@link checkEncode}.
 */
import { err } from "./errors.js";
import { hash256 } from "./hash.js";
import { isBytes, shown, typeName } from "./bytes.js";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
// 58^9 = 7_427_658_739_644_928 < Number.MAX_SAFE_INTEGER (2^53 - 1), so nine
// base58 digits fit in one exact JS number and reduce BigInt work by ~9x.
const CHUNK_DIGITS = 9;
const BASE_CHUNK = 58n ** 9n;
const POW58: readonly bigint[] = [
  1n,
  58n,
  58n ** 2n,
  58n ** 3n,
  58n ** 4n,
  58n ** 5n,
  58n ** 6n,
  58n ** 7n,
  58n ** 8n,
  BASE_CHUNK,
];

// Reverse lookup: char code -> value, or 255 for invalid.
const INDEX = new Uint8Array(128).fill(255);
for (let i = 0; i < ALPHABET.length; i++) {
  INDEX[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Encode raw bytes as base58 (no checksum).
 *
 * Cost is **quadratic** in `bytes.length`. There is deliberately no length cap
 * here because the function is general-purpose; cap untrusted byte arrays at
 * the call site before encoding.
 */
export function base58Encode(bytes: Uint8Array): string {
  // `BigInt(b)` below throws a bare SyntaxError for a non-numeric character and,
  // worse, succeeds for a numeric one — so a digit string encoded happily into a
  // plausible base58 string for bytes the caller never held.
  if (!isBytes(bytes)) {
    throw err("invalid-argument", "base58Encode", `input must be a Uint8Array, got ${typeName(bytes)}`);
  }
  // Preserve leading zero bytes as leading '1's.
  let zeros = 0;
  const len = bytes.length;
  while (zeros < len && bytes[zeros] === 0) zeros++;

  let num = 0n;
  let i = zeros;
  while (i + 4 <= len) {
    const w =
      ((bytes[i]! << 24) | (bytes[i + 1]! << 16) | (bytes[i + 2]! << 8) | bytes[i + 3]!) >>> 0;
    num = (num << 32n) | BigInt(w);
    i += 4;
  }
  while (i < len) {
    num = (num << 8n) | BigInt(bytes[i++]!);
  }

  const digits: string[] = [];
  while (num >= BASE_CHUNK) {
    let rem = Number(num % BASE_CHUNK);
    num /= BASE_CHUNK;
    for (let k = 0; k < CHUNK_DIGITS; k++) {
      digits.push(ALPHABET[rem % 58]!);
      rem = Math.floor(rem / 58);
    }
  }
  let rem = Number(num);
  while (rem > 0) {
    digits.push(ALPHABET[rem % 58]!);
    rem = Math.floor(rem / 58);
  }
  digits.reverse();
  return "1".repeat(zeros) + digits.join("");
}

/**
 * Longest base58 string that can decode to `decodedLen` bytes.
 *
 * base58 expands by at most log_58(256) ≈ 1.37 bytes of output per input byte,
 * which is how dcrd derives its own bounds (`stdaddr.DecodeAddressV0`'s
 * `maxV0AddrLen`, `hdkeychain.NewKeyFromString`'s `maxKeyLen`). Callers must cap
 * untrusted input *before* decoding: {@link base58Decode} accumulates into a
 * single BigInt and is therefore quadratic, so an unbounded string is a cheap
 * way to stall the event loop.
 */
export function maxBase58Length(decodedLen: number): number {
  // Every bounded decoder computes its cap from this, so a wrong answer here is
  // worse than a throw: `NaN` from a non-number would make `length > cap` false
  // for every input and switch the cap off, and a negative or fractional length
  // has no meaning to answer for.
  if (!Number.isSafeInteger(decodedLen) || decodedLen < 0) {
    throw err(
      "not-an-integer",
      "maxBase58Length",
      `decoded length must be a non-negative integer, got ${shown(decodedLen)}`,
    );
  }
  return Math.floor((decodedLen * 137) / 100) + 1;
}

/**
 * Decode a base58 string to raw bytes. Throws on invalid characters.
 *
 * Cost is **quadratic** in the length of `str`. There is deliberately no length
 * cap here, because the function is general-purpose; every decoder in this
 * library bounds its input first via {@link maxBase58Length}, and anything
 * calling this directly on untrusted input must do the same.
 */
export function base58Decode(str: string): Uint8Array {
  // Proven before `.length` is read. A number or a plain object has no length,
  // so both loops below were skipped and the call *returned* — the empty byte
  // array, as though "" had been passed — and `null` escaped as a bare
  // TypeError. `checkDecode` delegates here and inherits the check.
  if (typeof str !== "string") {
    throw err("invalid-argument", "base58Decode", `input must be a string, got ${typeName(str)}`);
  }
  const n = str.length;
  let zeros = 0;
  while (zeros < n && str[zeros] === "1") zeros++;

  let num = 0n;
  let i = zeros;
  while (i < n) {
    const end = Math.min(i + CHUNK_DIGITS, n);
    const count = end - i;
    let chunk = 0;
    for (; i < end; i++) {
      const code = str.charCodeAt(i);
      const val = code < 128 ? INDEX[code]! : 255;
      // `shown` rather than the raw character: this is the everyday
      // paste-an-address path, so the offending code unit is attacker-chosen by
      // definition, and a newline or an ESC embedded verbatim in the message
      // splits a log line or starts a terminal escape sequence in whatever renders
      // it. Escaped, it still says exactly which character it was.
      if (val === 255) {
        const ch = String.fromCodePoint(str.codePointAt(i)!);
        throw err("invalid-base58", "base58Decode", `invalid character ${shown(ch)} at index ${i}`);
      }
      chunk = chunk * 58 + val;
    }
    num = num * POW58[count]! + BigInt(chunk);
  }

  // Unpack the big integer directly backwards into a Uint8Array (big-endian),
  // leaving `zeros` leading zero bytes in place with no intermediate JS array.
  const maxTail = Math.ceil(((n - zeros) * 733) / 1000) + 1;
  const scratch = new Uint8Array(zeros + maxTail);
  let pos = scratch.length;
  while (num > 0n) {
    let w = Number(num & 0xffffffffn);
    num >>= 32n;
    if (num > 0n) {
      scratch[--pos] = w & 0xff;
      scratch[--pos] = (w >>> 8) & 0xff;
      scratch[--pos] = (w >>> 16) & 0xff;
      scratch[--pos] = (w >>> 24) & 0xff;
    } else {
      while (w > 0) {
        scratch[--pos] = w & 0xff;
        w >>>= 8;
      }
    }
  }
  return scratch.slice(pos - zeros);
}

/**
 * base58check-encode: append the 4-byte double-BLAKE-256 checksum.
 *
 * Inherits {@link base58Encode}'s **quadratic** cost and lack of a length cap;
 * cap untrusted byte arrays at the call site before calling directly.
 */
export function checkEncode(data: Uint8Array): string {
  const checksum = hash256(data).subarray(0, 4);
  const full = new Uint8Array(data.length + 4);
  full.set(data);
  full.set(checksum, data.length);
  return base58Encode(full);
}

/**
 * base58check-decode and verify the checksum, returning the payload without the
 * trailing 4 checksum bytes. Throws if the checksum does not match.
 *
 * Inherits {@link base58Decode}'s **quadratic** cost and its lack of a length
 * cap, and the checksum does not change that: the whole string is decoded before
 * there is anything to check. Cap untrusted input with {@link maxBase58Length}
 * first, exactly as `decodeAddress`, `decodeWif` and `ExtendedKey.fromString`
 * do before they call this — the bound is in each of those callers, not in here.
 */
export function checkDecode(str: string): Uint8Array {
  const full = base58Decode(str);
  if (full.length < 4) throw err("bad-length", "base58check", "input is shorter than the 4-byte checksum");
  const data = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const expected = hash256(data).subarray(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) throw err("bad-checksum", "base58check", "checksum does not match");
  }
  return data.slice();
}
