/**
 * Little-endian byte reader/writer with Bitcoin/Decred "compact size" varints.
 *
 * All multi-byte integers in the Decred wire format are little-endian. Amounts
 * and a few counters are 64-bit, so those cross through `bigint`.
 */
import { err } from "./errors.js";

/**
 * Copy `n` bytes out of `src` starting at `off`, always into a fresh buffer.
 *
 * Deliberately not `src.slice(off, off + n)`. `Uint8Array.prototype.slice`
 * copies, but Node's `Buffer` overrides it to return a *view* over the same
 * memory (deprecated, still the behaviour). Since `Buffer` is what
 * `fs.readFileSync`, `Buffer.from(hex, "hex")`, sockets and database drivers all
 * hand back, a `slice()` here would silently alias the caller's memory for the
 * most common input type: reusing or zeroing that buffer afterwards would mutate
 * an already-parsed transaction or key.
 */
export function copyOf(src: Uint8Array, off: number, n: number): Uint8Array {
  // `src` proven before its `.length` is read, for the same reason `off` and `n`
  // are validated below: this is exported, and `subarray` on a wrong shape is
  // either a bare TypeError or, for an array-like, silently the wrong bytes.
  if (!isBytes(src)) {
    throw err("invalid-argument", "copyOf", `source must be a Uint8Array, got ${typeName(src)}`);
  }
  // Validated because this is exported: `subarray` clamps, so an out-of-range
  // read would silently return a short-then-zero-padded buffer rather than fail,
  // and a negative offset would read from the wrong place.
  if (!Number.isInteger(off) || !Number.isInteger(n) || off < 0 || n < 0) {
    throw err(
      "not-an-integer",
      "copyOf",
      `offset and length must be non-negative integers, got ${shown(off)}, ${shown(n)}`,
    );
  }
  const srcLen = typedArrayByteLength.call(src);
  if (off + n > srcLen) {
    throw err(
      "out-of-range",
      "copyOf",
      `reading ${n} bytes at ${off} overruns a ${srcLen}-byte source`,
    );
  }
  return copyOfUnchecked(src, off, n);
}

/**
 * Unchecked fresh-buffer copy for internal callers that have already proved
 * `isBytes(src)` and `0 <= off <= off + n <= src.byteLength`.
 *
 * @internal
 */
export function copyOfUnchecked(src: Uint8Array, off: number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  out.set(new Uint8Array(typedArrayBuffer.call(src), typedArrayByteOffset.call(src) + off, n));
  return out;
}

const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype) as {
  at(index: number): number | bigint | undefined;
};

/** `%TypedArray%.prototype[Symbol.toStringTag]`; see {@link isBytes}. */
const typedArrayTag = Object.getOwnPropertyDescriptor(
  typedArrayProto,
  Symbol.toStringTag,
)!.get! as (this: unknown) => string | undefined;

const typedArrayBuffer = Object.getOwnPropertyDescriptor(
  typedArrayProto,
  "buffer",
)!.get! as (this: Uint8Array) => ArrayBufferLike;

const typedArrayByteOffset = Object.getOwnPropertyDescriptor(
  typedArrayProto,
  "byteOffset",
)!.get! as (this: Uint8Array) => number;

const typedArrayByteLength = Object.getOwnPropertyDescriptor(
  typedArrayProto,
  "byteLength",
)!.get! as (this: Uint8Array) => number;

const hasOwn = Object.prototype.hasOwnProperty;
const fnToString = Function.prototype.toString;
const bufferProto: object | null = typeof Buffer === "function" ? Buffer.prototype : null;

const TYPED_ARRAY_VIEW_KEYS = [
  "buffer",
  "byteOffset",
  "byteLength",
  "length",
  Symbol.toStringTag,
] as const;

const NATIVE_VIEW_GETTERS = new Map<string | symbol, string>(
  TYPED_ARRAY_VIEW_KEYS.map((key) => [
    key,
    fnToString.call(Object.getOwnPropertyDescriptor(typedArrayProto, key)!.get!),
  ]),
);

function hasOwnViewProp(v: unknown): boolean {
  return (
    hasOwn.call(v, "buffer") ||
    hasOwn.call(v, "byteOffset") ||
    hasOwn.call(v, "byteLength") ||
    hasOwn.call(v, "length")
  );
}

function isCrossRealmTypedArrayProto(o: object): boolean {
  const parent = Object.getPrototypeOf(o) as object | null;
  if (parent === null || Object.getPrototypeOf(parent) !== null) return false;
  for (const key of TYPED_ARRAY_VIEW_KEYS) {
    const desc = Object.getOwnPropertyDescriptor(o, key);
    if (
      desc === undefined ||
      typeof desc.get !== "function" ||
      desc.set !== undefined ||
      fnToString.call(desc.get) !== NATIVE_VIEW_GETTERS.get(key)
    ) {
      return false;
    }
  }
  return true;
}

function hasShadowedTypedArrayProps(v: unknown): boolean {
  if (hasOwnViewProp(v)) return true;
  const p0 = Object.getPrototypeOf(v) as object | null;
  if (p0 === Uint8Array.prototype) return false;
  if (bufferProto !== null && p0 === bufferProto && !hasOwnViewProp(p0)) return false;
  for (
    let cur: object | null = p0;
    cur !== null && cur !== Uint8Array.prototype && cur !== typedArrayProto;
    cur = Object.getPrototypeOf(cur) as object | null
  ) {
    if (hasOwnViewProp(cur)) {
      return !isCrossRealmTypedArrayProto(cur);
    }
  }
  return false;
}

/**
 * `%TypedArray%.prototype.at`; runs `ValidateTypedArray` without reading an
 * element when called at `Infinity`, rejecting views whose `ArrayBuffer` has
 * been detached or shrunk out of bounds.
 */
const typedArrayAt = typedArrayProto.at;

function isLiveTypedArray(v: unknown): boolean {
  try {
    typedArrayAt.call(v, Infinity);
    return true;
  } catch {
    return false;
  }
}

/**
 * True when `v` is really a byte array.
 *
 * `length` is not enough on its own: a 32-*character* string satisfies
 * `v.length === 32`, and so does a 32-element `Array<number>` or `Int8Array`.
 * Anything that then reads the value byte by byte gets a number that is not the
 * key, hash or scalar the caller meant — a wrong answer rather than a failure.
 *
 * Tag-based rather than `instanceof`, for the same reason {@link DcrError} is
 * branded with a registry symbol: `instanceof Uint8Array` is false for a typed
 * array from another realm (a `vm` context, an iframe, a worker boundary). The
 * tag is `"Uint8Array"` in every realm, and for a Node `Buffer`, which is a
 * `Uint8Array` subclass and must keep working.
 *
 * The tag is read through the typed-array getter itself, not through
 * `Object.prototype.toString`. `toString` consults `Symbol.toStringTag` as an
 * ordinary property, so `{ [Symbol.toStringTag]: "Uint8Array", length: 32 }`, or
 * an `Int8Array` given that own property, passed: the first then reached
 * `Uint8Array.prototype.set`, which copies an array-like element by element —
 * the coercion this check exists to stop — and anything that reached `@noble`
 * escaped as its bare `TypeError`. The getter answers from the value's internal
 * slot, which an ordinary property cannot shadow, and gives `undefined` for
 * anything that is not a typed array, including a `Proxy` around one.
 *
 * The tag getter does not check the backing buffer, so a `Uint8Array` whose
 * `ArrayBuffer` has been transferred (`structuredClone` / `postMessage`) or
 * shrunk past the view (`ResizableArrayBuffer.prototype.resize`) still reports
 * `"Uint8Array"` while reading zero length on loop-only callers and throwing a
 * bare `TypeError` on `DataView` or `.subarray()`. `ValidateTypedArray` via
 * `typedArrayAt` refuses both. Own or prototype-inherited properties shadowing
 * `buffer`, `byteOffset`, `byteLength` or `length` are also refused so a
 * tampered instance cannot lie about its view bounds.
 */
export function isBytes(v: unknown): v is Uint8Array {
  return (
    typedArrayTag.call(v) === "Uint8Array" &&
    isLiveTypedArray(v) &&
    !hasShadowedTypedArrayProps(v)
  );
}

/**
 * What a type name looks like: a letter, then at most 31 more letters or digits,
 * each allowed one space, dot or hyphen in front of it. Wide enough for every
 * built-in tag — `Array Iterator`, `Intl.Collator`, `Async-from-Sync Iterator` —
 * and too narrow for a control character or a second line.
 */
const TYPE_NAME = /^[A-Za-z](?:[ .-]?[A-Za-z0-9]){0,31}$/;

/**
 * Name a rejected argument in an error message, without interpolating its value.
 *
 * Lives here rather than in `keys.ts` because every foreign boundary in the
 * library needs it, `isBytes` is its usual companion, and `bytes.ts` is the one
 * module low enough in the import graph for all of them to reach.
 */
export function typeName(v: unknown): string {
  const taTag = typedArrayTag.call(v);
  if (taTag !== undefined && !isLiveTypedArray(v)) {
    return `detached ${taTag.toLowerCase()}`;
  }
  // `Object.prototype.toString` builds its answer from the value's own
  // `Symbol.toStringTag` — a data property, an inherited one or an accessor —
  // so on its own this let an object write the message after all: newlines, an
  // ESC, any amount of text, or whatever a throwing getter threw in place of
  // the `DcrError` being built. The tag is still what tells a `Map` from an
  // `ArrayBuffer`, so it is read, but only believed when it has the shape of a
  // type name; anything else is an object and is called one.
  let tag: string;
  try {
    tag = Object.prototype.toString.call(v).slice(8, -1);
  } catch {
    return "object";
  }
  return TYPE_NAME.test(tag) ? tag.toLowerCase() : "object";
}

/** Longest run of a caller's own text repeated back in an error message. */
const MAX_SHOWN_LENGTH = 32;

/**
 * Render a rejected argument for an error message without letting the argument
 * decide what the message says.
 *
 * Plain `${v}` has two problems on a validation path, and both only show up for
 * the values that fail. It calls the argument's own `toString`, so an object can
 * write anything it likes into the message — newlines that split a log line in
 * two, an ESC that starts a terminal escape sequence, a megabyte of text. And
 * a string argument is echoed verbatim, so a pasted address carrying a control
 * character carries it straight through. Neither is a break in this library,
 * which logs nothing, but the message is the one thing here that routinely ends
 * up in someone else's log file or UI.
 *
 * So: numbers and the other primitives render as themselves, strings are quoted
 * with control characters escaped and long ones clipped, and anything else is
 * named by type rather than asked what it would like to say.
 */
export function shown(v: unknown): string {
  if (typeof v === "string") {
    let cut = MAX_SHOWN_LENGTH;
    if (v.length > cut) {
      const hi = v.charCodeAt(cut - 1);
      const lo = v.charCodeAt(cut);
      if (hi >= 0xd800 && hi <= 0xdbff && lo >= 0xdc00 && lo <= 0xdfff) cut--;
    }
    const head = v.length > cut ? v.slice(0, cut) : v;
    let out = "";
    for (const ch of head) {
      const c = ch.codePointAt(0)!;
      // Every control, not only the ASCII ones, plus unpaired UTF-16 surrogates.
      // U+007F to U+009F is DEL and the C1 set, where U+009B is a one-character
      // CSI and U+0085 a next-line; U+2028 and U+2029 end a line wherever
      // Unicode line breaks are honoured; U+D800 to U+DFFF keeps messages
      // well-formed UTF-16 when a lone surrogate is rejected.
      const control =
        c < 0x20 ||
        (c >= 0x7f && c <= 0x9f) ||
        (c >= 0xd800 && c <= 0xdfff) ||
        c === 0x2028 ||
        c === 0x2029;
      out += control ? `\\u${c.toString(16).padStart(4, "0")}` : ch;
    }
    const clipped = v.length > cut ? `… (${v.length} characters)` : "";
    return `"${out}"${clipped}`;
  }
  if (typeof v === "bigint") {
    const s = String(v);
    return s.length > MAX_SHOWN_LENGTH
      ? `${s.slice(0, MAX_SHOWN_LENGTH)}… (${s.length} characters)`
      : s;
  }
  // Numbers keep rendering exactly as they did, so no message with a length or
  // an index in it moves.
  if (
    typeof v === "number" ||
    typeof v === "boolean" ||
    v === null ||
    v === undefined
  ) {
    return String(v);
  }
  return typeName(v);
}

/** Reject a value that would be silently truncated by a fixed-width write. */
function checkUint(v: number, bits: number, who: string): void {
  // Without this, `v & 0xff` quietly turns NaN into 0, -1 into 255 and 2**32
  // into 0 — writing a wire field the caller never asked for.
  if (!Number.isInteger(v) || v < 0 || v > (bits === 32 ? 0xffffffff : (1 << bits) - 1)) {
    throw err(
      Number.isInteger(v) ? "out-of-range" : "not-an-integer",
      `Writer.${who}`,
      `expected an integer in 0..2^${bits}-1, got ${shown(v)}`,
    );
  }
}

let readWriterView!: (w: Writer) => Uint8Array;

/** Growable little-endian byte writer. */
export class Writer {
  private buf = new Uint8Array(256);
  private view = new DataView(this.buf.buffer);
  private len = 0;

  static {
    readWriterView = (w) => w.buf.subarray(0, w.len);
  }

  private ensure(extra: number): void {
    if (this.len + extra <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < this.len + extra) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
    this.view = new DataView(next.buffer);
  }

  u8(v: number): this {
    checkUint(v, 8, "u8");
    this.ensure(1);
    this.buf[this.len++] = v;
    return this;
  }

  u16(v: number): this {
    checkUint(v, 16, "u16");
    this.ensure(2);
    this.view.setUint16(this.len, v, true);
    this.len += 2;
    return this;
  }

  u32(v: number): this {
    checkUint(v, 32, "u32");
    this.ensure(4);
    this.view.setUint32(this.len, v, true);
    this.len += 4;
    return this;
  }

  // The 64-bit paths go through DataView rather than eight BigInt shift/mask
  // steps. Every input amount and output value in a transaction crosses one of
  // these, and the loop version measured ~33x slower on the primitive.
  u64(v: bigint): this {
    // The range test below is a BigInt comparison, which coerces its other
    // operand instead of rejecting it, so a string or a boolean passes it and
    // `setBigUint64` then writes whatever `ToBigInt` made of it. `typeof` is a
    // tag read, so this costs nothing measurable on the amount path above.
    if (typeof v !== "bigint") throw err("invalid-argument", "Writer.u64", `value must be a bigint, got ${typeName(v)}`);
    if (v < 0n || v > 0xffffffffffffffffn) throw err("out-of-range", "Writer.u64", "value must fit in an unsigned 64-bit integer");
    this.ensure(8);
    this.view.setBigUint64(this.len, v, true);
    this.len += 8;
    return this;
  }

  /** Signed 64-bit little-endian (two's complement). Used for atom amounts. */
  i64(v: bigint): this {
    // See `u64`: the bounds test coerces rather than rejects.
    if (typeof v !== "bigint") throw err("invalid-argument", "Writer.i64", `value must be a bigint, got ${typeName(v)}`);
    if (v < -(1n << 63n) || v >= 1n << 63n) throw err("out-of-range", "Writer.i64", "value must fit in a signed 64-bit integer");
    this.ensure(8);
    this.view.setBigInt64(this.len, v, true);
    this.len += 8;
    return this;
  }

  private writeBytesUnchecked(b: Uint8Array, len: number): this {
    this.ensure(len);
    this.buf.set(
      new Uint8Array(typedArrayBuffer.call(b), typedArrayByteOffset.call(b), len),
      this.len,
    );
    this.len += len;
    return this;
  }

  bytes(b: Uint8Array): this {
    // `set` coerces element by element, so an array-like of the right length
    // writes zeros — changing a txid or a sighash with nothing raised anywhere.
    if (!isBytes(b)) throw err("invalid-argument", "Writer.bytes", `value must be a Uint8Array, got ${typeName(b)}`);
    return this.writeBytesUnchecked(b, typedArrayByteLength.call(b));
  }

  /** Compact-size varint. */
  varInt(v: number | bigint): this {
    // The number path deliberately repeats the ladder below rather than
    // converting into it. `BigInt(v)` is a heap allocation on every call — V8
    // has no immediate representation for BigInt — and every length prefix on
    // the serialize path comes through here: a prefix costs two plus one per
    // output script, and a witness serialization one plus one per input.
    //
    // When this was measured, the witness half of the signature hash also
    // wrote one per input on *every* call, so signing N inputs walked it
    // N(N+1) times: 34 ns -> 10 ns per call at N=250, 43 ns -> 23 ns at
    // N=1000 (2-3.5x) against the previous implementation. That caller has
    // since moved to its own fixed-buffer encoder, `writeVarInt` in
    // sighash.ts, which has to encode exactly as this does. End to end the
    // gain was always far smaller — ECDSA dominates signing, as README.md's
    // end-to-end batching figures show — but it was the last unmeasured
    // allocation left on the serialize path after fae12d0.
    if (typeof v === "number") {
      // Checked before any conversion, not after: `BigInt(1.5)`, `BigInt(NaN)`
      // and `BigInt(Infinity)` throw a bare `RangeError` from the engine, which
      // would escape the typed-error contract every other path in this class
      // honours.
      if (!Number.isInteger(v)) {
        throw err("not-an-integer", "Writer.varInt", `expected an integer, got ${v}`);
      }
      if (v < 0) throw err("out-of-range", "Writer.varInt", "value must not be negative");
      if (v < 0xfd) return this.u8(v);
      if (v <= 0xffff) return this.u8(0xfd).u16(v);
      if (v <= 0xffffffff) return this.u8(0xfe).u32(v);
      // Past 2^32 it is a u64 field. Check the u64 ceiling before writing the
      // 0xff tag byte so an out-of-range value never leaves a dangling byte in
      // the buffer, while preserving Writer.u64 as the reported operation.
      const big = BigInt(v);
      if (big > 0xffffffffffffffffn) {
        throw err("out-of-range", "Writer.u64", "value must fit in an unsigned 64-bit integer");
      }
      return this.u8(0xff).u64(big);
    }
    // Anything that is not a number and not a bigint is rejected here rather
    // than fed to the ladder below. Letting it through would not merely change
    // which error surfaced: relational comparison coerces by its own rules, so
    // `null < 0n` is false and `null < 0xfdn` is true, and `varInt(null)` would
    // quietly write a `0x00` length prefix instead of failing.
    if (typeof v !== "bigint") {
      throw err("not-an-integer", "Writer.varInt", `expected an integer, got ${typeName(v)}`);
    }
    const n: bigint = v;
    if (n < 0n) throw err("out-of-range", "Writer.varInt", "value must not be negative");
    if (n < 0xfdn) return this.u8(Number(n));
    if (n <= 0xffffn) return this.u8(0xfd).u16(Number(n));
    if (n <= 0xffffffffn) return this.u8(0xfe).u32(Number(n));
    if (n > 0xffffffffffffffffn) {
      throw err("out-of-range", "Writer.u64", "value must fit in an unsigned 64-bit integer");
    }
    return this.u8(0xff).u64(n);
  }

  /** A varint length prefix followed by the bytes themselves. */
  varBytes(b: Uint8Array): this {
    if (!isBytes(b)) {
      throw err("invalid-argument", "Writer.varBytes", `value must be a Uint8Array, got ${typeName(b)}`);
    }
    const len = typedArrayByteLength.call(b);
    return this.varInt(len).writeBytesUnchecked(b, len);
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

/**
 * Return a non-copying view over `w`'s written bytes for synchronous internal
 * consumers (such as one-shot hashing) that never retain or return the buffer.
 *
 * @internal
 */
export function writerBytesView(w: Writer): Uint8Array {
  return readWriterView(w);
}

/** Little-endian byte reader. */
export class Reader {
  private off = 0;
  private readonly view: DataView;
  constructor(private readonly data: Uint8Array) {
    // Proven before anything is read off it. Without this a string or `null`
    // escaped as `DataView`'s bare TypeError, and an object carrying a real
    // `buffer` but no `length` built a view while `need` compared against
    // `undefined`, which is never exceeded — so reads ran unchecked and an
    // absent element came back as zero.
    if (!isBytes(data)) {
      throw err("invalid-argument", "Reader", `data must be a Uint8Array, got ${typeName(data)}`);
    }
    // Honour intrinsic byteOffset/byteLength so a subarray-backed input reads correctly.
    this.view = new DataView(
      typedArrayBuffer.call(data),
      typedArrayByteOffset.call(data),
      typedArrayByteLength.call(data),
    );
  }

  get offset(): number {
    return this.off;
  }

  get remaining(): number {
    return typedArrayByteLength.call(this.data) - this.off;
  }

  private need(n: number): void {
    const len = typedArrayByteLength.call(this.data);
    if (this.off + n > len) throw err("unexpected-end", "Reader", `wanted ${n} more byte(s), ${len - this.off} remain`);
  }

  u8(): number {
    this.need(1);
    return this.data[this.off++]!;
  }

  u16(): number {
    this.need(2);
    const v = this.data[this.off]! | (this.data[this.off + 1]! << 8);
    this.off += 2;
    return v >>> 0;
  }

  u32(): number {
    this.need(4);
    const v =
      (this.data[this.off]! |
        (this.data[this.off + 1]! << 8) |
        (this.data[this.off + 2]! << 16) |
        (this.data[this.off + 3]! << 24)) >>>
      0;
    this.off += 4;
    return v;
  }

  u64(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.off, true);
    this.off += 8;
    return v;
  }

  /** Signed 64-bit little-endian (two's complement). */
  i64(): bigint {
    this.need(8);
    const v = this.view.getBigInt64(this.off, true);
    this.off += 8;
    return v;
  }

  private readValidatedBytes(n: number): Uint8Array {
    this.need(n);
    const out = copyOfUnchecked(this.data, this.off, n);
    this.off += n;
    return out;
  }

  bytes(n: number): Uint8Array {
    // A negative or fractional length would slip past `need` (which only checks
    // the upper bound), read nothing, and then rewind the offset.
    if (!Number.isInteger(n) || n < 0) throw err(Number.isInteger(n) ? "out-of-range" : "not-an-integer", "Reader.bytes", `bad length ${shown(n)}`);
    return this.readValidatedBytes(n);
  }

  /**
   * Compact-size varint. Rejects non-canonical encodings (a value that could
   * have been encoded in fewer bytes), matching dcrd's `ErrNonCanonicalVarInt`.
   * Without this check two distinct byte strings could parse to the same
   * transaction while hashing to different ids.
   */
  varInt(): number {
    const first = this.u8();
    if (first < 0xfd) return first;
    if (first === 0xfd) {
      const v = this.u16();
      if (v < 0xfd) throw err("non-canonical-varint", "Reader.varInt", "value could have been encoded in fewer bytes");
      return v;
    }
    if (first === 0xfe) {
      const v = this.u32();
      if (v < 0x10000) throw err("non-canonical-varint", "Reader.varInt", "value could have been encoded in fewer bytes");
      return v;
    }
    const big = this.u64();
    if (big < 0x100000000n) throw err("non-canonical-varint", "Reader.varInt", "value could have been encoded in fewer bytes");
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw err("out-of-range", "Reader.varInt", "value exceeds Number.MAX_SAFE_INTEGER");
    return Number(big);
  }

  varBytes(): Uint8Array {
    return this.readValidatedBytes(this.varInt());
  }
}
