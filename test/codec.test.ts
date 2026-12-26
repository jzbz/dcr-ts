import { describe, expect, test } from "vitest";
import vm from "node:vm";
import { copyOf, isBytes, Reader, Writer } from "../src/bytes.js";
import { DcrError } from "../src/errors.js";
import { bytesToHex, hexToBytes, errorCode } from "./helpers.js";

/**
 * The `Writer`/`Reader` primitives had almost no direct coverage: the largest
 * thing the suite serialized was ~200 bytes, so the multi-byte varint forms and
 * the growth path never ran, and the fixed-width writers silently truncated
 * out-of-range input. The 64-bit paths now go through `DataView`, so their
 * boundary behaviour needs pinning independently of any transaction.
 */
describe("Writer fixed-width integers", () => {
  test("round-trip the full range at each width", () => {
    const w = new Writer();
    w.u8(0).u8(0xff).u16(0).u16(0xffff).u32(0).u32(0xffffffff);
    const r = new Reader(w.finish());
    expect([r.u8(), r.u8(), r.u16(), r.u16(), r.u32(), r.u32()]).toEqual([
      0, 0xff, 0, 0xffff, 0, 0xffffffff,
    ]);
  });

  test("little-endian byte order matches the wire format", () => {
    expect(bytesToHex(new Writer().u16(0x0201).finish())).toBe("0102");
    expect(bytesToHex(new Writer().u32(0x04030201).finish())).toBe("01020304");
    expect(bytesToHex(new Writer().u64(0x0807060504030201n).finish())).toBe("0102030405060708");
    expect(bytesToHex(new Writer().i64(-1n).finish())).toBe("ffffffffffffffff");
  });

  test("reject out-of-range values instead of truncating them", () => {
    // These used to be masked with `& 0xff` etc., quietly turning NaN into 0,
    // -1 into 255 and 2**32 into 0 — writing a field the caller never asked for.
    // The codes distinguish "outside the range" from "not a whole number", which
    // the old message-matching could not.
    const expected = (v: number) => (Number.isInteger(v) ? "out-of-range" : "not-an-integer");
    for (const bad of [-1, 256, 1.5, NaN, Infinity]) {
      expect(errorCode(() => new Writer().u8(bad)), `u8(${bad})`).toBe(expected(bad));
    }
    for (const bad of [-1, 0x10000, 1.5, NaN]) {
      expect(errorCode(() => new Writer().u16(bad)), `u16(${bad})`).toBe(expected(bad));
    }
    for (const bad of [-1, 0x100000000, 1.5, NaN]) {
      expect(errorCode(() => new Writer().u32(bad)), `u32(${bad})`).toBe(expected(bad));
    }
    expect(errorCode(() => new Writer().u64(-1n))).toBe("out-of-range");
    expect(errorCode(() => new Writer().u64(1n << 64n))).toBe("out-of-range");
    expect(errorCode(() => new Writer().i64(1n << 63n))).toBe("out-of-range");
    expect(errorCode(() => new Writer().i64(-(1n << 63n) - 1n))).toBe("out-of-range");
  });

  test("64-bit boundaries survive the round-trip", () => {
    const cases: bigint[] = [
      0n,
      1n,
      0x7fffffffffffffffn, // max i64
      -(1n << 63n), // min i64
      -1n,
      (1n << 32n) - 1n,
      1n << 32n,
      21_000_000_00000000n, // MaxAmount in atoms
      -21_000_000_00000000n,
    ];
    for (const v of cases) {
      const r = new Reader(new Writer().i64(v).finish());
      expect(r.i64(), `i64 ${v}`).toBe(v);
    }
    for (const v of [0n, 1n, (1n << 64n) - 1n, 1n << 63n]) {
      const r = new Reader(new Writer().u64(v).finish());
      expect(r.u64(), `u64 ${v}`).toBe(v);
    }
  });
});

describe("Writer varints and growth", () => {
  test("each varint discriminant boundary round-trips", () => {
    // Nothing in the suite reached past the 1-byte form before.
    const cases: Array<[number, string]> = [
      [0, "00"],
      [0xfc, "fc"],
      [0xfd, "fdfd00"],
      [0xffff, "fdffff"],
      [0x10000, "fe00000100"],
      [0xffffffff, "feffffffff"],
      [0x100000000, "ff0000000001000000"],
    ];
    for (const [v, hex] of cases) {
      expect(bytesToHex(new Writer().varInt(v).finish()), `varInt(${v})`).toBe(hex);
      expect(new Reader(hexToBytes(hex)).varInt(), `read ${hex}`).toBe(v);
    }
    expect(errorCode(() => new Writer().varInt(-1))).toBe("out-of-range");
    expect(errorCode(() => new Writer().varInt(-1n))).toBe("out-of-range");
    // A non-integer used to reach `BigInt()` and throw a bare RangeError, which
    // `errorCode` rejects outright — so this cannot pass on the old code.
    for (const v of [1.5, -0.5, 1e-3, NaN, Infinity, -Infinity]) {
      expect(errorCode(() => new Writer().varInt(v)), `varInt(${v})`).toBe("not-an-integer");
    }
    expect(bytesToHex(new Writer().varInt(-0).finish())).toBe("00");
    // The `Number.isInteger` guard only sees numbers, so everything else went
    // on to `BigInt()` and threw whatever the engine chose — a bare TypeError
    // for null, a bare RangeError for an object coercing to NaN. `errorCode`
    // rejects a non-DcrError outright, so none of these can pass on the old code.
    const notNumeric: unknown[] = [
      null,
      undefined,
      true,
      "1",
      "",
      [],
      [1],
      {},
      { valueOf: () => 1 },
      { valueOf: () => NaN },
      { valueOf: () => Infinity },
      new Uint8Array(1),
      Symbol("1"),
    ];
    for (const v of notNumeric) {
      expect(errorCode(() => new Writer().varInt(v as number)), `varInt(${String(v)})`).toBe(
        "not-an-integer",
      );
    }
    // The value itself is never echoed — only its type — so a hostile `toString`
    // cannot write into the message.
    const hostile = { toString: () => "[31mINJECT" };
    let msg = "";
    try {
      new Writer().varInt(hostile as unknown as number);
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toBe("Writer.varInt: expected an integer, got object");
  });

  test("the number and bigint paths agree at every boundary", () => {
    // varInt takes a number fast path that avoids allocating a BigInt per call.
    // It is a second copy of the threshold ladder, so the two have to be held
    // against each other: same bytes, same error code, same `who`, at every
    // discriminant and on both sides of it.
    const boundaries = [
      0, 1, 0xfc, 0xfd, 0xfe, 0xff, 0xfffe, 0xffff, 0x10000, 0xfffffffe, 0xffffffff, 0x100000000,
      0x1fffffffffffff, // 2^53 - 1, the last safe integer
      2 ** 53, // and past it, where a number can no longer name every integer
    ];
    for (const v of boundaries) {
      const asNumber = new Writer().varInt(v).finish();
      const asBigInt = new Writer().varInt(BigInt(v)).finish();
      expect(bytesToHex(asNumber), `varInt(${v}) vs varInt(${v}n)`).toBe(bytesToHex(asBigInt));
    }
    // Rejections have to match too, including which function reports them: a
    // number above 2^64 is out of range for the *u64 field*, not for varInt, and
    // saying otherwise would move the error to the wrong operation.
    const tooBig = 2 ** 64;
    for (const [label, v] of [
      ["number", tooBig],
      ["bigint", BigInt(tooBig)],
    ] as const) {
      const w = new Writer().u8(0xaa);
      let e: unknown;
      try {
        w.varInt(v);
      } catch (caught) {
        e = caught;
      }
      expect((e as DcrError).code, `${label} too big`).toBe("out-of-range");
      expect((e as DcrError).message, `${label} too big`).toMatch(/^Writer\.u64: /);
      // Rejecting before writing 0xff leaves the writer uncorrupted.
      expect(bytesToHex(w.finish()), `${label} left writer untouched`).toBe("aa");
    }
    for (const [n, b] of [
      [-1, -1n],
      [-0xffffffff, -0xffffffffn],
    ] as const) {
      expect(errorCode(() => new Writer().varInt(n))).toBe(errorCode(() => new Writer().varInt(b)));
    }
    // -0 is a number the bigint path cannot express; it must still write 0x00.
    expect(bytesToHex(new Writer().varInt(-0).finish())).toBe("00");

    // And the whole thing round-trips through the reader, which is what any of
    // it is for.
    for (const v of boundaries.filter((x) => x <= Number.MAX_SAFE_INTEGER)) {
      expect(new Reader(new Writer().varInt(v).finish()).varInt(), `read back ${v}`).toBe(v);
    }
  });

  test("grows past the initial buffer with the contents intact", () => {
    // The writer starts at 256 bytes and doubles; the growth path was never
    // executed, so check the payload rather than just the length.
    for (const n of [255, 256, 257, 1024, 100_000]) {
      const payload = new Uint8Array(n);
      for (let i = 0; i < n; i++) payload[i] = (i * 31 + 7) & 0xff;
      const out = new Writer().u32(0xdeadbeef).bytes(payload).u16(0xabcd).finish();
      expect(out.length, `n=${n}`).toBe(4 + n + 2);
      const r = new Reader(out);
      expect(r.u32()).toBe(0xdeadbeef);
      expect(bytesToHex(r.bytes(n)), `payload n=${n}`).toBe(bytesToHex(payload));
      expect(r.u16()).toBe(0xabcd);
      expect(r.remaining).toBe(0);
    }
  });

  test("varBytes round-trips across the varint boundary", () => {
    for (const n of [0, 1, 252, 253, 300]) {
      const payload = new Uint8Array(n).fill(0x5a);
      const r = new Reader(new Writer().varBytes(payload).finish());
      expect(bytesToHex(r.varBytes()), `n=${n}`).toBe(bytesToHex(payload));
    }
  });

  test("varBytes rejects non-Uint8Array inputs without mutating the writer", () => {
    // Reading b.length before isBytes(b) threw a bare TypeError on null/undefined
    // and wrote a dangling varint length prefix into the buffer before bytes()
    // rejected a string or array-like.
    for (const [name, bad] of [
      ["null", null],
      ["undefined", undefined],
      ["number", 123],
      ["string", "abcd"],
      ["array", [1, 2, 3, 4]],
      ["array-like", { length: 4 }],
    ] as const) {
      const w = new Writer().u8(0xaa);
      expect(errorCode(() => w.varBytes(bad as unknown as Uint8Array)), name).toBe(
        "invalid-argument",
      );
      expect(bytesToHex(w.finish()), `${name} left writer untouched`).toBe("aa");
    }
  });

  test("finish() is a snapshot, not a live view", () => {
    // Lengths alone cannot tell: a `subarray` view has the length it was cut
    // with. What a view would share is the bytes, so write through each result
    // and check that neither the writer nor the other result saw it.
    const w = new Writer().u32(1);
    const first = w.finish();
    first[0] = 0xff;
    w.u32(2);
    const second = w.finish();
    expect(bytesToHex(second), "the writer kept its own bytes").toBe("0100000002000000");
    second[4] = 0xee;
    expect(bytesToHex(first), "an earlier result is not a view either").toBe("ff000000");
    expect(bytesToHex(w.finish())).toBe("0100000002000000");
  });
});

describe("Reader bounds", () => {
  test("reading past the end throws rather than returning zeros", () => {
    for (const [hex, fn] of [
      ["", (r: Reader) => r.u8()],
      ["00", (r: Reader) => r.u16()],
      ["000000", (r: Reader) => r.u32()],
      ["00000000000000", (r: Reader) => r.u64()],
      ["00000000000000", (r: Reader) => r.i64()],
      ["02aa", (r: Reader) => r.varBytes()],
    ] as const) {
      expect(errorCode(() => fn(new Reader(hexToBytes(hex)))), hex).toBe("unexpected-end");
    }
  });

  test("offset and remaining track consumption", () => {
    const r = new Reader(hexToBytes("0102030405060708"));
    expect([r.offset, r.remaining]).toEqual([0, 8]);
    r.u32();
    expect([r.offset, r.remaining]).toEqual([4, 4]);
    r.bytes(4);
    expect([r.offset, r.remaining]).toEqual([8, 0]);
  });

  test("reads correctly from a subarray-backed input", () => {
    // The DataView must honour byteOffset, or a view into a larger buffer reads
    // from the wrong place.
    const backing = hexToBytes("ffffffff" + "0102030405060708" + "ffffffff");
    const view = backing.subarray(4, 12);
    expect(view.byteOffset).toBe(4);
    expect(new Reader(view).u64()).toBe(0x0807060504030201n);
    expect(new Reader(view).i64()).toBe(0x0807060504030201n);
  });

  test("rejects prototype-shadowed TypedArray view properties while keeping Buffer, subclasses, and cross-realm Uint8Array", () => {
    for (const prop of ["buffer", "byteOffset", "byteLength", "length"] as const) {
      const inherited = new Uint8Array([1, 2, 3]);
      const proto = Object.create(Uint8Array.prototype) as Record<string, unknown>;
      Object.defineProperty(proto, prop, {
        get: () => (prop === "buffer" ? new ArrayBuffer(0) : 0),
      });
      Object.setPrototypeOf(inherited, proto);
      expect(isBytes(inherited), `proto-shadowed ${prop}`).toBe(false);
      expect(errorCode(() => new Writer().varBytes(inherited)), `varBytes ${prop}`).toBe("invalid-argument");
      expect(errorCode(() => new Reader(inherited)), `Reader ${prop}`).toBe("invalid-argument");
      expect(errorCode(() => copyOf(inherited, 0, 1)), `copyOf ${prop}`).toBe("invalid-argument");
    }

    // Null-prototype and spoofed-TypedArray-prototype objects are also rejected.
    const nullProto = new Uint8Array([1, 2, 3]);
    Object.setPrototypeOf(nullProto, Object.assign(Object.create(null), { length: 0 }));
    expect(isBytes(nullProto), "null-proto shadow").toBe(false);

    const spoofed = new Uint8Array([1, 2, 3]);
    Object.setPrototypeOf(spoofed, {
      get buffer() { return new ArrayBuffer(0); },
      get byteOffset() { return 0; },
      get byteLength() { return 0; },
      get length() { return 0; },
      get [Symbol.toStringTag]() { return "Uint8Array"; },
    });
    expect(isBytes(spoofed), "spoofed TypedArray proto").toBe(false);

    // Legitimate Buffer, clean subclass, and cross-realm Uint8Array remain accepted.
    class CleanBytes extends Uint8Array {}
    const sub = new CleanBytes([1, 2, 3]);
    const crossRealm = vm.runInNewContext("new Uint8Array([1, 2, 3])") as Uint8Array;
    for (const [name, v] of [
      ["Buffer", Buffer.from([1, 2, 3])],
      ["clean subclass", sub],
      ["cross-realm Uint8Array", crossRealm],
    ] as const) {
      expect(isBytes(v), name).toBe(true);
      expect(bytesToHex(new Writer().varBytes(v).finish()), `varBytes ${name}`).toBe("03010203");
      expect(new Reader(v).remaining, `Reader ${name}`).toBe(3);
    }
  });
});
