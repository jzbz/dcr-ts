import { describe, expect, test } from "vitest";
import {
  MAX_SEQUENCE,
  NULL_BLOCK_HEIGHT,
  NULL_BLOCK_INDEX,
  NULL_VALUE_IN,
  outPointFromTxid,
  packVersion,
  Transaction,
  TxTree,
} from "../src/tx.js";
import { Reader, Writer } from "../src/bytes.js";
import { blake256 } from "../src/hash.js";
import {
  calcSignatureHash,
  sigHashPrefixAll,
  SigHashType,
  varIntLen,
  writeVarInt,
} from "../src/sighash.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  compactSignatureToDer,
  rawTxInSignature,
  signatureScript,
  signatureScriptFromCompact,
  signHash,
  signP2PKHInput,
  signP2PKHInputs,
  verifyHash,
} from "../src/sign.js";
import { payToPubKeyHashScript } from "../src/script.js";
import { CURVE_ORDER, publicKeyFromPrivate } from "../src/keys.js";
import { bytesToHex, hexToBytes, nonEmpty, vectors, errorCode } from "./helpers.js";

// Rebuild the exact transaction the dcrd generator serialized, so every byte
// (serialization, txid, sighash, signature script) can be compared directly.
function buildFixtureTx(): { tx: Transaction; subScript: Uint8Array } {
  const pkh = hexToBytes(vectors.keys.pubkeyHash160);
  const outScript = payToPubKeyHashScript(pkh);
  const tx = new Transaction();
  tx.version = 1;
  // Prevout hash in internal byte order (dcrd NewHashFromStr reverses the display string).
  const prevHashDisplay = "c672c1c5d15e58b9a5f1b6e2d3f4e5c6b7a8091011121314151617181920212a";
  const prevHash = hexToBytes(prevHashDisplay).reverse();
  tx.addInput(
    { hash: prevHash, index: 0, tree: TxTree.Regular },
    { sequence: 0xffffffff, valueIn: 100000000n, blockHeight: 123456, blockIndex: 2 },
  );
  tx.addOutput(60000000n, outScript, 0);
  tx.addOutput(39990000n, outScript, 0);
  tx.lockTime = 0;
  tx.expiry = 0;
  return { tx, subScript: outScript };
}

describe("transaction wire format", () => {
  const { tx } = buildFixtureTx();

  test("full, prefix and witness serialization match dcrd", () => {
    expect(bytesToHex(tx.serialize())).toBe(vectors.tx.serialized);
    expect(bytesToHex(tx.serializePrefix())).toBe(vectors.tx.prefixSer);
    expect(bytesToHex(tx.serializeWitness())).toBe(vectors.tx.witnessSer);
  });

  test("txid, witness txid and full txid match dcrd", () => {
    expect(tx.txid()).toBe(vectors.tx.txid);
    expect(tx.witnessTxid()).toBe(vectors.tx.txidWitness);
    expect(tx.fullTxid()).toBe(vectors.tx.txidFull);
  });

  // The null witness sentinels are only observable in a transaction that does
  // not set blockHeight/blockIndex explicitly, and every other vector does — so
  // a wrong default sat unnoticed. This one comes from wire.NewTxIn.
  test("addInput defaults match dcrd's wire.NewTxIn sentinels", () => {
    const g = vectors.txNullWitness;
    // dcrd's asymmetry: null height is 0, null index is 0xffffffff.
    expect(String(NULL_VALUE_IN)).toBe(g.nullValueIn);
    expect(String(NULL_BLOCK_HEIGHT)).toBe(g.nullBlockHeight);
    expect(String(NULL_BLOCK_INDEX)).toBe(g.nullBlockIndex);
    expect(String(MAX_SEQUENCE)).toBe(g.maxSequence);
    expect(NULL_BLOCK_HEIGHT).not.toBe(NULL_BLOCK_INDEX);

    const t = new Transaction();
    t.version = 1;
    const prevHash = hexToBytes(
      "c672c1c5d15e58b9a5f1b6e2d3f4e5c6b7a8091011121314151617181920212a",
    ).reverse();
    t.addInput({ hash: prevHash, index: 0, tree: TxTree.Regular }); // no witness opts at all
    t.addOutput(50000000n, payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160)), 0);

    expect(t.inputs[0]!.valueIn).toBe(NULL_VALUE_IN);
    expect(t.inputs[0]!.blockHeight).toBe(NULL_BLOCK_HEIGHT);
    expect(t.inputs[0]!.blockIndex).toBe(NULL_BLOCK_INDEX);
    expect(bytesToHex(t.serialize()), "full").toBe(g.serialized);
    expect(bytesToHex(t.serializePrefix()), "prefix").toBe(g.prefixSer);
    expect(bytesToHex(t.serializeWitness()), "witness").toBe(g.witnessSer);
    expect(t.txid(), "txid").toBe(g.txid);
    expect(t.witnessTxid(), "witness txid").toBe(g.txidWitness);
    expect(t.fullTxid(), "full txid").toBe(g.txidFull);
  });

  // 300 outputs: past the 0xfd varint discriminant and well past the writer's
  // initial 256-byte buffer, neither of which any other vector reaches.
  test("a 300-output transaction matches dcrd (multi-byte varint, writer growth)", () => {
    const g = vectors.txBig;
    const outScript = payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160));
    const t = new Transaction();
    t.version = 1;
    const prevHash = hexToBytes(
      "c672c1c5d15e58b9a5f1b6e2d3f4e5c6b7a8091011121314151617181920212a",
    ).reverse();
    t.addInput(
      { hash: prevHash, index: 1, tree: TxTree.Regular },
      { sequence: MAX_SEQUENCE, valueIn: 1000000000n, blockHeight: 7, blockIndex: 8 },
    );
    for (let i = 0; i < g.numOutputs; i++) t.addOutput(BigInt(1000 + i), outScript, i % 3);

    expect(t.outputs.length).toBe(300);
    expect(bytesToHex(t.serialize()), "full").toBe(g.serialized);
    expect(bytesToHex(t.serializePrefix()), "prefix").toBe(g.prefixSer);
    expect(t.txid(), "txid").toBe(g.txid);
    expect(t.witnessTxid(), "witness txid").toBe(g.txidWitness);
    expect(t.fullTxid(), "full txid").toBe(g.txidFull);
    // Round-trips, so the multi-byte varint is read back the same way.
    expect(bytesToHex(Transaction.fromBytes(hexToBytes(g.serialized)).serialize())).toBe(
      g.serialized,
    );
  });

  test("rejects non-canonical varints (dcrd ErrNonCanonicalVarInt)", () => {
    // Direct Reader checks at each discriminant boundary.
    expect(new Reader(hexToBytes("fc")).varInt()).toBe(0xfc);
    expect(new Reader(hexToBytes("fdfd00")).varInt()).toBe(0xfd);
    expect(errorCode(() => new Reader(hexToBytes("fd0100")).varInt())).toBe("non-canonical-varint");
    expect(new Reader(hexToBytes("fe00000100")).varInt()).toBe(0x10000);
    expect(errorCode(() => new Reader(hexToBytes("feffff0000")).varInt())).toBe("non-canonical-varint");
    expect(new Reader(hexToBytes("ff0000000001000000")).varInt()).toBe(0x100000000);
    expect(errorCode(() => new Reader(hexToBytes("ffffffffff00000000")).varInt())).toBe("non-canonical-varint");

    // A transaction whose input count is re-encoded non-canonically must not
    // parse: it would hash to a different txid than its own bytes.
    const canonical = vectors.tx.serialized;
    const mutated = canonical.slice(0, 8) + "fd0100" + canonical.slice(10);
    expect(errorCode(() => Transaction.fromBytes(hexToBytes(mutated)))).toBe("non-canonical-varint");
  });

  test("outPointFromTxid validates its input", () => {
    expect(errorCode(() => outPointFromTxid("zz".repeat(32), 0))).toBe("invalid-argument");
    expect(errorCode(() => outPointFromTxid("ab", 0))).toBe("invalid-argument");
    // Non-strings must not be coerced by RegExp.prototype.test (Symbol throws
    // bare TypeError; an object with a 64-hex toString() passes .test() and
    // then throws bare TypeError on .slice()).
    expect(errorCode(() => outPointFromTxid(Symbol("x") as unknown as string, 0))).toBe(
      "invalid-argument",
    );
    expect(
      errorCode(() => outPointFromTxid({ toString: () => "aa".repeat(32) } as unknown as string, 0)),
    ).toBe("invalid-argument");
    const op = outPointFromTxid("00".repeat(31) + "ff", 3);
    // Display order is reversed into internal order.
    expect(op.hash[0]).toBe(0xff);
    expect(op.hash[31]).toBe(0x00);
    expect(op.index).toBe(3);
  });

  test("round-trips through fromBytes", () => {
    const parsed = Transaction.fromBytes(hexToBytes(vectors.tx.serialized));
    expect(bytesToHex(parsed.serialize())).toBe(vectors.tx.serialized);
    expect(parsed.txid()).toBe(vectors.tx.txid);
    expect(parsed.inputs.length).toBe(1);
    expect(parsed.outputs.length).toBe(2);
    expect(parsed.inputs[0]!.valueIn).toBe(100000000n);
    expect(parsed.inputs[0]!.blockHeight).toBe(123456);
    expect(parsed.outputs[0]!.value).toBe(60000000n);
  });

  test("fromBytes rejects a structurally wrong serialization", () => {
    // Each of these three guards could be deleted with the whole suite still
    // green: the round-trip above only ever feeds fromBytes a well-formed
    // transaction, so nothing exercised the rejection side at all.
    const good = vectors.tx.serialized;

    // 1. Only the full serialization can be parsed. The type lives in the high
    // half of the version word, so a prefix-only or witness-only blob announces
    // itself there — and parsing one as if it were full would read the wrong
    // fields off the wrong offsets rather than fail cleanly.
    for (const [name, serType] of [
      ["NoWitness", 1],
      ["OnlyWitness", 2],
      ["undefined type 3", 3],
    ] as const) {
      const word = ((serType << 16) | 1) >>> 0;
      const swapped =
        [...new Uint8Array(4).map((_, i) => (word >>> (8 * i)) & 0xff)]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("") + good.slice(8);
      expect(errorCode(() => Transaction.fromBytes(hexToBytes(swapped))), name).toBe(
        "invalid-argument",
      );
    }
    // The full serialization is type 0, so the unmodified vector still parses —
    // otherwise the three cases above would pass for the wrong reason.
    expect(Transaction.fromBytes(hexToBytes(good)).inputs.length).toBe(1);

    // 2. The witness must declare the same input count as the prefix. dcrd
    // rejects the mismatch; without the check the shorter of the two wins and
    // the transaction silently parses with inputs whose witness data belongs to
    // a different input — or with a phantom input carrying prefix defaults.
    const parsed = Transaction.fromBytes(hexToBytes(good));
    const witCountOffset = parsed.serializePrefix().length;
    expect(hexToBytes(good)[witCountOffset]).toBe(1); // precondition: the count is where we think
    for (const wrong of [0, 2]) {
      const b = hexToBytes(good);
      b[witCountOffset] = wrong;
      expect(errorCode(() => Transaction.fromBytes(b)), `witness count ${wrong}`).toBe("bad-length");
    }

    // 3. Nothing may follow the transaction. Trailing bytes mean the caller's
    // buffer held something other than exactly this transaction, and accepting
    // it would hand back a Transaction whose re-serialization is not the input.
    for (const tail of ["00", "ffff", good.slice(0, 20)]) {
      expect(
        errorCode(() => Transaction.fromBytes(hexToBytes(good + tail))),
        `trailing ${tail.length / 2}B`,
      ).toBe("trailing-bytes");
    }
  });
});

// The multi-input/output transaction the generator built for exhaustive
// signature-hash coverage.
function buildFixtureTx2(): { tx: Transaction; subScript: Uint8Array } {
  const outScript = payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160));
  const tx = new Transaction();
  tx.version = 1;
  tx.addInput(
    { hash: hexToBytes("11".repeat(32)).reverse(), index: 7, tree: TxTree.Regular },
    { sequence: 0xfffffffe, valueIn: 500000000n, blockHeight: 200, blockIndex: 1 },
  );
  tx.addInput(
    { hash: hexToBytes("22".repeat(32)).reverse(), index: 1, tree: TxTree.Stake },
    { sequence: 0xffffffff, valueIn: 250000000n, blockHeight: 201, blockIndex: 4 },
  );
  tx.addOutput(100000000n, outScript, 0);
  tx.addOutput(200000000n, outScript, 0);
  tx.addOutput(449990000n, outScript, 0);
  tx.lockTime = 500000;
  tx.expiry = 600000;
  return { tx, subScript: outScript };
}

describe("signature hash", () => {
  test("SigHashAll matches dcrd CalcSignatureHash", () => {
    const { tx, subScript } = buildFixtureTx();
    const h = calcSignatureHash(subScript, SigHashType.All, tx, 0);
    expect(bytesToHex(h)).toBe(vectors.tx.sigHashAll);
    expect(bytesToHex(subScript)).toBe(vectors.tx.subScript);
  });

  test("multi-io tx serializes and matches dcrd for all hash-type variants", () => {
    const { tx, subScript } = buildFixtureTx2();
    expect(bytesToHex(tx.serialize())).toBe(vectors.tx2.serialized);
    expect(tx.txid()).toBe(vectors.tx2.txid);

    const ht: Record<string, number> = {
      all: SigHashType.All,
      none: SigHashType.None,
      single: SigHashType.Single,
      all_acp: SigHashType.All | SigHashType.AnyOneCanPay,
      none_acp: SigHashType.None | SigHashType.AnyOneCanPay,
      single_acp: SigHashType.Single | SigHashType.AnyOneCanPay,
    };
    for (const idx of [0, 1]) {
      const expected = vectors.tx2.sighashes[`in${idx}`]!;
      for (const [name, type] of Object.entries(ht)) {
        const h = calcSignatureHash(subScript, type, tx, idx);
        expect(bytesToHex(h), `in${idx} ${name}`).toBe(expected[name]!);
      }
    }
  });

  test("sighash compact-size encoder matches Writer.varInt across all wire widths", () => {
    const values = [
      0,
      1,
      0xfc,
      0xfd,
      0xffff,
      0x10000,
      0xffffffff,
      0x1_0000_0000,
      0x1_2345_6789_abcd,
      Number.MAX_SAFE_INTEGER,
    ];
    for (const n of values) {
      const expected = new Writer().varInt(n).finish();
      expect(varIntLen(n), `len(${n})`).toBe(expected.length);
      const buf = new Uint8Array(varIntLen(n));
      expect(writeVarInt(buf, 0, n), `written(${n})`).toBe(expected.length);
      expect(bytesToHex(buf), `bytes(${n})`).toBe(bytesToHex(expected));
    }
  });
});

// A 3-in/3-out transaction, so SigHashSingle can be taken at the LAST output
// index — tx2 has only 2 inputs and cannot reach idx 2 of 3 outputs.
function buildFixtureTx3(): { tx: Transaction; subScript: Uint8Array } {
  const outScript = payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160));
  const tx = new Transaction();
  tx.version = 1;
  for (let i = 0; i < 3; i++) {
    const display = (0xa0 + i).toString(16).padStart(64, "0");
    tx.addInput(
      { hash: hexToBytes(display).reverse(), index: i, tree: TxTree.Regular },
      {
        sequence: 0xfffffff0 + i,
        valueIn: BigInt(100000000 * (i + 1)),
        blockHeight: 300 + i,
        blockIndex: i,
      },
    );
    // Non-zero, as in vectorgen: see the test of the cleared output's version.
    tx.addOutput(BigInt(10000000 * (i + 1)), outScript, i + 1);
  }
  tx.lockTime = 12345;
  tx.expiry = 23456;
  return { tx, subScript: outScript };
}

describe("signature hash edge cases", () => {
  test("every hash type at every input index matches dcrd, including undefined ones", () => {
    // Covers SigHashSingle at the last output index (idx 2 of 3), and the hash
    // types dcrd's calcSignatureHash still defines even though its script engine
    // rejects them at verification: 0x00, 0x04, 0x05, 0x1f, 0x84, 0xff.
    const { tx, subScript } = buildFixtureTx3();
    expect(bytesToHex(tx.serialize())).toBe(vectors.tx3.serialized);
    expect(tx.txid()).toBe(vectors.tx3.txid);
    expect(bytesToHex(subScript)).toBe(vectors.tx3.subScript);
    // Under SigHashSingle the outputs before the signed index are committed to
    // as cleared stubs that keep their own version, which dcrd writes and a
    // port could easily zero. Only a non-zero version there tells the two
    // apart, so the vectors are worthless for it without one. Writing 0 for the
    // stub's version fails the SigHashSingle hashes at inputs 1 and 2 below.
    expect(tx.outputs.slice(0, 2).map((o) => o.version), "cleared outputs carry a version").toEqual([1, 2]);

    const byType = Object.entries(vectors.tx3.sighashes);
    expect(byType.length).toBe(12);
    for (const [htHex, perInput] of byType) {
      const ht = Number.parseInt(htHex, 16);
      for (const [inKey, expected] of Object.entries(perInput)) {
        const idx = Number.parseInt(inKey.slice(2), 10);
        expect(bytesToHex(calcSignatureHash(subScript, ht, tx, idx)), `${htHex} ${inKey}`).toBe(
          expected,
        );
      }
    }
  });

  test("SigHashSingle past the last output is refused", () => {
    const { tx, subScript } = buildFixtureTx3();
    // idx 2 is the last valid output, so it must work...
    expect(() => calcSignatureHash(subScript, SigHashType.Single, tx, 2)).not.toThrow();
    // ...and a 4th input with only 3 outputs must not.
    tx.addInput({ hash: new Uint8Array(32).fill(9), index: 0, tree: TxTree.Regular });
    expect(() => calcSignatureHash(subScript, SigHashType.Single, tx, 3)).toThrow(
      /no corresponding output/,
    );
  });

  test("an existing signature script on another input does not leak into the sighash", () => {
    // The witness hash commits to the subScript for the signed input and nil for
    // the rest, so signing input 1 after input 0 already carries a signature must
    // produce the same hash as signing it first. Nothing proved this before.
    const { tx, subScript } = buildFixtureTx3();
    const before = bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, 1));
    tx.inputs[0]!.signatureScript = hexToBytes("deadbeef".repeat(20));
    expect(bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, 1))).toBe(before);
  });

  test("calcSignatureHash and signing entry points reject non-Uint8Array subScript with invalid-argument", () => {
    const { tx } = buildFixtureTx();
    const priv = hexToBytes(vectors.keys.privHex);
    for (const [name, bad] of [
      ["string", "76a914"],
      ["null", null],
      ["undefined", undefined],
      ["array", [0x51]],
      ["Int8Array", new Int8Array([0x51])],
    ] as const) {
      const s = bad as unknown as Uint8Array;
      expect(errorCode(() => calcSignatureHash(s, SigHashType.All, tx, 0)), `sighash ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => rawTxInSignature(tx, 0, s, SigHashType.All, priv)), `rawSig ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => signatureScript(tx, 0, s, SigHashType.All, priv)), `sigScript ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => signP2PKHInput(tx, 0, s, priv)), `signP2PKHInput ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => signP2PKHInputs(tx, [{ idx: 0, subScript: s, privateKey: priv }])),
        `signP2PKHInputs ${name}`,
      ).toBe("invalid-argument");
    }
    // Malformed byte scripts still report malformed-script.
    expect(errorCode(() => calcSignatureHash(hexToBytes("4c"), SigHashType.All, tx, 0))).toBe(
      "malformed-script",
    );
  });

  test("calcSignatureHash and serialize reject a mutated non-32-byte or non-byte outpoint hash", () => {
    // Transaction.inputs is public and mutable, so calcSignatureHash must
    // enforce the same 32-byte Uint8Array rule as serialize() instead of hashing
    // arbitrary lengths into the sighash preimage.
    for (const n of [0, 20, 31, 33]) {
      const { tx, subScript } = buildFixtureTx();
      tx.inputs[0]!.previousOutPoint.hash = new Uint8Array(n);
      expect(errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0)), `sighash ${n}`).toBe(
        "bad-length",
      );
      expect(errorCode(() => tx.serialize()), `serialize ${n}`).toBe("bad-length");
    }
    for (const bad of [null, "a".repeat(32), new Array(32).fill(1)] as const) {
      const { tx, subScript } = buildFixtureTx();
      tx.inputs[0]!.previousOutPoint.hash = bad as unknown as Uint8Array;
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0)),
        `sighash ${String(bad).slice(0, 8)}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => tx.serialize()), `serialize ${String(bad).slice(0, 8)}`).toBe(
        "invalid-argument",
      );
    }
  });

  test("calcSignatureHash and the serializers reject an input or output entry that is not one", () => {
    // The same public arrays, one level up: an entry can be anything a caller
    // assigned, and so can the array. Reading a field off an entry that is not
    // an object, or off an outpoint that is not there, used to escape as the
    // engine's bare TypeError rather than a DcrError.
    const AnyOneCanPayAll = SigHashType.All | SigHashType.AnyOneCanPay;
    const badInputs = [undefined, null, 7, "input", {}, { previousOutPoint: null }, { previousOutPoint: 7 }];
    for (const bad of badInputs) {
      const { tx, subScript } = buildFixtureTx();
      tx.inputs[0] = bad as never;
      const what = `input ${JSON.stringify(bad)}`;
      expect(errorCode(() => tx.serialize()), `serialize, ${what}`).toBe("invalid-argument");
      expect(errorCode(() => tx.serializePrefix()), `serializePrefix, ${what}`).toBe("invalid-argument");
      expect(errorCode(() => tx.serializeWitness()), `serializeWitness, ${what}`).toBe("invalid-argument");
      expect(errorCode(() => tx.txid()), `txid, ${what}`).toBe("invalid-argument");
      expect(errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0)), `sighash, ${what}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => calcSignatureHash(subScript, AnyOneCanPayAll, tx, 0)), `sighash acp, ${what}`).toBe(
        "invalid-argument",
      );
    }
    for (const bad of [undefined, null, 7, "output"]) {
      const { tx, subScript } = buildFixtureTx();
      tx.outputs[0] = bad as never;
      const what = `output ${JSON.stringify(bad)}`;
      expect(errorCode(() => tx.serialize()), `serialize, ${what}`).toBe("invalid-argument");
      expect(errorCode(() => tx.txid()), `txid, ${what}`).toBe("invalid-argument");
      for (const hashType of [SigHashType.All, SigHashType.Single]) {
        expect(errorCode(() => calcSignatureHash(subScript, hashType, tx, 0)), `sighash ${hashType}, ${what}`).toBe(
          "invalid-argument",
        );
      }
    }
    // A hole is an entry too: `length` counts it and iteration reads undefined.
    {
      const { tx, subScript } = buildFixtureTx();
      tx.outputs.length = 3;
      expect(errorCode(() => tx.serialize()), "sparse outputs").toBe("invalid-argument");
      expect(errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0)), "sparse outputs").toBe(
        "invalid-argument",
      );
    }
    // And the arrays themselves, which the signature hash already checked and
    // the serializers did not.
    for (const bad of [undefined, null, "inputs", {}]) {
      for (const field of ["inputs", "outputs"] as const) {
        const { tx } = buildFixtureTx();
        tx[field] = bad as never;
        const what = `${field} = ${JSON.stringify(bad)}`;
        expect(errorCode(() => tx.serialize()), `serialize, ${what}`).toBe("invalid-argument");
        expect(errorCode(() => tx.txid()), `txid, ${what}`).toBe("invalid-argument");
        if (field === "inputs") {
          expect(errorCode(() => tx.serializeWitness()), `serializeWitness, ${what}`).toBe("invalid-argument");
        }
      }
    }
    // A well-formed transaction is untouched by any of it.
    const { tx } = buildFixtureTx();
    expect(bytesToHex(tx.serialize())).toBe(vectors.tx.serialized);
  });
});

describe("cached prefix hash (the O(N^2) -> O(N) signing path)", () => {
  // One output per input, so SigHashSingle is valid at every index.
  function nInOut(n: number): Transaction {
    const outScript = payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160));
    const tx = new Transaction();
    tx.version = 1;
    for (let i = 0; i < n; i++) {
      tx.addInput(
        { hash: new Uint8Array(32).fill(i & 0xff), index: i, tree: TxTree.Regular },
        { valueIn: BigInt(1000 + i), blockHeight: i, blockIndex: i },
      );
      tx.addOutput(BigInt(500 + i), outScript, 0);
    }
    tx.lockTime = 11;
    tx.expiry = 22;
    return tx;
  }
  const outScript = payToPubKeyHashScript(hexToBytes(vectors.keys.pubkeyHash160));

  test("the reusable prefix hash is dcrd's, and dcrd's cached hashes match", () => {
    // This used to assert bytesToHex(sigHashPrefixAll(tx)) === bytesToHex(tx.hash()),
    // which is f(x) === f(x): sigHashPrefixAll's entire body is `return tx.hash()`.
    // It could not fail under any mutation of anything. The property it meant to
    // state — that SigHashSerializePrefix and TxSerializeNoWitness are both 1, so
    // the prefix half of a SigHashAll preimage *is* the plain prefix hash — is
    // a claim about dcrd, and only dcrd can settle it.
    const g = vectors.sighashPrefixReuse;
    const { tx, subScript } = buildFixtureTx3();

    // The prefix bytes are dcrd's, so the hash below is a hash of the right thing.
    expect(bytesToHex(tx.serializePrefix()), "prefix serialization").toBe(g.tx3PrefixSer);
    // And the cache dcrd hands to CalcSignatureHash is what sigHashPrefixAll
    // returns — in display order, which is how dcrd prints a chainhash.
    expect(tx.txid(), "prefix hash").toBe(g.tx3PrefixHash);
    expect(bytesToHex(sigHashPrefixAll(tx).slice().reverse()), "sigHashPrefixAll").toBe(
      g.tx3PrefixHash,
    );

    // The half that actually matters: dcrd's own SigHashAll hashes, computed
    // with the cache *supplied*, against this library's cached path. A port
    // whose cached path diverged from its uncached one would pass every other
    // test in this file and fail here.
    for (let idx = 0; idx < 3; idx++) {
      const cached = calcSignatureHash(
        subScript,
        SigHashType.All,
        tx,
        idx,
        sigHashPrefixAll(tx),
      );
      expect(bytesToHex(cached), `cached in${idx}`).toBe(g.cachedAll[`in${idx}`]);
      // Uncached agrees, which is what makes the cache safe to use at all.
      expect(bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, idx)),
        `uncached in${idx}`).toBe(g.cachedAll[`in${idx}`]);
    }
  });

  test("a cached prefix gives byte-identical hashes for every type and index", () => {
    const tx = nInOut(5);
    const cached = sigHashPrefixAll(tx);
    for (const ht of [0x01, 0x02, 0x03, 0x81, 0x82, 0x83]) {
      for (let i = 0; i < 5; i++) {
        expect(
          bytesToHex(calcSignatureHash(outScript, ht, tx, i, cached)),
          `0x${ht.toString(16)} in${i}`,
        ).toBe(bytesToHex(calcSignatureHash(outScript, ht, tx, i)));
      }
    }
  });

  test("the cache is ignored, not trusted, wherever it does not apply", () => {
    // Only SigHashAll without AnyOneCanPay has an input-independent prefix. For
    // everything else a wrong cache must have no effect at all.
    const tx = nInOut(3);
    const bogus = new Uint8Array(32).fill(0xee);
    for (const ht of [0x02, 0x03, 0x81, 0x82, 0x83]) {
      expect(
        bytesToHex(calcSignatureHash(outScript, ht, tx, 0, bogus)),
        `0x${ht.toString(16)}`,
      ).toBe(bytesToHex(calcSignatureHash(outScript, ht, tx, 0)));
    }
    // ...and for SigHashAll it *is* used, so a wrong one changes the result.
    expect(bytesToHex(calcSignatureHash(outScript, 0x01, tx, 0, bogus))).not.toBe(
      bytesToHex(calcSignatureHash(outScript, 0x01, tx, 0)),
    );
    expect(() => calcSignatureHash(outScript, 0x01, tx, 0, new Uint8Array(31))).toThrow(
      /must be 32 bytes/,
    );
  });

  test("witness preimage matches explicit Writer assembly across the 3-byte varint boundary", () => {
    // Exercises inputs.length >= 0xfd (260 inputs) and subScript.length >= 0xfd (260 bytes).
    const tx = nInOut(260);
    const cached = sigHashPrefixAll(tx);
    const bigScript = new Uint8Array(260).fill(0x51); // 260 OP_1s, parses cleanly
    for (const idx of [0, 130, 259]) {
      const ww = new Writer();
      ww.u32(packVersion(tx.version, 3)).varInt(tx.inputs.length);
      for (let i = 0; i < tx.inputs.length; i++) {
        if (i === idx) ww.varBytes(bigScript);
        else ww.varInt(0);
      }
      const witnessHash = blake256(ww.finish());
      const expected = blake256(
        new Writer().u32(SigHashType.All).bytes(cached).bytes(witnessHash).finish(),
      );
      expect(
        bytesToHex(calcSignatureHash(bigScript, SigHashType.All, tx, idx, cached)),
        `idx=${idx}`,
      ).toBe(bytesToHex(expected));
    }
  });

  test("the witness half matches dcrd past the one-byte varint, cached and uncached", () => {
    // The test above compares the hand-assembled witness with a second assembly
    // through Writer, which is this library's other varint encoder: a mistake
    // the two shared would pass it. These are dcrd's own hashes for the same
    // shape, n inputs signed against a subScript of n OP_1 bytes, for an n that
    // needs the three-byte varint and one that needs the five-byte one, which
    // nothing reached at all.
    const cases = nonEmpty(vectors.sighashWideVarints, "sighashWideVarints");
    expect(cases.map((c) => c.inputs)).toEqual([260, 65536]);
    for (const c of cases) {
      const tx = nInOut(c.inputs);
      // Rebuilt from the rule rather than parsed, so first prove it is the
      // transaction dcrd hashed.
      expect(tx.txid(), `txid, ${c.inputs} inputs`).toBe(c.txid);
      const subScript = new Uint8Array(c.inputs).fill(0x51);
      const cached = sigHashPrefixAll(tx);
      const wanted = Object.entries(c.sighashes);
      expect(wanted.map(([key]) => key).sort()).toEqual(
        [0, c.inputs / 2, c.inputs - 1].map((idx) => `in${idx}`).sort(),
      );
      for (const [key, want] of wanted) {
        const idx = Number(key.slice(2));
        expect(
          bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, idx, cached)),
          `cached, ${c.inputs} inputs, ${key}`,
        ).toBe(want);
        expect(
          bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, idx)),
          `uncached, ${c.inputs} inputs, ${key}`,
        ).toBe(want);
      }
    }
  });

  test("signP2PKHInputs is byte-identical to signing one at a time", () => {
    const priv = hexToBytes(vectors.keys.privHex);
    // All six hash types dcrd accepts, not just the default. Only `All` without
    // `AnyOneCanPay` actually uses the cached prefix; the other five ignore it
    // and hash each input independently, and that "ignored" path was the half
    // this test never covered.
    const hashTypes = [
      SigHashType.All,
      SigHashType.None,
      SigHashType.Single,
      SigHashType.All | SigHashType.AnyOneCanPay,
      SigHashType.None | SigHashType.AnyOneCanPay,
      SigHashType.Single | SigHashType.AnyOneCanPay,
    ];
    for (const hashType of hashTypes) {
      for (const n of [1, 2, 8]) {
        const oneByOne = nInOut(n);
        const batched = nInOut(n);
        for (let i = 0; i < n; i++) signP2PKHInput(oneByOne, i, outScript, priv, hashType);
        signP2PKHInputs(
          batched,
          Array.from({ length: n }, (_, i) => ({ idx: i, subScript: outScript, privateKey: priv })),
          hashType,
        );
        const label = `hashType=0x${hashType.toString(16)} n=${n}`;
        expect(bytesToHex(batched.serialize()), label).toBe(bytesToHex(oneByOne.serialize()));
        expect(batched.fullTxid(), `${label} fullTxid`).toBe(oneByOne.fullTxid());
        // Every input really was signed — an empty script would satisfy the
        // equality above without either path doing any work.
        for (let i = 0; i < n; i++) {
          expect(batched.inputs[i]!.signatureScript.length, `${label} input ${i}`).toBeGreaterThan(0);
        }
      }
    }
    // Uncompressed keys go down the same builder, so the flag has to survive
    // the batched path too.
    const oneByOne = nInOut(3);
    const batched = nInOut(3);
    for (let i = 0; i < 3; i++) signP2PKHInput(oneByOne, i, outScript, priv, SigHashType.All, false);
    signP2PKHInputs(
      batched,
      Array.from({ length: 3 }, (_, i) => ({
        idx: i,
        subScript: outScript,
        privateKey: priv,
        compressed: false,
      })),
    );
    expect(bytesToHex(batched.serialize()), "uncompressed").toBe(bytesToHex(oneByOne.serialize()));
  });

  test("a batch that repeats a key derives its public key once and signs the same bytes", () => {
    // signP2PKHInputs remembers the public key of each private key it has
    // already met in the call, since deriving one is a base-point
    // multiplication, about as dear as the signature beside it. That lookup is
    // the one thing the batched path does that the single-input path does not,
    // so it is what has to be shown not to change a byte.
    const keyA = hexToBytes(vectors.keys.privHex);
    const keyB = new Uint8Array(32).fill(4);
    // The same key in a different buffer, in the same buffer again, and in the
    // other serialization, interleaved with a second key: the lookup has to go
    // by the key's bytes and the compressed flag, never by the object.
    const entries: Array<{ privateKey: Uint8Array; compressed?: boolean }> = [
      { privateKey: keyA },
      { privateKey: keyB },
      { privateKey: Uint8Array.from(keyA) },
      { privateKey: keyA, compressed: false },
      { privateKey: keyB, compressed: false },
      { privateKey: keyA },
      { privateKey: keyB, compressed: true },
      { privateKey: keyA, compressed: false },
    ];
    for (const hashType of [SigHashType.All, SigHashType.Single | SigHashType.AnyOneCanPay]) {
      const oneByOne = nInOut(entries.length);
      const batched = nInOut(entries.length);
      entries.forEach((e, i) => {
        signP2PKHInput(oneByOne, i, outScript, e.privateKey, hashType, e.compressed ?? true);
      });
      signP2PKHInputs(
        batched,
        entries.map((e, i) => ({ idx: i, subScript: outScript, ...e })),
        hashType,
      );
      entries.forEach((e, i) => {
        const label = `hashType=0x${hashType.toString(16)} input ${i}`;
        const script = bytesToHex(batched.inputs[i]!.signatureScript);
        expect(script, label).toBe(bytesToHex(oneByOne.inputs[i]!.signatureScript));
        // And the key in it is this entry's own, in this entry's serialization,
        // whichever path built the script.
        const pubKey = publicKeyFromPrivate(e.privateKey, e.compressed ?? true);
        expect(script.endsWith(bytesToHex(pubKey)), `${label} ends in its own public key`).toBe(true);
      });
    }

    // A repeated key still has its own `compressed` checked, and a refusal
    // still leaves the transaction untouched.
    const refused = nInOut(2);
    const untouched = bytesToHex(refused.serialize());
    expect(
      errorCode(() =>
        signP2PKHInputs(refused, [
          { idx: 0, subScript: outScript, privateKey: keyA },
          { idx: 1, subScript: outScript, privateKey: keyA, compressed: 1 as unknown as boolean },
        ]),
      ),
    ).toBe("invalid-argument");
    expect(bytesToHex(refused.serialize())).toBe(untouched);

    // That it is remembered at all. @noble draws from the CSPRNG on every
    // base-point multiplication (SECURITY.md, "Randomness"), so counting draws
    // counts multiplications: eight inputs under one key must cost exactly
    // seven public-key derivations fewer than eight inputs under eight keys,
    // which in turn cost what signing one at a time does.
    const cr = globalThis.crypto;
    const own = Object.getOwnPropertyDescriptor(cr, "getRandomValues");
    const real = cr.getRandomValues.bind(cr);
    let draws = 0;
    const drawsOf = (fn: () => void): number => {
      draws = 0;
      fn();
      return draws;
    };
    const batchOf = (key: (i: number) => Uint8Array) =>
      Array.from({ length: 8 }, (_, i) => ({ idx: i, subScript: outScript, privateKey: key(i) }));
    cr.getRandomValues = ((a: Uint8Array) => {
      draws++;
      return real(a);
    }) as typeof cr.getRandomValues;
    try {
      const perPublicKey = drawsOf(() => publicKeyFromPrivate(keyA));
      const shared = drawsOf(() => signP2PKHInputs(nInOut(8), batchOf(() => keyA)));
      const distinct = drawsOf(() => signP2PKHInputs(nInOut(8), batchOf((i) => new Uint8Array(32).fill(i + 1))));
      const oneAtATime = drawsOf(() => {
        const tx = nInOut(8);
        for (let i = 0; i < 8; i++) signP2PKHInput(tx, i, outScript, keyA);
      });
      // Not vacuous: if @noble stopped drawing, the counts below would all be
      // equal and say nothing.
      expect(perPublicKey, "draws per public-key derivation").toBeGreaterThan(0);
      expect(distinct, "eight distinct keys cost what one at a time costs").toBe(oneAtATime);
      expect(distinct - shared, "seven derivations saved").toBe(7 * perPublicKey);
    } finally {
      if (own) Object.defineProperty(cr, "getRandomValues", own);
      else delete (cr as { getRandomValues?: unknown }).getRandomValues;
    }
  });

  test("signP2PKHInputs still rejects a hash type dcrd would not accept", () => {
    const priv = hexToBytes(vectors.keys.privHex);
    expect(
      errorCode(() =>
        signP2PKHInputs(nInOut(2), [{ idx: 0, subScript: outScript, privateKey: priv }], 0x04),
      ),
    ).toBe("invalid-hash-type");
  });

  test("signP2PKHInputs computes the cached prefix only for non-empty SigHashAll batches", () => {
    const priv = hexToBytes(vectors.keys.privHex);
    const countHashCalls = (tx: Transaction): { calls: () => number } => {
      let n = 0;
      const orig = tx.hash.bind(tx);
      tx.hash = () => {
        n++;
        return orig();
      };
      return { calls: () => n };
    };

    const txAll = nInOut(2);
    const cAll = countHashCalls(txAll);
    signP2PKHInputs(
      txAll,
      [
        { idx: 0, subScript: outScript, privateKey: priv },
        { idx: 1, subScript: outScript, privateKey: priv },
      ],
      SigHashType.All,
    );
    expect(cAll.calls(), "SigHashAll computes prefix once").toBe(1);

    const txEmpty = nInOut(2);
    const cEmpty = countHashCalls(txEmpty);
    signP2PKHInputs(txEmpty, [], SigHashType.All);
    expect(cEmpty.calls(), "empty batch skips prefix hash").toBe(0);

    for (const ht of [
      SigHashType.None,
      SigHashType.Single,
      SigHashType.All | SigHashType.AnyOneCanPay,
      SigHashType.None | SigHashType.AnyOneCanPay,
      SigHashType.Single | SigHashType.AnyOneCanPay,
    ]) {
      const txOther = nInOut(2);
      const cOther = countHashCalls(txOther);
      signP2PKHInputs(txOther, [{ idx: 0, subScript: outScript, privateKey: priv }], ht);
      expect(cOther.calls(), `hashType=0x${ht.toString(16)} skips prefix hash`).toBe(0);
    }
  });
});

describe("signing", () => {
  const priv = hexToBytes(vectors.keys.privHex);

  test("deterministic signature and script match dcrd byte-for-byte", () => {
    const { tx, subScript } = buildFixtureTx();
    const rawSig = rawTxInSignature(tx, 0, subScript, SigHashType.All, priv);
    // DER portion (drop the trailing hash-type byte).
    expect(bytesToHex(rawSig.subarray(0, rawSig.length - 1))).toBe(vectors.tx.derSig);
    expect(rawSig[rawSig.length - 1]).toBe(SigHashType.All);

    const script = signatureScript(tx, 0, subScript, SigHashType.All, priv);
    expect(bytesToHex(script)).toBe(vectors.tx.sigScript);
  });

  test("produced signature verifies against the public key", () => {
    const { tx, subScript } = buildFixtureTx();
    const h = calcSignatureHash(subScript, SigHashType.All, tx, 0);
    const rawSig = rawTxInSignature(tx, 0, subScript, SigHashType.All, priv);
    const der = rawSig.subarray(0, rawSig.length - 1);
    expect(verifyHash(h, der, publicKeyFromPrivate(priv))).toBe(true);
  });

  test("signP2PKHInput assigns the signature script in place", () => {
    const { tx, subScript } = buildFixtureTx();
    signP2PKHInput(tx, 0, subScript, priv);
    expect(bytesToHex(tx.inputs[0]!.signatureScript)).toBe(vectors.tx.sigScript);
  });

  test("verifyHash holds dcrd's strict-DER and low-S line", () => {
    // These pin the *outcome* rather than any one guard. Three of the checks
    // inside verifyHash are deliberately redundant with @noble — its DER parser
    // and its `lowS: true` already reject everything below — so no mutation of
    // an individual line can be caught. What must never regress is the answer,
    // whichever layer produces it: dcrd's IsStrictSignatureEncoding is a
    // consensus rule, and accepting a signature it rejects means building a
    // transaction the network will not relay.
    const { tx, subScript } = buildFixtureTx();
    const h = calcSignatureHash(subScript, SigHashType.All, tx, 0);
    const pub = publicKeyFromPrivate(priv);
    const der = signHash(h, priv);
    expect(verifyHash(h, der, pub), "the canonical signature verifies").toBe(true);

    // Compact (64-byte r ‖ s) is the encoding that matters most: @noble's own
    // verify fell back to it when DER parsing failed at 1.x, and decodes it by
    // default at 2.x, so a co-signer or hardware device emitting compact
    // signatures would pass local validation and then fail consensus. It must be
    // refused here.
    const compact = secp256k1.Signature.fromBytes(der, "der").toBytes("compact");
    expect(compact.length).toBe(64);
    expect(verifyHash(h, compact, pub), "compact encoding refused").toBe(false);

    // Non-canonical DER, each malformation applied to a signature that is
    // otherwise valid over this exact hash.
    const trailing = new Uint8Array(der.length + 1);
    trailing.set(der);
    const longForm = Uint8Array.from([0x30, 0x81, der[1]!, ...der.subarray(2)]);
    const shortSeq = Uint8Array.from(der);
    shortSeq[1] = der[1]! - 1;
    for (const [name, bad] of [
      ["trailing byte", trailing],
      ["long-form SEQUENCE length", longForm],
      ["SEQUENCE length one short", shortSeq],
      ["empty", new Uint8Array(0)],
      ["truncated", der.subarray(0, der.length - 3)],
    ] as const) {
      expect(verifyHash(h, bad, pub), name).toBe(false);
    }

    // High-S. dcrd rejects S above the group half-order unconditionally
    // (txscript's CheckSignatureEncoding, no flag gates it), and the negated S
    // is an equally valid signature over the same message — which is exactly
    // why it is a malleability vector and must not verify.
    const parsed = secp256k1.Signature.fromBytes(der, "der");
    expect(parsed.hasHighS(), "precondition: signHash emits low-S").toBe(false);
    const highS = new secp256k1.Signature(parsed.r, secp256k1.Point.Fn.ORDER - parsed.s);
    expect(highS.hasHighS(), "precondition: the negation is high-S").toBe(true);
    expect(verifyHash(h, highS.toBytes("der"), pub), "high-S refused").toBe(false);
    // And it really is a signature over this message — normalising it back to
    // low-S verifies, so the rejection is about the encoding rule, not validity.
    // `@noble` 2.x dropped `normalizeS()`; this is what it computed for a high-S
    // signature, `s` replaced by `n - s`.
    const normalised = new secp256k1.Signature(highS.r, secp256k1.Point.Fn.ORDER - highS.s);
    expect(verifyHash(h, normalised.toBytes("der"), pub), "normalised verifies").toBe(true);

    // A valid signature over a different message, and a different key.
    const other = calcSignatureHash(subScript, SigHashType.None, tx, 0);
    expect(verifyHash(other, der, pub), "wrong message").toBe(false);
    const otherPub = publicKeyFromPrivate(new Uint8Array(32).fill(9));
    expect(verifyHash(h, der, otherPub), "wrong key").toBe(false);
  });

  test("compactSignatureToDer and signatureScriptFromCompact match dcrd for low-S and high-S inputs", () => {
    const g = vectors.compactSig;
    const sigHash = hexToBytes(g.sigHash);
    const pub = hexToBytes(g.pubkey);
    const lowCompact = hexToBytes(g.compactLowS);
    const highCompact = hexToBytes(g.compactHighS);

    // Preconditions: the two compact signatures really differ (high-S vs low-S).
    expect(g.compactLowS).not.toBe(g.compactHighS);
    expect(secp256k1.Signature.fromBytes(lowCompact, "compact").hasHighS()).toBe(false);
    expect(secp256k1.Signature.fromBytes(highCompact, "compact").hasHighS()).toBe(true);

    // Both normalise to the exact dcrd DER signature and verify under verifyHash.
    const derFromLow = compactSignatureToDer(lowCompact);
    const derFromHigh = compactSignatureToDer(highCompact);
    expect(bytesToHex(derFromLow)).toBe(g.derSig);
    expect(bytesToHex(derFromHigh)).toBe(g.derSig);
    expect(verifyHash(sigHash, derFromLow, pub)).toBe(true);
    expect(verifyHash(sigHash, derFromHigh, pub)).toBe(true);

    // Both assemble the exact dcrd P2PKH signature script (default SigHashAll).
    expect(bytesToHex(signatureScriptFromCompact(lowCompact, pub))).toBe(g.sigScript);
    expect(bytesToHex(signatureScriptFromCompact(highCompact, pub))).toBe(g.sigScript);
    expect(bytesToHex(signatureScriptFromCompact(highCompact, pub, SigHashType.All))).toBe(
      g.sigScript,
    );

    // Works with uncompressed public keys and every signable hash type too.
    const { tx, subScript } = buildFixtureTx();
    const uncompPub = publicKeyFromPrivate(priv, false);
    for (const ht of [
      SigHashType.All,
      SigHashType.None,
      SigHashType.Single,
      SigHashType.All | SigHashType.AnyOneCanPay,
      SigHashType.None | SigHashType.AnyOneCanPay,
      SigHashType.Single | SigHashType.AnyOneCanPay,
    ]) {
      const h = calcSignatureHash(subScript, ht, tx, 0);
      const compact = secp256k1.Signature.fromBytes(signHash(h, priv), "der").toBytes("compact");
      expect(
        bytesToHex(signatureScriptFromCompact(compact, uncompPub, ht)),
        `uncompressed ht=0x${ht.toString(16)}`,
      ).toBe(bytesToHex(signatureScript(tx, 0, subScript, ht, priv, false)));
    }
  });

  test("compactSignatureToDer and signatureScriptFromCompact reject invalid inputs with typed errors", () => {
    const pub = hexToBytes(vectors.compactSig.pubkey);
    const validCompact = hexToBytes(vectors.compactSig.compactLowS);

    const be32 = (x: bigint): Uint8Array => {
      const out = new Uint8Array(32);
      let v = x;
      for (let i = 31; i >= 0; i--) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
      }
      return out;
    };
    const compactOf = (r: bigint, s: bigint): Uint8Array => {
      const out = new Uint8Array(64);
      out.set(be32(r), 0);
      out.set(be32(s), 32);
      return out;
    };

    // Non-bytes and wrong lengths.
    expect(errorCode(() => compactSignatureToDer("00".repeat(64) as unknown as Uint8Array))).toBe(
      "invalid-argument",
    );
    expect(errorCode(() => compactSignatureToDer(null as unknown as Uint8Array))).toBe(
      "invalid-argument",
    );
    for (const n of [0, 63, 65, 71]) {
      expect(errorCode(() => compactSignatureToDer(new Uint8Array(n))), `len=${n}`).toBe(
        "bad-length",
      );
    }

    // Out-of-range r and s (0 or >= CURVE_ORDER).
    for (const [label, r, s] of [
      ["r=0", 0n, 1n],
      ["s=0", 1n, 0n],
      ["r=n", CURVE_ORDER, 1n],
      ["s=n", 1n, CURVE_ORDER],
      ["r=n+1", CURVE_ORDER + 1n, 1n],
      ["s=n+1", 1n, CURVE_ORDER + 1n],
    ] as const) {
      expect(errorCode(() => compactSignatureToDer(compactOf(r, s))), label).toBe(
        "invalid-signature",
      );
      expect(errorCode(() => signatureScriptFromCompact(compactOf(r, s), pub)), label).toBe(
        "invalid-signature",
      );
    }

    // Invalid public key and invalid hash type.
    expect(errorCode(() => signatureScriptFromCompact(validCompact, new Uint8Array(33)))).toBe(
      "invalid-public-key",
    );
    expect(
      errorCode(() => signatureScriptFromCompact(validCompact, "02".repeat(33) as unknown as Uint8Array)),
    ).toBe("invalid-argument");
    expect(errorCode(() => signatureScriptFromCompact(validCompact, pub, 0x04))).toBe(
      "invalid-hash-type",
    );
  });
});

describe("transaction version range", () => {
  // The version word packs the serialization type in its high 16 bits, so an
  // out-of-range version used to be masked into it: 65537 serialized as version
  // 1, NaN as 0, and the txid and every signature committed to a version the
  // caller never asked for. TxOutput.version, the other 16-bit field in this
  // serializer, has always thrown on the same inputs via Writer.u16.
  const badRange = [65536, 65537, -1, 0x10000000];
  const badKind = [NaN, 1.5, Infinity];

  test("serialization rejects a version outside 0..0xffff", () => {
    for (const v of badRange) {
      const { tx } = buildFixtureTx();
      tx.version = v;
      expect(errorCode(() => tx.serialize()), `serialize ${v}`).toBe("out-of-range");
      expect(errorCode(() => tx.serializePrefix()), `prefix ${v}`).toBe("out-of-range");
      expect(errorCode(() => tx.serializeWitness()), `witness ${v}`).toBe("out-of-range");
      expect(errorCode(() => tx.txid()), `txid ${v}`).toBe("out-of-range");
      expect(errorCode(() => tx.fullTxid()), `fullTxid ${v}`).toBe("out-of-range");
    }
    for (const v of badKind) {
      const { tx } = buildFixtureTx();
      tx.version = v;
      expect(errorCode(() => tx.serialize()), `serialize ${v}`).toBe("not-an-integer");
    }
  });

  test("the signature hash rejects it too, cached prefix or not", () => {
    for (const v of badRange) {
      const { tx, subScript } = buildFixtureTx();
      tx.version = v;
      expect(errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0))).toBe(
        "out-of-range",
      );
      // The prefix word is skipped when a cached prefix is supplied; the witness
      // word is not, so the check cannot be bypassed that way.
      expect(
        errorCode(() =>
          calcSignatureHash(subScript, SigHashType.All, tx, 0, new Uint8Array(32)),
        ),
      ).toBe("out-of-range");
    }
    for (const v of badKind) {
      const { tx, subScript } = buildFixtureTx();
      tx.version = v;
      expect(errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0))).toBe(
        "not-an-integer",
      );
    }
  });

  test("every in-range version still serializes to the same word as before", () => {
    // Not a regression detector — it passes either way. It pins the property that
    // actually matters: the guard moves no wire bytes for any legal version.
    for (const v of [0, 1, 2, 0x1234, 0xfffe, 0xffff]) {
      const { tx } = buildFixtureTx();
      tx.version = v;
      const wordOf = (b: Uint8Array): number =>
        new DataView(b.buffer, b.byteOffset).getUint32(0, true);
      expect(wordOf(tx.serialize()), `full v=${v}`).toBe(((0 << 16) | (v & 0xffff)) >>> 0);
      expect(wordOf(tx.serializePrefix()), `prefix v=${v}`).toBe(((1 << 16) | (v & 0xffff)) >>> 0);
      expect(wordOf(tx.serializeWitness()), `witness v=${v}`).toBe(((2 << 16) | (v & 0xffff)) >>> 0);
    }
  });

  test("the serialization type is range-checked the same way the version is", () => {
    // The high half had the treatment its own doc comment argues against: a type
    // of 0x10000 shifted clean off the int32 and came back as 0 (Full), so
    // packVersion(1, 0x10000) returned 1 — a well-formed word for a
    // serialization the caller never asked for. Negative types corrupted the
    // version half instead: packVersion(1, -1) returned 0xffff0001.
    for (const t of [0x10000, 0x10001, 4, 255, 0x7fffffff]) {
      expect(errorCode(() => packVersion(1, t)), `serType ${t}`).toBe("out-of-range");
    }
    for (const t of [-1, -65536]) {
      expect(errorCode(() => packVersion(1, t)), `serType ${t}`).toBe("out-of-range");
    }
    for (const t of [NaN, 1.5, Infinity, -Infinity]) {
      expect(errorCode(() => packVersion(1, t)), `serType ${t}`).toBe("not-an-integer");
    }
    // The four meaningful types still pack exactly as before: 0..2 are the
    // TxSerializeType members and 3 is dcrd's SigHashSerializeWitness, which
    // sighash.ts packs into the same field.
    for (const t of [0, 1, 2, 3]) {
      for (const v of [0, 1, 0xffff]) {
        expect(packVersion(v, t), `v=${v} t=${t}`).toBe(((t << 16) | v) >>> 0);
      }
    }
  });
});
