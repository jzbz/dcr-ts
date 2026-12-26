/**
 * The Decred signature hash.
 *
 * Decred does not use Bitcoin's BIP143. Instead the message to sign is
 * `BLAKE256( le32(hashType) || prefixHash || witnessHash )`, where the prefix
 * and witness are re-serialized subsets of the transaction selected by the
 * hash type. This mirrors dcrd's `txscript.CalcSignatureHash` byte-for-byte.
 *
 * The version words embedded in the prefix/witness serializations use dedicated
 * signature-hash serialization types (prefix = 1, witness = **3**), which are
 * fixed by consensus and differ from the wire serialization types.
 */
import { err } from "./errors.js";
import { blake256 } from "./hash.js";
import { isBytes, shown, typeName, Writer, writerBytesView } from "./bytes.js";
import { scriptParsesUnchecked } from "./script.js";
import { assertTxInput, assertTxOutput, packVersion, type Transaction } from "./tx.js";

export enum SigHashType {
  All = 0x01,
  None = 0x02,
  Single = 0x03,
  AnyOneCanPay = 0x80,
}

const SIG_HASH_MASK = 0x1f;
const SIG_HASH_SERIALIZE_PREFIX = 1;
const SIG_HASH_SERIALIZE_WITNESS = 3;
const FINAL_PREIMAGE = new Uint8Array(68);

function writeU32LE(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

/**
 * Byte width of a compact-size varint for a non-negative safe integer,
 * matching `Writer.varInt`.
 *
 * @internal
 */
export function varIntLen(n: number): number {
  if (n < 0xfd) return 1;
  if (n <= 0xffff) return 3;
  if (n <= 0xffffffff) return 5;
  return 9;
}

/**
 * Write a compact-size varint into `buf` at `off`, matching `Writer.varInt`
 * across all four wire widths (1, 3, 5, and 9 bytes).
 *
 * @internal
 */
export function writeVarInt(buf: Uint8Array, off: number, n: number): number {
  if (n < 0xfd) {
    buf[off] = n;
    return off + 1;
  }
  if (n <= 0xffff) {
    buf[off] = 0xfd;
    buf[off + 1] = n & 0xff;
    buf[off + 2] = (n >>> 8) & 0xff;
    return off + 3;
  }
  if (n <= 0xffffffff) {
    buf[off] = 0xfe;
    writeU32LE(buf, off + 1, n);
    return off + 5;
  }
  const big = BigInt(n);
  buf[off] = 0xff;
  writeU32LE(buf, off + 1, Number(big & 0xffffffffn));
  writeU32LE(buf, off + 5, Number((big >> 32n) & 0xffffffffn));
  return off + 9;
}

/**
 * True when `hashType` is one dcrd's script engine will accept, i.e. the six
 * values `CheckHashTypeEncoding` permits: All/None/Single, each optionally
 * OR'ed with AnyOneCanPay.
 *
 * Note {@link calcSignatureHash} deliberately still computes a hash for other
 * byte values, because dcrd's `calcSignatureHash` does — undefined types hash as
 * if they were All. Validation belongs at the point a signature is *produced*,
 * which is where {@link assertSignableSigHashType} is applied.
 */
export function isSignableSigHashType(hashType: number): boolean {
  if (!Number.isInteger(hashType) || hashType < 0 || hashType > 0xff) return false;
  const masked = hashType & 0x7f; // dcrd: hashType & ^SigHashAnyOneCanPay
  return masked >= SigHashType.All && masked <= SigHashType.Single;
}

/** Throw unless `hashType` is one dcrd's engine accepts. */
export function assertSignableSigHashType(hashType: number): void {
  if (!isSignableSigHashType(hashType)) {
    const label = Number.isInteger(hashType)
      ? `0x${Number(hashType).toString(16)}`
      : shown(hashType);
    throw err(
      "invalid-hash-type",
      "sighash",
      `hash type ${label} is not one dcrd accepts (All/None/Single, optionally |AnyOneCanPay)`,
    );
  }
}

/**
 * Throw unless `tx` has the shape of a {@link Transaction}.
 *
 * Checked structurally rather than with `instanceof` so a `Transaction` from
 * another copy of this package (dual ESM+CJS) still passes, matching
 * `isDcrError` and `sameNetwork`.
 */
export function assertTransaction(tx: unknown, who: string): asserts tx is Transaction {
  if (
    typeof tx !== "object" ||
    tx === null ||
    !Array.isArray((tx as Transaction).inputs) ||
    !Array.isArray((tx as Transaction).outputs) ||
    typeof (tx as Transaction).hash !== "function"
  ) {
    throw err("invalid-argument", who, `tx must be a Transaction, got ${typeName(tx)}`);
  }
}

/**
 * The reusable prefix hash for `SigHashAll` without `AnyOneCanPay`.
 *
 * Under that hash type the prefix half of the signature hash does not depend on
 * which input is being signed, and its serialization is byte-identical to the
 * transaction's own prefix serialization — `SigHashSerializePrefix` and
 * `TxSerializeNoWitness` are both `1`, and the bodies are the same. So this is
 * exactly `tx.hash()`, and passing it to {@link calcSignatureHash} as
 * `cachedPrefix` removes the dominant per-input cost when signing.
 *
 * It does **not** make signing linear. The witness preimage still spans one
 * `0x00` empty-script varint byte per unsigned input and is hashed on each
 * call, so signing N inputs stays O(N²) — but the prefix half is the expensive
 * one, since it re-serializes every outpoint and every output script, so the
 * constant drops several times over. README.md, under "Signing several inputs",
 * has the measured figures.
 *
 * This is what dcrd's `cachedPrefix` parameter exists for.
 */
export function sigHashPrefixAll(tx: Transaction): Uint8Array {
  assertTransaction(tx, "sigHashPrefixAll");
  return tx.hash();
}

/**
 * Compute the signature hash for input `idx` of `tx` under `hashType`, with
 * `subScript` as the script being satisfied (the prevout pkScript for P2PKH, or
 * the redeem script for P2SH). Returns the 32-byte hash to be signed.
 *
 * `cachedPrefix` is an optional pre-computed prefix hash from
 * {@link sigHashPrefixAll}, honoured only for `SigHashAll` without
 * `AnyOneCanPay` — the one case where the prefix half is input-independent. It is
 * ignored for every other hash type rather than trusted, so it is safe to pass
 * for *any hash type*.
 *
 * It is **not** checked against `tx`, because a 32-byte hash carries nothing to
 * check it with: it must be this transaction's current prefix hash. Passing a
 * stale one — taken before the prefix was changed, or from a different
 * transaction — silently produces a signature over the wrong message. Take it
 * from the transaction you are about to sign, after the prefix is final, or use
 * {@link signP2PKHInputs}, which does that for you.
 */
export function calcSignatureHash(
  subScript: Uint8Array,
  hashType: SigHashType | number,
  tx: Transaction,
  idx: number,
  cachedPrefix?: Uint8Array,
): Uint8Array {
  // dcrd's SigHashType is a byte, and the final preimage commits to it as a
  // little-endian uint32 while a signature script carries only the low byte. A
  // value above 0xff would therefore be committed to in full but transmitted
  // truncated, so a verifier would recompute a different hash and the signature
  // could never verify. Reject rather than silently produce that.
  if (!Number.isInteger(hashType) || hashType < 0 || hashType > 0xff) {
    throw err("invalid-hash-type", "sighash", `hash type must be a byte (0..255), got ${shown(hashType)}`);
  }
  // NaN and fractional indices slip past both comparisons below (every relational
  // test against NaN is false), leaving a hash that commits the subScript to no
  // input at all.
  if (!Number.isInteger(idx)) {
    throw err("not-an-integer", "sighash", `input index must be an integer, got ${shown(idx)}`);
  }

  const masked = hashType & SIG_HASH_MASK;
  const anyoneCanPay = (hashType & SigHashType.AnyOneCanPay) !== 0;

  // Prove subScript is really bytes before tokenizing, so a wrong-typed
  // argument reports `invalid-argument` rather than `malformed-script` (matching
  // cachedPrefix, outpoint hash, tx, and every other non-predicate entry point).
  if (!isBytes(subScript)) {
    throw err("invalid-argument", "sighash", `subScript must be a Uint8Array, got ${typeName(subScript)}`);
  }
  // dcrd's exported CalcSignatureHash gates on checkScriptParses before hashing;
  // signing against a script that does not tokenize yields a signature over a
  // message dcrd would refuse to compute, i.e. an unspendable input.
  if (!scriptParsesUnchecked(subScript)) {
    throw err("malformed-script", "sighash", "subScript does not tokenize (malformed data push)");
  }
  assertTransaction(tx, "sighash");

  if (masked === SigHashType.Single && idx >= tx.outputs.length) {
    throw err(
      "out-of-range",
      "sighash",
      `SigHashSingle input ${idx} has no corresponding output`,
    );
  }
  if (idx < 0 || idx >= tx.inputs.length) {
    throw err("out-of-range", "sighash", `input index ${idx} out of range`);
  }

  // Inputs committed to: only the signed input under AnyOneCanPay, else all.
  const inputs = anyoneCanPay ? [tx.inputs[idx]!] : tx.inputs;
  const signInIdx = anyoneCanPay ? 0 : idx;

  // ---- Prefix hash ----
  // For SigHashAll without AnyOneCanPay the prefix half does not depend on which
  // input is being signed, so a caller signing N inputs can compute it once. Every
  // other hash type changes what the prefix commits to — cleared outputs, zeroed
  // sequences, or a single input — so the cache is ignored rather than trusted.
  const prefixIsInputIndependent = masked === SigHashType.All && !anyoneCanPay;
  let prefixHash: Uint8Array;
  if (cachedPrefix !== undefined && prefixIsInputIndependent) {
    // Shape before length, because `prefixHash` goes on to be copied into the
    // final preimage with `Uint8Array.prototype.set`, which coerces element by
    // element rather than failing. A 32-character string does not throw there:
    // it commits the preimage to 32 zero bytes, so the prefix half stops
    // distinguishing transactions at all and the caller gets a well-formed
    // signature over a message that is not the one they hold. That is the
    // silent form of the stale-cache hazard this parameter is documented
    // against, so it is checked the same way.
    if (!isBytes(cachedPrefix)) {
      throw err("invalid-argument", "sighash", `cachedPrefix must be a Uint8Array, got ${typeName(cachedPrefix)}`);
    }
    if (cachedPrefix.length !== 32) {
      throw err("bad-length", "sighash", `cachedPrefix must be 32 bytes, got ${cachedPrefix.length}`);
    }
    prefixHash = cachedPrefix;
  } else {
    const pw = new Writer();
    pw.u32(packVersion(tx.version, SIG_HASH_SERIALIZE_PREFIX));

    pw.varInt(inputs.length);
    for (let i = 0; i < inputs.length; i++) {
      const input = inputs[i];
      // The same entry check the serializers make, so a hole or an input with
      // no outpoint is refused here with a code too; `idx` under AnyOneCanPay,
      // where the one-element list no longer carries the input's own position.
      assertTxInput(input, anyoneCanPay ? idx : i, "sighash");
      const op = input.previousOutPoint;
      if (!isBytes(op.hash)) {
        throw err("invalid-argument", "sighash", `outpoint hash must be a Uint8Array, got ${typeName(op.hash)}`);
      }
      if (op.hash.length !== 32) {
        throw err("bad-length", "sighash", `outpoint hash must be 32 bytes, got ${op.hash.length}`);
      }
      pw.bytes(op.hash).u32(op.index).u8(op.tree);
      let sequence = input.sequence;
      if ((masked === SigHashType.None || masked === SigHashType.Single) && i !== signInIdx) {
        sequence = 0;
      }
      pw.u32(sequence);
    }

    // Outputs committed to depend on the hash type.
    let outputs = tx.outputs;
    if (masked === SigHashType.None) outputs = [];
    else if (masked === SigHashType.Single) outputs = tx.outputs.slice(0, idx + 1);

    pw.varInt(outputs.length);
    for (let i = 0; i < outputs.length; i++) {
      const out = outputs[i];
      assertTxOutput(out, i, "sighash");
      if (masked === SigHashType.Single && i !== idx) {
        // Cleared output: amount -1, empty script.
        pw.i64(-1n).u16(out.version).varInt(0);
      } else {
        pw.i64(out.value).u16(out.version).varBytes(out.pkScript);
      }
    }
    pw.u32(tx.lockTime).u32(tx.expiry);
    prefixHash = blake256(writerBytesView(pw));
  }

  // ---- Witness hash ----
  // Every unsigned input commits to a single 0x00 varint, which a newly
  // allocated Uint8Array already contains. Sizing the buffer once and writing
  // only the header and signed input's subScript avoids an O(N) JS loop,
  // growable Writer reallocations, and a final .finish() copy.
  const witVersion = packVersion(tx.version, SIG_HASH_SERIALIZE_WITNESS);
  const witLen =
    4 + varIntLen(inputs.length) + (inputs.length - 1) + varIntLen(subScript.length) + subScript.length;
  const wit = new Uint8Array(witLen);
  writeU32LE(wit, 0, witVersion);
  let off = writeVarInt(wit, 4, inputs.length) + signInIdx;
  off = writeVarInt(wit, off, subScript.length);
  wit.set(subScript, off);
  const witnessHash = blake256(wit);

  // ---- Final hash ----
  writeU32LE(FINAL_PREIMAGE, 0, hashType >>> 0);
  FINAL_PREIMAGE.set(prefixHash, 4);
  FINAL_PREIMAGE.set(witnessHash, 36);
  return blake256(FINAL_PREIMAGE);
}
