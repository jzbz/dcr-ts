/**
 * The Decred transaction wire format (`MsgTx`).
 *
 * A Decred transaction is split into a **prefix** and a **witness**. The prefix
 * holds the non-malleable data (outpoints, outputs, locktime, expiry); the
 * witness holds the input amounts, the block height/index of the funding output
 * and the signature scripts. The transaction id is the BLAKE-256 of the prefix
 * only, which is what makes it stable under signing.
 *
 * The 32-bit version word packs the real version in its low 16 bits and a
 * serialization-type selector in its high 16 bits.
 */
import { err } from "./errors.js";
import { blake256 } from "./hash.js";
import { copyOf, isBytes, Reader, shown, typeName, Writer, writerBytesView } from "./bytes.js";

/** Transaction serialization selectors (encoded in the version word). */
export enum TxSerializeType {
  Full = 0,
  NoWitness = 1,
  OnlyWitness = 2,
}

/**
 * Largest serialization type that fits the high half of the version word.
 *
 * `TxSerializeType` stops at 2, but `sighash.ts` packs dcrd's
 * `SigHashSerializeWitness` (3) into the same field, so the wire-level bound is
 * 3 even though only three values are transaction serialization types.
 */
const MAX_SERIALIZE_TYPE = 3;

/** Output tree: regular spends vs. the stake tree. */
export enum TxTree {
  Regular = 0,
  Stake = 1,
}

export const DEFAULT_TX_VERSION = 1;
export const MAX_SEQUENCE = 0xffffffff;
/**
 * Sentinel "unknown" input amount / block position used for unsigned inputs,
 * matching dcrd's `wire.NullValueIn` / `NullBlockHeight` / `NullBlockIndex`.
 *
 * Note the asymmetry, which is dcrd's and not a typo here: the null block
 * *height* is `0` ("it references the genesis block") while the null block
 * *index* is `0xffffffff`.
 */
export const NULL_VALUE_IN = -1n;
export const NULL_BLOCK_HEIGHT = 0;
export const NULL_BLOCK_INDEX = 0xffffffff;

export interface OutPoint {
  /** 32-byte transaction hash in internal (serialized) byte order. */
  hash: Uint8Array;
  index: number;
  tree: number;
}

export interface TxInput {
  previousOutPoint: OutPoint;
  sequence: number;
  // Witness fields:
  valueIn: bigint;
  blockHeight: number;
  blockIndex: number;
  signatureScript: Uint8Array;
}

export interface TxOutput {
  value: bigint;
  version: number;
  pkScript: Uint8Array;
}

function reverse(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i]!;
  return out;
}

function toHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

/**
 * Pack the 32-bit version word: serialization type in the high 16 bits, the
 * transaction version in the low 16. Shared with the signature hash, whose
 * serialization types are its own (see sighash.ts).
 *
 * The version is range-checked rather than only masked, for the reason
 * `checkUint` gives in bytes.ts: `& 0xffff` quietly turns 65537 into 1, -1 into
 * 65535 and `NaN` into 0, so the caller would get bytes — and a txid, and a
 * signature — for a version they never asked for. The other 16-bit field in this
 * serializer, `TxOutput.version`, already throws on exactly these inputs, since
 * `writePrefixBody` writes it with `Writer.u16`. dcrd cannot express the case at
 * all: `wire.MsgTx.Version` is a uint16, and the high half of this word is the
 * serialization type — which is also why the mask cannot simply be dropped, as an
 * out-of-range version would then corrupt the serialization type.
 */
export function packVersion(version: number, serType: number): number {
  if (!Number.isInteger(version) || version < 0 || version > 0xffff) {
    throw err(
      Number.isInteger(version) ? "out-of-range" : "not-an-integer",
      "tx.version",
      `expected an integer in 0..2^16-1, got ${shown(version)}`,
    );
  }
  // The same argument, for the other half of the word. `<<` coerces its left
  // operand to int32, so an unchecked type wraps exactly the way an unchecked
  // version would: a type of 65536 shifts clean off the top and silently
  // becomes 0, i.e. Full, and a negative one sets the version bits as well.
  // Both hand back a valid-looking word for a transaction the caller never
  // described.
  //
  // The ceiling is 3 rather than `TxSerializeType.OnlyWitness` because the
  // signature hash reuses this field with dcrd's own pseudo-types, where the
  // witness half is 3 (`SigHashSerializeWitness`) — a value with no
  // `TxSerializeType` member. Four bit patterns are meaningful; the rest are
  // not.
  if (!Number.isInteger(serType) || serType < 0 || serType > MAX_SERIALIZE_TYPE) {
    throw err(
      Number.isInteger(serType) ? "out-of-range" : "not-an-integer",
      "tx.serializeType",
      `expected an integer in 0..${MAX_SERIALIZE_TYPE}, got ${shown(serType)}`,
    );
  }
  return ((serType << 16) | version) >>> 0;
}

/**
 * Throw unless `list` is an array, before anything is read off it.
 *
 * `Transaction.inputs` and `Transaction.outputs` are public and assignable, so
 * the serializers cannot take the declared type on trust any more than
 * `calcSignatureHash` does: `.length` of `null` is a bare TypeError, and a
 * string has a `length` of its own.
 */
function assertEntryList(list: unknown, what: "inputs" | "outputs", who: string): void {
  if (!Array.isArray(list)) {
    throw err("invalid-argument", who, `${what} must be an array, got ${typeName(list)}`);
  }
}

/**
 * Throw unless `input` is an object carrying an outpoint object.
 *
 * The arrays are public, so an entry is whatever a caller put there: a hole, a
 * `null`, an input rebuilt from JSON without its outpoint. Every field read
 * after this is range- or shape-checked where it is written, but reading a
 * field off something that is not an object never got that far — it escaped as
 * the engine's TypeError, outside the contract that everything thrown here is a
 * `DcrError`. Shared with the signature hash, which walks the same entries.
 */
export function assertTxInput(input: unknown, i: number, who: string): asserts input is TxInput {
  if (input === null || typeof input !== "object") {
    throw err("invalid-argument", who, `input ${i} must be an object, got ${typeName(input)}`);
  }
  const op: unknown = (input as { previousOutPoint?: unknown }).previousOutPoint;
  if (op === null || typeof op !== "object") {
    throw err("invalid-argument", who, `input ${i} outpoint must be an object, got ${typeName(op)}`);
  }
}

/** Throw unless `output` is an object; the output-side twin of {@link assertTxInput}. */
export function assertTxOutput(output: unknown, i: number, who: string): asserts output is TxOutput {
  if (output === null || typeof output !== "object") {
    throw err("invalid-argument", who, `output ${i} must be an object, got ${typeName(output)}`);
  }
}

/** A mutable Decred transaction. */
export class Transaction {
  version = DEFAULT_TX_VERSION;
  inputs: TxInput[] = [];
  outputs: TxOutput[] = [];
  lockTime = 0;
  expiry = 0;

  /**
   * Add an input. Witness fields default to the "unsigned/unknown" sentinels.
   *
   * The outpoint and signature script are copied, so a caller that reuses or
   * scrubs its own buffers afterwards cannot silently rewrite this transaction's
   * bytes — which would change its txid and invalidate every signature already
   * computed over it, with nothing to detect the change.
   */
  addInput(
    previousOutPoint: OutPoint,
    opts: Partial<Omit<TxInput, "previousOutPoint">> = {},
  ): this {
    if (previousOutPoint === null || typeof previousOutPoint !== "object") {
      throw err(
        "invalid-argument",
        "tx.addInput",
        `outpoint must be an object, got ${typeName(previousOutPoint)}`,
      );
    }
    if (!isBytes(previousOutPoint.hash)) {
      throw err(
        "invalid-argument",
        "tx.addInput",
        `outpoint hash must be a Uint8Array, got ${typeName(previousOutPoint.hash)}`,
      );
    }
    if (previousOutPoint.hash.length !== 32) {
      throw err(
        "bad-length",
        "tx.addInput",
        `outpoint hash must be 32 bytes, got ${previousOutPoint.hash.length}`,
      );
    }
    // dcrd types Tree as int8 and defines TxTreeUnknown = -1, but only Regular (0)
    // and Stake (1) are consensus-valid, and the unsigned writer would otherwise
    // reject anything else with a message about bytes rather than about the tree.
    // Parsing stays permissive (fromBytes accepts any byte, as dcrd's decoder
    // does); this is the construction path.
    if (previousOutPoint.tree !== TxTree.Regular && previousOutPoint.tree !== TxTree.Stake) {
      throw err(
        "out-of-range",
        "tx.addInput",
        `outpoint tree must be ${TxTree.Regular} (regular) or ${TxTree.Stake} (stake), ` +
          `got ${shown(previousOutPoint.tree)}`,
      );
    }
    // `valueIn` reaches `Writer.i64`, whose range test is a BigInt comparison and
    // so coerces its other operand instead of rejecting it. Checked at the
    // construction path too, where the caller still has the value in hand.
    //
    // `!= null` rather than `!== undefined`, so the guard agrees with the default
    // it guards: `opts.valueIn ?? NULL_VALUE_IN` below treats null and undefined
    // alike, so rejecting an explicit `null` made this option behave differently
    // from `sequence` and `blockHeight` beside it, and threw where 0.2.x returned
    // the documented default. JSON has no `undefined`, so an input rebuilt from
    // an RPC response is the ordinary way to arrive with a null here.
    if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
      throw err(
        "invalid-argument",
        "tx.addInput",
        `opts must be an object, got ${typeName(opts)}`,
      );
    }
    if (opts.valueIn != null && typeof opts.valueIn !== "bigint") {
      throw err(
        "invalid-argument",
        "tx.addInput",
        `valueIn must be a bigint, got ${typeName(opts.valueIn)}`,
      );
    }
    // Truthiness, to agree with the ternary below: `""` and `null` both already
    // meant "no signature script" and produced the same empty one, so rejecting
    // them would break a caller without making any byte safer. A *truthy* value
    // that is not bytes is the case that mattered — it reached `copyOf`.
    if (opts.signatureScript && !isBytes(opts.signatureScript)) {
      throw err(
        "invalid-argument",
        "tx.addInput",
        `signatureScript must be a Uint8Array, got ${typeName(opts.signatureScript)}`,
      );
    }
    this.inputs.push({
      previousOutPoint: {
        hash: copyOf(previousOutPoint.hash, 0, 32),
        index: previousOutPoint.index,
        tree: previousOutPoint.tree,
      },
      sequence: opts.sequence ?? MAX_SEQUENCE,
      valueIn: opts.valueIn ?? NULL_VALUE_IN,
      blockHeight: opts.blockHeight ?? NULL_BLOCK_HEIGHT,
      blockIndex: opts.blockIndex ?? NULL_BLOCK_INDEX,
      signatureScript: opts.signatureScript
        ? copyOf(opts.signatureScript, 0, opts.signatureScript.length)
        : new Uint8Array(0),
    });
    return this;
  }

  /** Add an output. The script is copied; see {@link addInput}. */
  addOutput(value: bigint, pkScript: Uint8Array, version = 0): this {
    // The value is checked as well as the script, because it ends up in
    // `Writer.i64`, whose bounds test is `v < -(1n << 63n) || v >= 1n << 63n` — a
    // BigInt relational comparison, which coerces the other operand rather than
    // refusing it. `""`, `" "` and `[]` all coerce to 0n, so an output the caller
    // asked to carry a value serialized, hashed and signed as a zero-atom output
    // and sent the whole input value to the miner as fee. The plain `number` that
    // looks like the riskier mistake is the one case that already threw.
    if (typeof value !== "bigint") {
      throw err(
        "invalid-argument",
        "tx.addOutput",
        `value must be a bigint, got ${typeName(value)}`,
      );
    }
    if (!isBytes(pkScript)) {
      throw err(
        "invalid-argument",
        "tx.addOutput",
        `pkScript must be a Uint8Array, got ${typeName(pkScript)}`,
      );
    }
    this.outputs.push({ value, version, pkScript: copyOf(pkScript, 0, pkScript.length) });
    return this;
  }

  private writeVersion(w: Writer, serType: TxSerializeType): void {
    w.u32(packVersion(this.version, serType));
  }

  private writePrefixBody(w: Writer): void {
    assertEntryList(this.inputs, "inputs", "tx");
    assertEntryList(this.outputs, "outputs", "tx");
    w.varInt(this.inputs.length);
    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i];
      assertTxInput(input, i, "tx");
      const op = input.previousOutPoint;
      if (!isBytes(op.hash)) {
        throw err("invalid-argument", "tx", `outpoint hash must be a Uint8Array, got ${typeName(op.hash)}`);
      }
      if (op.hash.length !== 32) throw err("bad-length", "tx", `outpoint hash must be 32 bytes, got ${op.hash.length}`);
      w.bytes(op.hash).u32(op.index).u8(op.tree).u32(input.sequence);
    }
    w.varInt(this.outputs.length);
    for (let i = 0; i < this.outputs.length; i++) {
      const out = this.outputs[i];
      assertTxOutput(out, i, "tx");
      w.i64(out.value).u16(out.version).varBytes(out.pkScript);
    }
    w.u32(this.lockTime).u32(this.expiry);
  }

  private writeWitnessBody(w: Writer): void {
    assertEntryList(this.inputs, "inputs", "tx");
    w.varInt(this.inputs.length);
    for (let i = 0; i < this.inputs.length; i++) {
      const input = this.inputs[i];
      assertTxInput(input, i, "tx");
      w.i64(input.valueIn)
        .u32(input.blockHeight)
        .u32(input.blockIndex)
        .varBytes(input.signatureScript);
    }
  }

  /** Serialize as prefix ‖ witness (the full form). */
  serialize(): Uint8Array {
    const w = new Writer();
    this.writeVersion(w, TxSerializeType.Full);
    this.writePrefixBody(w);
    this.writeWitnessBody(w);
    return w.finish();
  }

  /** Serialize the prefix only (no witness). This is what the txid hashes. */
  serializePrefix(): Uint8Array {
    const w = new Writer();
    this.writeVersion(w, TxSerializeType.NoWitness);
    this.writePrefixBody(w);
    return w.finish();
  }

  /** Serialize the witness only. */
  serializeWitness(): Uint8Array {
    const w = new Writer();
    this.writeVersion(w, TxSerializeType.OnlyWitness);
    this.writeWitnessBody(w);
    return w.finish();
  }

  /** Raw 32-byte prefix hash (internal byte order). */
  hash(): Uint8Array {
    const w = new Writer();
    this.writeVersion(w, TxSerializeType.NoWitness);
    this.writePrefixBody(w);
    return blake256(writerBytesView(w));
  }

  /** The transaction id (reversed-hex display form of the prefix hash). */
  txid(): string {
    return toHex(reverse(this.hash()));
  }

  private witnessHashBytes(): Uint8Array {
    const w = new Writer();
    this.writeVersion(w, TxSerializeType.OnlyWitness);
    this.writeWitnessBody(w);
    return blake256(writerBytesView(w));
  }

  /** The witness hash id (display form). */
  witnessTxid(): string {
    return toHex(reverse(this.witnessHashBytes()));
  }

  /** The full hash id: `blake256(prefixHash ‖ witnessHash)`, display form. */
  fullTxid(): string {
    const concat = new Uint8Array(64);
    concat.set(this.hash(), 0);
    concat.set(this.witnessHashBytes(), 32);
    return toHex(reverse(blake256(concat)));
  }

  /**
   * Parse a full (prefix ‖ witness) serialization.
   *
   * The declared input/output counts and per-script lengths are deliberately
   * **not** capped, where dcrd's `decodePrefix`, `decodeWitness`, and
   * `readScript` reject anything above `maxTxInPerMessage` (780336),
   * `maxTxOutPerMessage` (3728271), or `MaxMessagePayload` (32 MiB per script).
   * Those bounds exist because dcrd decodes from an `io.Reader` of unknown
   * length and allocates from declared counts/lengths *before* reading; here
   * the argument is a `Uint8Array` whose length is already the bound, and
   * nothing is pre-allocated from a declared count or length — `Reader` checks
   * every read against the bytes that remain, so an inflated count or length
   * fails at the first short read having allocated nothing. Blobs that parse
   * here and fail in dcrd include a script over 32 MiB or ~43 MiB+ declaring
   * more than 780336 inputs; all are over `MaxMessagePayload` (32 MiB) and
   * ~85x–115x mainnet `MaxTxSize` (393216 bytes) — neither relayable nor valid.
   * On a *truncated* blob both reject, only with different errors: dcrd's
   * `ErrTooManyTxs` / `ErrScriptTooLong` against this library's
   * `unexpected-end`.
   *
   * Cost is still linear in `bytes.length`, so cap the size of untrusted input at
   * the call site. dcrd's count limits would not help with that: 32 MiB holds
   * 818400 minimal prefix inputs and the cap is 780336, so a buffer at the wire
   * maximum stays under it.
   */
  static fromBytes(bytes: Uint8Array): Transaction {
    // `Reader` makes the same check, but would name itself rather than this.
    if (!isBytes(bytes)) {
      throw err("invalid-argument", "tx.fromBytes", `bytes must be a Uint8Array, got ${typeName(bytes)}`);
    }
    const r = new Reader(bytes);
    const versionWord = r.u32();
    const serType = (versionWord >>> 16) as TxSerializeType;
    if (serType !== TxSerializeType.Full) {
      throw err("invalid-argument", "tx.fromBytes", `expects the full serialization, got serialization type ${serType}`);
    }
    const tx = new Transaction();
    tx.version = versionWord & 0xffff;

    // Prefix.
    const numIn = r.varInt();
    const prefixes: OutPoint[] = [];
    const sequences: number[] = [];
    for (let i = 0; i < numIn; i++) {
      const hash = r.bytes(32);
      const index = r.u32();
      const tree = r.u8();
      const sequence = r.u32();
      prefixes.push({ hash, index, tree });
      sequences.push(sequence);
    }
    const numOut = r.varInt();
    for (let i = 0; i < numOut; i++) {
      const value = r.i64();
      const version = r.u16();
      const pkScript = r.varBytes();
      tx.outputs.push({ value, version, pkScript });
    }
    tx.lockTime = r.u32();
    tx.expiry = r.u32();

    // Witness.
    const numWit = r.varInt();
    if (numWit !== numIn) throw err("bad-length", "tx.fromBytes", `witness declares ${numWit} inputs, prefix declares ${numIn}`);
    for (let i = 0; i < numIn; i++) {
      const valueIn = r.i64();
      const blockHeight = r.u32();
      const blockIndex = r.u32();
      const signatureScript = r.varBytes();
      tx.inputs.push({
        previousOutPoint: prefixes[i]!,
        sequence: sequences[i]!,
        valueIn,
        blockHeight,
        blockIndex,
        signatureScript,
      });
    }
    if (r.remaining !== 0) throw err("trailing-bytes", "tx.fromBytes", `${r.remaining} byte(s) remain after the transaction`);
    return tx;
  }
}

/** Build an OutPoint from a txid *string* (reverses to internal byte order). */
export function outPointFromTxid(txid: string, index: number, tree = TxTree.Regular): OutPoint {
  if (typeof txid !== "string") {
    throw err("invalid-argument", "outPointFromTxid", `txid must be a string, got ${typeName(txid)}`);
  }
  if (!/^[0-9a-fA-F]{64}$/.test(txid)) {
    throw err("invalid-argument", "outPointFromTxid", "txid must be 64 hex characters");
  }
  const display = new Uint8Array(32);
  for (let i = 0; i < 32; i++) display[i] = parseInt(txid.slice(i * 2, i * 2 + 2), 16);
  return { hash: reverse(display), index, tree };
}
