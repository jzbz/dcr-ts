/**
 * Minimal Decred script support: opcode constants, canonical data pushes, the
 * standard payment-script and null-data (`OP_RETURN`) builders, and matching
 * classifiers.
 *
 * This is deliberately not a full script engine — it covers the templates a
 * wallet needs to build and recognise: P2PKH, P2SH, bare P2PK and `OP_RETURN`.
 *
 * Everything here reads and writes **version 0** scripts, and the classifiers
 * are handed only the bytes: they cannot see an output's script version, and
 * answer as though it were 0. An output of any other version can be spent by
 * anyone, so check `TxOutput.version === 0` before trusting what a classifier
 * says about it; SECURITY.md has the detail.
 */
import { err } from "./errors.js";
import { copyOfUnchecked, isBytes, shown, typeName } from "./bytes.js";
import { assertCompressedPubKey, assertEd25519PubKey } from "./keys.js";

// The opcodes referenced by this library. Decred's opcode table matches
// Bitcoin's for these; `OP_CHECKSIGALT` is a Decred addition for the Ed25519 /
// Schnorr signature suites.
export const OP = {
  OP_0: 0x00,
  DATA_20: 0x14,
  DATA_32: 0x20,
  DATA_33: 0x21,
  PUSHDATA1: 0x4c,
  PUSHDATA2: 0x4d,
  PUSHDATA4: 0x4e,
  OP_1NEGATE: 0x4f,
  OP_1: 0x51,
  OP_2: 0x52,
  OP_16: 0x60,
  RETURN: 0x6a,
  DUP: 0x76,
  EQUAL: 0x87,
  EQUALVERIFY: 0x88,
  HASH160: 0xa9,
  CHECKSIG: 0xac,
  CHECKSIGALT: 0xbe,
} as const;

/**
 * Largest a single stack element may be (dcrd `txscript.MaxScriptElementSize`).
 * dcrd rejects a bigger push both when building and at execution, so anything
 * over this can never run.
 */
export const MAX_SCRIPT_ELEMENT_SIZE = 2048;

/**
 * Largest payload allowed in a standard version-0 `OP_RETURN` null-data script
 * (dcrd `stdscript.MaxDataCarrierSizeV0`).
 */
export const MAX_DATA_CARRIER_SIZE = 256;

/**
 * Encode a canonical data push — the smallest valid encoding for `data`.
 *
 * "Smallest" includes the small-integer opcodes, which is a consensus rule and
 * not a policy one: dcrd's script engine applies `checkMinimalDataPush` to every
 * executed push with no verification flag gating it, so `OP_DATA_1 0x05` fails
 * where `OP_5` succeeds. A script built with a non-minimal push is unspendable.
 */
export function pushData(data: Uint8Array): Uint8Array {
  if (!isBytes(data)) {
    throw err("invalid-argument", "pushData", `data must be a Uint8Array, got ${typeName(data)}`);
  }
  const n = data.length;
  if (n > MAX_SCRIPT_ELEMENT_SIZE) {
    throw err(
      "element-too-large",
      "pushData",
      `${n} bytes exceeds MaxScriptElementSize (${MAX_SCRIPT_ELEMENT_SIZE})`,
    );
  }
  // The single-byte cases dcrd requires a dedicated opcode for. Mirrors
  // txscript/scriptbuilder.go addData.
  if (n === 1) {
    const b = data[0]!;
    if (b === 0) return Uint8Array.of(OP.OP_0);
    if (b >= 1 && b <= 16) return Uint8Array.of(OP.OP_1 + b - 1);
    if (b === 0x81) return Uint8Array.of(OP.OP_1NEGATE);
  }
  if (n < OP.PUSHDATA1) {
    const out = new Uint8Array(1 + n);
    out[0] = n;
    out.set(data, 1);
    return out;
  }
  if (n <= 0xff) {
    const out = new Uint8Array(2 + n);
    out[0] = OP.PUSHDATA1;
    out[1] = n;
    out.set(data, 2);
    return out;
  }
  // No OP_PUSHDATA4 branch: the MaxScriptElementSize check above caps `n` at
  // 2048, so a 4-byte length is never the minimal encoding. If that cap is ever
  // relaxed, this is where the branch goes back.
  const out = new Uint8Array(3 + n);
  out[0] = OP.PUSHDATA2;
  out[1] = n & 0xff;
  out[2] = (n >>> 8) & 0xff;
  out.set(data, 3);
  return out;
}

/**
 * Unchecked variant of {@link scriptParses} for internal callers that have
 * already proven `isBytes(script)`.
 *
 * @internal
 */
export function scriptParsesUnchecked(script: Uint8Array): boolean {
  let i = 0;
  while (i < script.length) {
    const op = script[i]!;
    if (op >= 0x01 && op <= 0x4b) {
      // OP_DATA_1..OP_DATA_75: the opcode byte plus exactly that many more.
      if (script.length - i < op + 1) return false;
      i += op + 1;
    } else if (op === OP.PUSHDATA1 || op === OP.PUSHDATA2 || op === OP.PUSHDATA4) {
      const lenSize = op === OP.PUSHDATA1 ? 1 : op === OP.PUSHDATA2 ? 2 : 4;
      if (script.length - (i + 1) < lenSize) return false;
      let dataLen = 0;
      for (let b = 0; b < lenSize; b++) dataLen |= script[i + 1 + b]! << (8 * b);
      // dcrd reads the length as a signed int32, so a 4-byte length with the
      // high bit set comes out negative and is rejected rather than treated as
      // enormous. JS `<<` yields int32, so this matches for free.
      if (dataLen < 0 || dataLen > script.length - (i + 1 + lenSize)) return false;
      i += 1 + lenSize + dataLen;
    } else {
      i += 1;
    }
  }
  return true;
}

/**
 * True when `script` tokenizes cleanly as a version-0 script — i.e. every data
 * push declares a length that actually fits.
 *
 * The equivalent of dcrd's `checkScriptParses`, which its exported
 * `CalcSignatureHash` runs before hashing. Signing against a script that does
 * not parse produces a signature over a message dcrd would refuse to compute,
 * so the resulting transaction can never be spent.
 *
 * This is a structural check only, not an execution one: it says nothing about
 * whether the opcodes are valid or the script would succeed.
 */
export function scriptParses(script: Uint8Array): boolean {
  return isBytes(script) && scriptParsesUnchecked(script);
}

/**
 * Reject a hash argument that is not a byte array at all.
 *
 * `length` alone cannot carry this: a 20-character string, a 20-element
 * `Array<number>` and a `Float64Array` all satisfy `.length === 20`, and
 * `Uint8Array.prototype.set` then coerces each element — a string yields twenty
 * zero bytes, i.e. a burn script that looks perfectly well-formed. The same
 * reasoning `isValidPrivateKey` records for keys.
 */
function assertHash160(hash160: Uint8Array, who: string): void {
  if (!isBytes(hash160)) {
    throw err("invalid-argument", who, `hash must be a Uint8Array, got ${typeName(hash160)}`);
  }
}

/** Build a P2PKH script: `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`. */
export function payToPubKeyHashScript(hash160: Uint8Array): Uint8Array {
  assertHash160(hash160, "payToPubKeyHash");
  if (hash160.length !== 20) throw err("bad-length", "payToPubKeyHash", `hash must be 20 bytes, got ${hash160.length}`);
  // Preallocate and `set` rather than spreading through a JS number array, which
  // measured several times slower. Scripts are built once per output, so this is
  // on the hot path for any wallet assembling many transactions.
  const out = new Uint8Array(25);
  out[0] = OP.DUP;
  out[1] = OP.HASH160;
  out[2] = OP.DATA_20;
  out.set(hash160, 3);
  out[23] = OP.EQUALVERIFY;
  out[24] = OP.CHECKSIG;
  return out;
}

/**
 * Build a P2PKH script for an alternative signature suite (Ed25519 = 1,
 * secp256k1 Schnorr = 2): `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY
 * <OP_1|OP_2> OP_CHECKSIGALT`. The signature type is pushed as a small integer.
 */
export function payToPubKeyHashAltScript(hash160: Uint8Array, sigType: 1 | 2): Uint8Array {
  assertHash160(hash160, "payToPubKeyHashAlt");
  if (hash160.length !== 20) throw err("bad-length", "payToPubKeyHashAlt", `hash must be 20 bytes, got ${hash160.length}`);
  if (sigType !== 1 && sigType !== 2) throw err("unsupported-signature-type", "payToPubKeyHashAlt", `sigType must be 1 or 2, got ${shown(sigType)}`);
  const out = new Uint8Array(26);
  out[0] = OP.DUP;
  out[1] = OP.HASH160;
  out[2] = OP.DATA_20;
  out.set(hash160, 3);
  out[23] = OP.EQUALVERIFY;
  out[24] = sigType === 1 ? OP.OP_1 : OP.OP_2;
  out[25] = OP.CHECKSIGALT;
  return out;
}

/** Build a P2SH script: `OP_HASH160 <20-byte hash> OP_EQUAL`. */
export function payToScriptHashScript(hash160: Uint8Array): Uint8Array {
  assertHash160(hash160, "payToScriptHash");
  if (hash160.length !== 20) throw err("bad-length", "payToScriptHash", `hash must be 20 bytes, got ${hash160.length}`);
  const out = new Uint8Array(23);
  out[0] = OP.HASH160;
  out[1] = OP.DATA_20;
  out.set(hash160, 2);
  out[22] = OP.EQUAL;
  return out;
}

/** Internal post-validation builder used when the caller has already checked the point. */
export function payToPubKeyScriptUnchecked(compressedPubKey: Uint8Array): Uint8Array {
  const out = new Uint8Array(35);
  out[0] = OP.DATA_33;
  out.set(compressedPubKey, 1);
  out[34] = OP.CHECKSIG;
  return out;
}

/**
 * Build a bare P2PK script: `<33-byte compressed pubkey> OP_CHECKSIG`.
 *
 * The key is validated as an actual curve point, not just measured. This is an
 * *output* script: paying to one built around arbitrary 33 bytes burns the coins,
 * because no signature can ever satisfy an `OP_CHECKSIG` whose key does not
 * parse. dcrd cannot express this — its constructor takes a parsed public key.
 */
export function payToPubKeyScript(compressedPubKey: Uint8Array): Uint8Array {
  assertCompressedPubKey(compressedPubKey, "payToPubKey");
  return payToPubKeyScriptUnchecked(compressedPubKey);
}

/** Internal post-validation builder for alternative-suite P2PK scripts. */
export function payToPubKeyAltScriptUnchecked(pubKey: Uint8Array, sigType: 1 | 2): Uint8Array {
  if (sigType === 1) {
    const out = new Uint8Array(35);
    out[0] = OP.DATA_32;
    out.set(pubKey, 1);
    out[33] = OP.OP_1;
    out[34] = OP.CHECKSIGALT;
    return out;
  }
  const out = new Uint8Array(36);
  out[0] = OP.DATA_33;
  out.set(pubKey, 1);
  out[34] = OP.OP_2;
  out[35] = OP.CHECKSIGALT;
  return out;
}

/**
 * Build a pay-to-pubkey script for an alternative signature suite.
 *
 * Ed25519 takes a 32-byte key: `<32-byte pubkey> OP_1 OP_CHECKSIGALT`.
 * secp256k1 Schnorr takes a 33-byte compressed key:
 * `<33-byte pubkey> OP_2 OP_CHECKSIGALT`.
 *
 * The suite is pushed as a small integer, exactly as in
 * {@link payToPubKeyHashAltScript}.
 */
export function payToPubKeyAltScript(pubKey: Uint8Array, sigType: 1 | 2): Uint8Array {
  if (sigType === 1) {
    // The same check `pubKeyEd25519Address` applies, as the secp256k1 arm below
    // gets its own from `assertCompressedPubKey`; without it the Ed25519 arm is
    // the one payment builder that will hand back an unspendable output.
    assertEd25519PubKey(pubKey, "payToPubKeyAlt");
    return payToPubKeyAltScriptUnchecked(pubKey, 1);
  }
  if (sigType !== 2) throw err("unsupported-signature-type", "payToPubKeyAlt", `sigType must be 1 or 2, got ${shown(sigType)}`);
  assertCompressedPubKey(pubKey, "payToPubKeyAlt");
  return payToPubKeyAltScriptUnchecked(pubKey, 2);
}

function isPayToPubKeyHashUnchecked(script: Uint8Array): boolean {
  return (
    script.length === 25 &&
    script[0] === OP.DUP &&
    script[1] === OP.HASH160 &&
    script[2] === OP.DATA_20 &&
    script[23] === OP.EQUALVERIFY &&
    script[24] === OP.CHECKSIG
  );
}

function isPayToScriptHashUnchecked(script: Uint8Array): boolean {
  return (
    script.length === 23 &&
    script[0] === OP.HASH160 &&
    script[1] === OP.DATA_20 &&
    script[22] === OP.EQUAL
  );
}

/** True when `script` is a canonical version-0 P2PKH template. */
export function isPayToPubKeyHash(script: Uint8Array): boolean {
  return isBytes(script) && isPayToPubKeyHashUnchecked(script);
}

/** True when `script` is a canonical version-0 P2SH template. */
export function isPayToScriptHash(script: Uint8Array): boolean {
  return isBytes(script) && isPayToScriptHashUnchecked(script);
}

/**
 * Extract the 20-byte hash from a P2PKH or P2SH script, or `null`.
 *
 * Note this deliberately loses *which* template matched, and the two need
 * different addresses — use {@link classifyScript} when that matters, or the
 * hash will be encoded as the wrong address kind.
 */
export function extractHash160(script: Uint8Array): Uint8Array | null {
  if (!isBytes(script)) return null;
  if (isPayToPubKeyHashUnchecked(script)) return copyOfUnchecked(script, 3, 20);
  if (isPayToScriptHashUnchecked(script)) return copyOfUnchecked(script, 2, 20);
  return null;
}

/** What {@link classifyScript} recognises. */
export type ScriptKind =
  | "pubkeyhash-ecdsa"
  | "pubkeyhash-ed25519"
  | "pubkeyhash-schnorr"
  | "scripthash";

/**
 * Unchecked variant of {@link classifyScript} for internal callers that have
 * already validated `isBytes(script)`.
 *
 * @internal
 */
export function classifyScriptUnchecked(
  script: Uint8Array,
): { kind: ScriptKind; hash: Uint8Array } | null {
  if (isPayToPubKeyHashUnchecked(script)) {
    return { kind: "pubkeyhash-ecdsa", hash: copyOfUnchecked(script, 3, 20) };
  }
  if (isPayToScriptHashUnchecked(script)) {
    return { kind: "scripthash", hash: copyOfUnchecked(script, 2, 20) };
  }
  if (
    script.length === 26 &&
    script[0] === OP.DUP &&
    script[1] === OP.HASH160 &&
    script[2] === OP.DATA_20 &&
    script[23] === OP.EQUALVERIFY &&
    script[25] === OP.CHECKSIGALT
  ) {
    if (script[24] === OP.OP_1) {
      return { kind: "pubkeyhash-ed25519", hash: copyOfUnchecked(script, 3, 20) };
    }
    if (script[24] === OP.OP_2) {
      return { kind: "pubkeyhash-schnorr", hash: copyOfUnchecked(script, 3, 20) };
    }
  }
  return null;
}

/**
 * Classify a version-0 payment script and return its 20-byte hash.
 *
 * {@link extractHash160} returns a bare hash for either the P2PKH or the P2SH
 * template, so a caller labelling outputs by address has no way to tell which
 * encoder to use — and picking wrong produces a completely different, valid
 * address for the same script. This keeps the kind attached. Also recognises the
 * two `OP_CHECKSIGALT` templates the library can build, which nothing could
 * classify before.
 */
export function classifyScript(script: Uint8Array): { kind: ScriptKind; hash: Uint8Array } | null {
  if (!isBytes(script)) return null;
  return classifyScriptUnchecked(script);
}

/**
 * Build a standard version-0 provably-pruneable `OP_RETURN` script carrying
 * `data` (dcrd `stdscript.ProvablyPruneableScriptV0`).
 *
 * `data` must be at most {@link MAX_DATA_CARRIER_SIZE} (256) bytes and is
 * pushed with the canonical opcode from {@link pushData}. Note that both `[]`
 * and `[0x00]` encode as `OP_RETURN OP_0`, matching dcrd's `ScriptBuilder`, so
 * {@link extractNullData} decodes both back to an empty `Uint8Array`.
 */
export function nullDataScript(data: Uint8Array): Uint8Array {
  if (!isBytes(data)) {
    throw err("invalid-argument", "nullDataScript", `data must be a Uint8Array, got ${typeName(data)}`);
  }
  if (data.length > MAX_DATA_CARRIER_SIZE) {
    throw err(
      "element-too-large",
      "nullDataScript",
      `${data.length} bytes exceeds MaxDataCarrierSize (${MAX_DATA_CARRIER_SIZE})`,
    );
  }
  const pushed = pushData(data);
  const out = new Uint8Array(1 + pushed.length);
  out[0] = OP.RETURN;
  out.set(pushed, 1);
  return out;
}

/**
 * Validate a standard version-0 `OP_RETURN` null-data script without allocating.
 *
 * Encodes the match into one integer:
 * - `-1`: not a valid null-data script
 * - `0`: empty payload (bare `OP_RETURN` or `OP_RETURN OP_0`)
 * - `1`: single-byte `0x81` (`OP_RETURN OP_1NEGATE`)
 * - `2..17`: single-byte `1..16` (`OP_RETURN OP_1..OP_16`)
 * - `>= 0x20000`: `(offset << 16) | length` slice in `script`
 */
function matchNullData(script: Uint8Array): number {
  if (!isBytes(script) || script.length < 1 || script[0] !== OP.RETURN) return -1;
  if (script.length === 1) return 0;

  const op = script[1]!;
  if (op === OP.OP_0) {
    return script.length === 2 ? 0 : -1;
  }
  if (op === OP.OP_1NEGATE) {
    return script.length === 2 ? 1 : -1;
  }
  if (op >= OP.OP_1 && op <= OP.OP_16) {
    return script.length === 2 ? op - 0x50 + 1 : -1;
  }
  if (op >= 0x01 && op <= 0x4b) {
    if (script.length !== 2 + op) return -1;
    // Matches dcrd's isCanonicalPushV0: a single byte 0..16 must use OP_0 or OP_1..OP_16.
    if (op === 1 && script[2]! <= 16) return -1;
    return (2 << 16) | op;
  }
  if (op === OP.PUSHDATA1) {
    if (script.length < 3) return -1;
    const len = script[2]!;
    if (len < OP.PUSHDATA1 || script.length !== 3 + len) return -1;
    return (3 << 16) | len;
  }
  if (op === OP.PUSHDATA2) {
    if (script.length < 4) return -1;
    const len = script[2]! | (script[3]! << 8);
    if (len <= 0xff || len > MAX_DATA_CARRIER_SIZE || script.length !== 4 + len) return -1;
    return (4 << 16) | len;
  }
  // OP_PUSHDATA4 (canonical only above 65535 > MAX_DATA_CARRIER_SIZE),
  // OP_RESERVED (0x50), and every opcode above OP_16 are rejected.
  return -1;
}

/**
 * Extract the payload from a standard version-0 `OP_RETURN` null-data script,
 * or `null` if the script is not one.
 *
 * Enforces dcrd's canonical single-push rule (`stdscript.IsNullDataScriptV0`):
 * either a bare `OP_RETURN` (empty payload) or `OP_RETURN` followed by exactly
 * one canonical data push of at most {@link MAX_DATA_CARRIER_SIZE} (256) bytes,
 * with no trailing opcodes. One deliberate fail-closed divergence from dcrd:
 * `OP_RETURN OP_RESERVED` (`0x6a 0x50`) is rejected here because `OP_RESERVED`
 * carries no data, whereas dcrd's `isCanonicalPushV0` accepts any opcode up to
 * `OP_16`.
 *
 * Returns a fresh copy so mutating `script` afterwards cannot alias the
 * extracted bytes.
 */
export function extractNullData(script: Uint8Array): Uint8Array | null {
  const m = matchNullData(script);
  if (m < 0) return null;
  if (m === 0) return new Uint8Array(0);
  if (m === 1) return Uint8Array.of(0x81);
  if (m <= 17) return Uint8Array.of(m - 1);
  return copyOfUnchecked(script, m >>> 16, m & 0xffff);
}

/**
 * True when `script` is a standard version-0 `OP_RETURN` null-data script
 * carrying at most {@link MAX_DATA_CARRIER_SIZE} (256) bytes.
 *
 * Equivalent to `extractNullData(script) !== null`.
 */
export function isNullDataScript(script: Uint8Array): boolean {
  return matchNullData(script) >= 0;
}
