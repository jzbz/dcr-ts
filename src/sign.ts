/**
 * Transaction input signing for P2PKH (secp256k1 ECDSA, SigHashAll and friends).
 *
 * Signatures are deterministic (RFC 6979) and low-S normalised, matching dcrd
 * exactly — the same key and signature hash produce byte-identical DER. The
 * signature script for a P2PKH input is `<DER-sig ‖ hashType> <pubkey>`.
 */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { err } from "./errors.js";
import { isBytes, shown, typeName } from "./bytes.js";
import { assertPrivateKey, assertPubKey, CURVE_ORDER, publicKeyFromPrivate } from "./keys.js";
import { pushData } from "./script.js";
import {
  assertSignableSigHashType,
  assertTransaction,
  calcSignatureHash,
  sigHashPrefixAll,
  SigHashType,
} from "./sighash.js";
import type { Transaction } from "./tx.js";

/**
 * Throw unless `hash` is exactly 32 bytes.
 *
 * Both `@noble` and dcrd reduce the hash to a scalar with no length check, and
 * they agree byte-for-byte on what that produces — so this is not a divergence
 * in the signatures either side emits, it is a hazard both share. It bites
 * because the reduction is not injective:
 *
 * - a short hash signs identically to itself left-padded with zeros to 32 bytes
 *   (`sign(h31)` and `sign(0x00 ‖ h31)` are the same DER bytes), and
 * - a long hash is silently truncated to its first 32 bytes.
 *
 * So a caller who passes a mis-sliced buffer gets a valid signature committing
 * to a *different* message than the one they hold, with nothing raising. dcrd
 * needs no guard because its type system is the guard: `chainhash.Hash` is
 * `[32]byte` and the only thing that ever reaches `ecdsa.Sign` is a BLAKE-256
 * output. A `Uint8Array` carries no length in its type, so the check is explicit
 * here — the same reason {@link assertPrivateKey} exists.
 */
function assertHash32(hash: Uint8Array, who: string): void {
  if (!isBytes(hash)) {
    throw err("invalid-argument", who, "signature hash must be a Uint8Array");
  }
  if (hash.length !== 32) {
    throw err("bad-length", who, `signature hash must be 32 bytes, got ${hash.length}`);
  }
}

/** DER-encode a deterministic low-S ECDSA signature over a 32-byte hash. */
export function signHash(hash: Uint8Array, privateKey: Uint8Array): Uint8Array {
  assertHash32(hash, "signHash");
  assertPrivateKey(privateKey, "signHash");
  // `prehash: false` is load-bearing: `@noble` 2.x defaults to running SHA-256
  // over the message first, so without it this signs `sha256(hash)` — a
  // valid-looking signature over the wrong message, which dcrd rejects. So is
  // `format: "der"`, since the default is the 64-byte compact form. `lowS: true`
  // is the default as well, and is stated because dcrd's engine requires it.
  return secp256k1.sign(hash, privateKey, { prehash: false, lowS: true, format: "der" });
}

/**
 * Verify a **DER** signature over a 32-byte hash against a public key.
 *
 * Strictly DER, and low-S. `@noble`'s `verify` does not hold that line itself:
 * 1.x fell back to the 64-byte compact `r ‖ s` encoding when DER parsing failed,
 * and 2.x decodes compact unless told otherwise. So without parsing the DER
 * ourselves first this would accept a signature encoding dcrd's script engine
 * rejects — a co-signer or hardware device emitting compact signatures would
 * pass local validation and then fail consensus.
 */
export function verifyHash(
  hash: Uint8Array,
  derSignature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  // Before the try, and thrown rather than returned as `false`: a wrong-length
  // hash is a caller bug, not a failed verification, and `false` would hide the
  // one case that matters — a 31-byte hash verifies against a signature over its
  // zero-padded 32-byte form, so `true` here would attest to the wrong message.
  assertHash32(hash, "verifyHash");
  // `@noble` 1.x's verify accepted a hex *string* as the key, so this attested
  // to a key the caller was not holding as bytes — and answered `true` for a
  // value `isValidPublicKey` answers `false` for. 2.x refuses the string itself,
  // but inside the `try` below, where it would turn into a quiet `false`. Thrown
  // rather than returned as `false` for the same reason the hash is: a
  // wrong-typed key is a caller bug, not a failed verification.
  if (!isBytes(derSignature)) {
    throw err(
      "invalid-argument",
      "verifyHash",
      `signature must be a Uint8Array, got ${typeName(derSignature)}`,
    );
  }
  if (!isBytes(publicKey)) {
    throw err("invalid-argument", "verifyHash", `public key must be a Uint8Array, got ${typeName(publicKey)}`);
  }
  try {
    const sig = secp256k1.Signature.fromBytes(derSignature, "der");
    // Require the *canonical* DER encoding, matching dcrd's
    // IsStrictSignatureEncoding: re-encoding a parsed signature is canonical, so
    // any padding or non-minimal length in the input shows up as a mismatch.
    // Also deliberately redundant at `@noble` 1.9.7 and 2.4.0: their DER parsers
    // (`fromDER`, now `fromBytes(…, "der")`) already reject unnecessary leading
    // zeros, long-form and indefinite lengths, and trailing bytes, so no input
    // reaching here re-encodes differently — this comparison has no test that
    // can kill it in isolation. It is kept as the backstop for exactly that
    // dependency behaviour changing, since dcrd's `IsStrictSignatureEncoding` is
    // a consensus rule and a loosened parser upstream would silently make this
    // library accept signatures dcrd rejects.
    const canonical = sig.toBytes("der");
    if (canonical.length !== derSignature.length) return false;
    for (let i = 0; i < canonical.length; i++) {
      if (canonical[i] !== derSignature[i]) return false;
    }
    // Same again: `{ lowS: true }` on the verify below enforces this too, so
    // this line alone cannot be mutation-killed. Stated here so the rule is
    // visible at the point the signature is inspected rather than buried in an
    // options object, and so removing the option does not silently drop it.
    if (sig.hasHighS()) return false;
    // Verify from the parsed signature's 64-byte compact form, the encoding
    // `verify` decodes by default. `prehash: false` for the reason it is on
    // `signHash`: without it every valid signature answers `false`.
    return secp256k1.verify(sig.toBytes("compact"), hash, publicKey, { prehash: false, lowS: true });
  } catch {
    return false;
  }
}

/**
 * Produce the raw signature for input `idx`: the DER signature over the Decred
 * signature hash with the one-byte hash type appended (as it appears in a
 * signature script and in a signature stack element).
 */
export function rawTxInSignature(
  tx: Transaction,
  idx: number,
  subScript: Uint8Array,
  hashType: SigHashType | number,
  privateKey: Uint8Array,
  cachedPrefix?: Uint8Array,
): Uint8Array {
  // Only the six hash types dcrd's engine accepts can produce a spendable input.
  // calcSignatureHash still computes a hash for other byte values, matching
  // dcrd's split between hashing and validation, but there is no reason to hand
  // back a signature that cannot be redeemed.
  assertSignableSigHashType(hashType);
  const hash = calcSignatureHash(subScript, hashType, tx, idx, cachedPrefix);
  const der = signHash(hash, privateKey);
  const out = new Uint8Array(der.length + 1);
  out.set(der);
  out[der.length] = hashType & 0xff;
  return out;
}

/**
 * Build the full P2PKH signature script for input `idx`:
 * `push(<DER-sig ‖ hashType>) push(<pubkey>)`.
 */
export function signatureScript(
  tx: Transaction,
  idx: number,
  subScript: Uint8Array,
  hashType: SigHashType | number,
  privateKey: Uint8Array,
  compressed = true,
  cachedPrefix?: Uint8Array,
): Uint8Array {
  const rawSig = rawTxInSignature(tx, idx, subScript, hashType, privateKey, cachedPrefix);
  return assembleSignatureScript(rawSig, publicKeyFromPrivate(privateKey, compressed));
}

/**
 * Convert a 64-byte compact ECDSA signature (`r ‖ s`, big-endian) into the
 * canonical low-S BIP-66 DER encoding required by dcrd.
 *
 * Intended for external signers (threshold/MPC ceremonies, HSMs, hardware
 * wallets) that sign a Decred signature hash from {@link calcSignatureHash} and
 * return raw 64-byte `(r, s)` pairs rather than DER. A high-S signature
 * (`s > n/2`) is normalised to `n - s` before DER encoding, because dcrd's
 * script engine rejects high-S unconditionally.
 */
export function compactSignatureToDer(compactSignature: Uint8Array): Uint8Array {
  if (!isBytes(compactSignature)) {
    throw err(
      "invalid-argument",
      "compactSignatureToDer",
      `compact signature must be a Uint8Array, got ${typeName(compactSignature)}`,
    );
  }
  if (compactSignature.length !== 64) {
    throw err(
      "bad-length",
      "compactSignatureToDer",
      `compact signature must be 64 bytes, got ${compactSignature.length}`,
    );
  }
  let sig: ReturnType<typeof secp256k1.Signature.fromBytes>;
  try {
    sig = secp256k1.Signature.fromBytes(compactSignature, "compact");
  } catch {
    throw err(
      "invalid-signature",
      "compactSignatureToDer",
      "signature r and s must each be in 1..n-1",
    );
  }
  const lowS = sig.hasHighS() ? new secp256k1.Signature(sig.r, CURVE_ORDER - sig.s) : sig;
  return lowS.toBytes("der");
}

/**
 * Build a P2PKH signature script (`push(<DER-sig ‖ hashType>) push(<pubkey>)`)
 * from an external 64-byte compact ECDSA signature (`r ‖ s`) and its public key.
 *
 * Normalises high-S to low-S, encodes canonical BIP-66 DER via
 * {@link compactSignatureToDer}, appends `hashType`, and validates both
 * `hashType` (one of the six hash types dcrd accepts) and `publicKey` (33-byte
 * compressed or 65-byte uncompressed secp256k1 curve point). Callers that want
 * to check the signature locally before broadcast can pass the output of
 * {@link compactSignatureToDer} to {@link verifyHash}.
 */
export function signatureScriptFromCompact(
  compactSignature: Uint8Array,
  publicKey: Uint8Array,
  hashType: SigHashType | number = SigHashType.All,
): Uint8Array {
  assertSignableSigHashType(hashType);
  assertPubKey(publicKey, "signatureScriptFromCompact");
  const der = compactSignatureToDer(compactSignature);
  const rawSig = new Uint8Array(der.length + 1);
  rawSig.set(der);
  rawSig[der.length] = hashType & 0xff;
  return assembleSignatureScript(rawSig, publicKey);
}

/**
 * `push(<DER-sig ‖ hashType>) push(<pubkey>)`, the two pushes of a P2PKH
 * signature script.
 *
 * The one place those bytes are assembled, for {@link signatureScript} and for
 * {@link signP2PKHInputs}, which differ only in where the public key comes
 * from.
 */
function assembleSignatureScript(rawSig: Uint8Array, pubKey: Uint8Array): Uint8Array {
  const a = pushData(rawSig);
  const b = pushData(pubKey);
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/**
 * The public keys one {@link signP2PKHInputs} call has derived so far, looked up
 * by private key.
 *
 * Deriving a public key is a base-point multiplication — the same order of work
 * as the signature it sits beside — and it depends on nothing but the key bytes
 * and the `compressed` flag. A batch that spends several outputs of one address
 * asked for the same answer once per input. Measured on Node.js, x86_64 Linux:
 * 250 inputs under one key 121 ms -> 66 ms, 1000 inputs 485 ms -> 263 ms
 * (1.8x); with every key distinct, 0.99x to 1.01x, which is inside the
 * run-to-run spread.
 *
 * The scope is one call, on purpose. The table holds references to the caller's
 * own key arrays and is unreachable when the call returns: it makes no copy of
 * a private key, builds no string from one, and keeps nothing between calls.
 * Entries are matched by the key's bytes rather than by object, so the same key
 * held in two buffers is still one key, and bucketed by a 32-bit mix of those
 * bytes so that a batch of distinct keys costs one lookup per input instead of
 * a comparison against every key before it.
 *
 * Matching by bytes reads the remembered array again, so it assumes what is
 * true of every ordinary call: a key array does not change while the call
 * runs. Only code run from inside the call — an accessor on a later entry —
 * could rewrite an earlier entry's array, and the script built from the
 * mismatch would fail verification rather than sign for the wrong key.
 *
 * `privateKey` must already be proven a usable 32-byte key, which
 * `rawTxInSignature` has done by the time this is asked.
 */
function publicKeyMemo(): (privateKey: Uint8Array, compressed: boolean) => Uint8Array {
  const buckets = new Map<number, Array<{ key: Uint8Array; compressed: boolean; pubKey: Uint8Array }>>();
  return (privateKey, compressed) => {
    // Anything but a boolean is refused by `publicKeyFromPrivate`, with its
    // typed error; asked here first, so a repeated key cannot be the way a bad
    // flag gets past it.
    if (typeof compressed !== "boolean") return publicKeyFromPrivate(privateKey, compressed);
    let mix = compressed ? 1 : 2;
    for (let i = 0; i < 32; i++) mix = (Math.imul(mix, 31) + privateKey[i]!) | 0;
    let bucket = buckets.get(mix);
    if (bucket === undefined) {
      bucket = [];
      buckets.set(mix, bucket);
    }
    for (const seen of bucket) {
      if (seen.compressed === compressed && sameKey(seen.key, privateKey)) return seen.pubKey;
    }
    const pubKey = publicKeyFromPrivate(privateKey, compressed);
    bucket.push({ key: privateKey, compressed, pubKey });
    return pubKey;
  };
}

/** True when two 32-byte keys hold the same bytes. */
function sameKey(a: Uint8Array, b: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Sign input `idx` in place: compute and assign its P2PKH signature script.
 * Returns the signed transaction for chaining.
 *
 * For a transaction with several inputs prefer {@link signP2PKHInputs}, which
 * reuses one prefix hash instead of recomputing it per input.
 */
export function signP2PKHInput(
  tx: Transaction,
  idx: number,
  subScript: Uint8Array,
  privateKey: Uint8Array,
  hashType: SigHashType | number = SigHashType.All,
  compressed = true,
): Transaction {
  assertTransaction(tx, "signP2PKHInput");
  const script = signatureScript(
    tx,
    idx,
    subScript,
    hashType,
    privateKey,
    compressed,
  );
  tx.inputs[idx]!.signatureScript = script;
  return tx;
}

/** One input to sign, for {@link signP2PKHInputs}. */
export interface P2PKHInputToSign {
  /** Index into `tx.inputs`. */
  idx: number;
  /** The script being satisfied — the prevout pkScript for P2PKH. */
  subScript: Uint8Array;
  privateKey: Uint8Array;
  /** Serialize the public key compressed (the default). */
  compressed?: boolean;
}

/**
 * Sign several P2PKH inputs in place, reusing one prefix hash.
 *
 * `calcSignatureHash` re-serializes and re-hashes the whole transaction prefix on
 * every call — every outpoint and every output script — which is the dominant
 * cost for a transaction with many inputs. Under `SigHashAll` without
 * `AnyOneCanPay` that half is input-independent, so it is computed once here and
 * reused, which is what dcrd's `cachedPrefix` parameter is for.
 *
 * This lowers the constant, not the exponent: the witness preimage still spans
 * one `0x00` empty-script varint byte per unsigned input and is hashed per
 * call, so signing stays O(N²). The gain on the hashing is large and end to end
 * it is small, because ECDSA dominates; README.md, under "Signing several
 * inputs", has the measured figures.
 *
 * The batch also derives each distinct private key's public key once, however
 * many entries carry that key. That is the larger saving when keys repeat —
 * one elliptic-curve multiplication per repeated entry — and nothing when
 * every key is different. It is the one way a batch differs from signing one
 * at a time that is observable at all: `@noble` draws from the CSPRNG on every
 * such multiplication, so a batch that repeats a key makes fewer draws. The
 * signature scripts are the same bytes either way.
 *
 * Every `idx` in `toSign` must be distinct. A repeat is rejected with
 * `invalid-argument` before anything is written, because letting the later entry
 * win silently dropped a signing the caller asked for; see the comment on the
 * check itself.
 *
 * All or nothing: if any entry is refused — a bad index, key or subScript — the
 * call throws and no input's signature script has changed.
 *
 * The prefix hash is taken **before** any signature script is assigned, which is
 * also why this is correct: the prefix commits to no witness data, so writing
 * signature scripts cannot invalidate it. For other hash types the cache is
 * ignored and each input is hashed independently, so passing one is always safe.
 */
export function signP2PKHInputs(
  tx: Transaction,
  toSign: readonly P2PKHInputToSign[],
  hashType: SigHashType | number = SigHashType.All,
): Transaction {
  assertSignableSigHashType(hashType);
  assertTransaction(tx, "signP2PKHInputs");
  // Proven an array of entries before it is read. The loop below used to be a
  // `for…of`, which walked any iterable: `""` signed nothing and returned the
  // transaction as though it were done, and a string's characters destructured
  // to entries with no `idx`. Building every script before assigning any made
  // it a `.map`, which a string does not have, so the same `""` became a bare
  // TypeError — as `null` or a plain object already were.
  if (!Array.isArray(toSign)) {
    throw err("invalid-argument", "signP2PKHInputs", `toSign must be an array, got ${typeName(toSign)}`);
  }
  for (const [i, entry] of toSign.entries()) {
    if (typeof entry !== "object" || entry === null) {
      throw err("invalid-argument", "signP2PKHInputs", `toSign[${i}] must be an object, got ${typeName(entry)}`);
    }
  }
  // A repeated `idx` used to let the last entry win: the earlier signature was
  // computed and thrown away, and the input the caller meant to cover with the
  // mistyped entry kept its empty signature script — N signings asked for, N-1
  // delivered, and nothing to notice it by, since the return value is the
  // transaction rather than a per-input result. The outcome is fail-closed (the
  // overwritten input is unspendable and the network rejects it), which is why
  // this reports the caller's mistake rather than repairing it.
  //
  // `readonly P2PKHInputToSign[]` cannot express distinctness, exactly as a
  // `Uint8Array` carries no length in its type — the reason {@link assertHash32}
  // exists above for the neighbouring caller mistake. The cost is a set of N
  // numbers, measured at 0.014% of signing time at 100 inputs and a fraction of
  // the `scriptParses` check this path already pays per input.
  //
  // Checked before the prefix is taken, the cheapest place to refuse.
  const seen = new Set<number>();
  for (const { idx } of toSign) {
    if (seen.has(idx)) {
      throw err(
        "invalid-argument",
        "signP2PKHInputs",
        `input index ${shown(idx)} is listed more than once`,
      );
    }
    seen.add(idx);
  }
  // Only SigHashAll without AnyOneCanPay uses the cached prefix; skip it for
  // other hash types and empty batches so no unused prefix hash is computed.
  const cachedPrefix =
    toSign.length > 0 && hashType === SigHashType.All ? sigHashPrefixAll(tx) : undefined;
  // Every script is built before any is assigned. Assigning as each was built
  // left a batch refused at entry k with entries 0..k-1 signed and the rest not
  // — a state no successful call produces, which a caller who caught the error
  // and kept the transaction could not tell from a finished one. The order
  // cannot change a signature: the prefix commits to no witness data, and the
  // witness half commits only to the signed input's own subScript, never to
  // another input's signature script.
  const publicKeyFor = publicKeyMemo();
  const scripts = toSign.map(({ idx, subScript, privateKey, compressed = true }) => {
    // Deliberately the same two steps the single-input path takes, in the same
    // order — sign, then the public key — through the same `rawTxInSignature`
    // and the same assembly. This loop once inlined its own copy of both, which
    // left two hand-synced copies of consensus byte assembly in one file. The
    // one difference now is that a key this call has already met is not
    // multiplied out again; see `publicKeyMemo`. The signature is made first,
    // so every check `signatureScript` would make on this entry has been made
    // by the time the key is looked up.
    const rawSig = rawTxInSignature(tx, idx, subScript, hashType, privateKey, cachedPrefix);
    return assembleSignatureScript(rawSig, publicKeyFor(privateKey, compressed));
  });
  // `rawTxInSignature` has proven every index against `tx.inputs` by now.
  toSign.forEach(({ idx }, i) => {
    tx.inputs[idx]!.signatureScript = scripts[i]!;
  });
  return tx;
}
