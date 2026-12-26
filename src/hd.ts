/**
 * BIP32 hierarchical-deterministic keys, Decred serialization.
 *
 * The serialized form uses Decred's four-byte version identifiers
 * (`dprv`/`dpub` on mainnet, `tprv`/`tpub` on testnet, …) and the
 * double-BLAKE-256 base58check checksum. Both private (signer) and public
 * (watch-only) derivation are supported.
 *
 * The seed → master-key HMAC still keys on the literal string "Bitcoin seed",
 * which Decred kept for compatibility.
 *
 * # Hardened derivation is not plain BIP32
 *
 * Decred also differs in the hardened child function, and the difference is
 * load-bearing. dcrd's `hdkeychain` strips leading zero bytes from a derived
 * private key and carries the shortened string into the next hardened HMAC
 * (`hdkeychain/extendedkey.go`):
 *
 * > Note that per [BIP32] this should be the fully zero-padded 32-bytes,
 * > however, the Decred variation strips leading zeros for legacy reasons and
 * > changing it now would break derivation for a lot of Decred wallets that
 * > rely on this behavior.
 *
 * So for a parent scalar with a leading zero byte the hardened HMAC input is
 * `0x00 ‖ key31 ‖ 0x00 ‖ ser32(i)` rather than BIP32's
 * `0x00 ‖ 0x00 ‖ key31 ‖ ser32(i)` — the same length, different bytes, and
 * every descendant diverges. Roughly 1 seed in 128 is affected on a BIP44 path (two hardened
 * levels below the master, each with a 1/256 chance); measured 0.8-0.9% over
 * 20,000 seeds.
 *
 * dcrd exposes both (`Child` legacy, `ChildBIP32Std` strict) and dcrwallet uses
 * the legacy one for the entire wallet path, so {@link ExtendedKey.derive} and
 * {@link ExtendedKey.derivePath} are the Decred variant. Strict BIP32 is
 * available as {@link ExtendedKey.deriveBip32Std} /
 * {@link ExtendedKey.derivePathBip32Std}.
 *
 * Getting this wrong is silent: a signer that derived strictly would show a user
 * restoring their Decrediton seed a different, empty wallet, with coins sent to
 * its addresses invisible to every other Decred wallet holding the same phrase.
 *
 * Two consequences worth knowing:
 *
 * - **Public (non-hardened) derivation is unaffected** — there is no private key
 *   to strip, and a stripped scalar has the same value and therefore the same
 *   public key. An account `dpub` and every address below it agree between the
 *   two variants.
 * - **The stripped state does not survive serialization.** dcrd pads the scalar
 *   back to 32 bytes in the extended-key string, so a key round-tripped through
 *   `dprv` derives strictly from then on — in dcrd too, which this mirrors.
 *   Only hardened steps are affected, and in BIP44 the deepest hardened level is
 *   the account key, so this rarely shows up in practice.
 */
import { err } from "./errors.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { checkDecode, checkEncode, maxBase58Length } from "./base58.js";
import { copyOf, isBytes, shown, typeName } from "./bytes.js";
import { hash160 } from "./hash.js";
import {
  isValidPrivateKey,
  parsePublicKeyPoint,
  privateKeyTweakAdd,
  publicKeyFromPrivate,
  publicKeyTweakAddPoint,
  type PublicKeyPoint,
} from "./keys.js";
import type { Network } from "./networks.js";
import { isPrefixBytes, networks } from "./networks.js";
import { pubKeyHashAddress } from "./address.js";

/** Index of the first hardened child (2^31). */
export const HARDENED_OFFSET = 0x80000000;

const MASTER_HMAC_KEY = new TextEncoder().encode("Bitcoin seed");
const SERIALIZED_LENGTH = 78;

/**
 * Longest a `dprv`/`dpub` string can be: the 78-byte serialization plus a 4-byte
 * checksum. Matches dcrd's `maxKeyLen` in `NewKeyFromString`.
 */
export const MAX_EXTENDED_KEY_LENGTH = maxBase58Length(SERIALIZED_LENGTH + 4);

/**
 * Mark a BIP44 child index as hardened.
 *
 * Rejects anything outside `0..2^31-1`: adding the offset to an already-hardened
 * or out-of-range index wraps, and the result would be a *non*-hardened index
 * silently derived from the wrong branch.
 */
export function hardened(index: number): number {
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_OFFSET) {
    throw err(Number.isInteger(index) ? "out-of-range" : "not-an-integer", "hardened", `index must be an integer in 0..2^31-1, got ${shown(index)}`);
  }
  return (index + HARDENED_OFFSET) >>> 0;
}

function ser32(value: number): Uint8Array {
  return Uint8Array.of(
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  );
}

/** Number of leading 0x00 bytes, i.e. how many dcrd's `child` would strip. */
function leadingZeros(key: Uint8Array): number {
  let n = 0;
  while (n < key.length && key[n] === 0) n++;
  return n;
}

/**
 * Throw unless `network` carries valid four-byte extended-key version prefixes.
 * Shared by {@link ExtendedKey.fromSeed} and `mnemonicToMasterKey` so an invalid
 * network fails before PBKDF2 runs.
 *
 * @internal
 */
export function assertExtendedKeyNetwork(network: Network, who: string): void {
  if (
    typeof network !== "object" ||
    network === null ||
    !isPrefixBytes(network.hdPrivateKeyId, 4) ||
    !isPrefixBytes(network.hdPublicKeyId, 4)
  ) {
    throw err(
      "invalid-argument",
      who,
      `network must be a Network whose extended-key versions are four bytes each, got ${typeName(network)}`,
    );
  }
}

/** A BIP32 extended key with Decred version bytes. */
export class ExtendedKey {
  private constructor(
    readonly network: Network,
    readonly isPrivate: boolean,
    /** 32-byte private scalar, or `null` for a public (neutered) key. */
    private readonly privateKey: Uint8Array | null,
    /** 33-byte compressed public key. */
    private readonly compressedPublicKey: Uint8Array,
    private readonly chainCodeBytes: Uint8Array,
    readonly depth: number,
    private readonly parentFingerprintBytes: Uint8Array,
    readonly childNumber: number,
    /**
     * Whether dcrd would be holding this scalar with its leading zero bytes
     * stripped, which changes the hardened HMAC input of its children (see the
     * module docs). True only for keys produced by {@link derive} — dcrd strips
     * in `child` alone, so a master key from `fromSeed` and a key parsed by
     * `fromSerialized` are both held at full width, exactly as `NewMaster` and
     * `NewKeyFromString` do. The scalar itself is always stored padded to 32
     * bytes here; only the HMAC input is narrowed.
     */
    private readonly scalarStripped: boolean = false,
  ) {}

  /** Memoized hash160 of the public key; see {@link identifier}. */
  private cachedIdentifier: Uint8Array | undefined = undefined;

  /**
   * Memoized decompression of {@link compressedPublicKey}, so deriving a chain of
   * public children does the modular square root once instead of per step. Only
   * populated on the public-derivation path.
   */
  private cachedPoint: PublicKeyPoint | undefined = undefined;

  /** Derive a master key from a BIP32 seed (16–64 bytes). */
  static fromSeed(seed: Uint8Array, network: Network): ExtendedKey {
    // `isBytes` before the length window, and this is the entry where it matters
    // most in the whole library. `@noble` 1.x's `toBytes` UTF-8-encoded a string
    // *before* its own `abytes` guard ran, so a hex seed passed as text did not
    // fail — it became the seed material, and `fromSeed` returned a complete,
    // valid, signable master key for a wallet nobody meant to create. A 64-
    // character hex string is the likeliest wrong value here and lands squarely
    // inside 16..64. 2.x refuses a string, and every other wrong shape (Array,
    // array-like, Int8Array) throws in both, but as a bare error, outside the
    // typed contract.
    if (!isBytes(seed)) {
      throw err("invalid-argument", "ExtendedKey.fromSeed", `seed must be a Uint8Array, got ${typeName(seed)}`);
    }
    if (seed.length < 16 || seed.length > 64) {
      throw err("out-of-range", "ExtendedKey.fromSeed", `seed must be 16..64 bytes, got ${seed.length}`);
    }
    // The one entry that takes a caller's network rather than inferring it from
    // a known version, so the one place to prove it: `serialize` stores both
    // version fields into a Uint8Array, which would wrap a value out of byte
    // range onto another network's version rather than refuse it — and before
    // this, a `null` network built a key that only failed on first use.
    assertExtendedKeyNetwork(network, "ExtendedKey.fromSeed");
    const I = hmac(sha512, MASTER_HMAC_KEY, seed);
    const il = I.subarray(0, 32);
    const ir = I.subarray(32, 64);
    if (!isValidPrivateKey(il)) throw err("invalid-private-key", "ExtendedKey.fromSeed", "seed produced an unusable master key; retry with a new seed");
    return new ExtendedKey(
      network,
      true,
      il.slice(),
      publicKeyFromPrivate(il),
      ir.slice(),
      0,
      new Uint8Array(4),
      0,
    );
  }

  /** The compressed public key (33 bytes). */
  publicKey(): Uint8Array {
    return this.compressedPublicKey.slice();
  }

  /** The 32-byte private scalar. Throws for a public key. */
  privateKeyBytes(): Uint8Array {
    if (!this.privateKey) throw err("not-a-private-key", "ExtendedKey.privateKeyBytes", "this is a public (neutered) key");
    return this.privateKey.slice();
  }

  /**
   * The 32-byte chain code. A copy: the key's own derivation reads the internal
   * bytes, so handing out a live view would let a caller change what this key
   * derives.
   */
  get chainCode(): Uint8Array {
    return copyOf(this.chainCodeBytes, 0, 32);
  }

  /** The parent's 4-byte fingerprint, or four zero bytes for a master key. A copy. */
  get parentFingerprint(): Uint8Array {
    return copyOf(this.parentFingerprintBytes, 0, 4);
  }

  /**
   * Identifier = hash160(compressed pubkey); the fingerprint is its first 4 bytes.
   *
   * Memoized, because `derive` needs the parent fingerprint for every child and
   * would otherwise recompute a BLAKE-256 plus a RIPEMD-160 of the same key at
   * every step. Both accessors return copies: the memo turned what used to be a
   * per-call throwaway digest into long-lived shared state, so handing out a view
   * would let one caller's write corrupt the cache, this key's own fingerprint,
   * every sibling's `parentFingerprint` and every child derived afterwards.
   */
  identifier(): Uint8Array {
    return copyOf(this.identifierBytes(), 0, 20);
  }

  fingerprint(): Uint8Array {
    return copyOf(this.identifierBytes(), 0, 4);
  }

  /** The memoized digest itself. Never handed to a caller. */
  private identifierBytes(): Uint8Array {
    if (this.cachedIdentifier === undefined) {
      this.cachedIdentifier = hash160(this.compressedPublicKey);
    }
    return this.cachedIdentifier;
  }

  /**
   * Derive a child key by index, the **Decred way** — the equivalent of dcrd
   * `hdkeychain.Child`, and what dcrwallet and Decrediton derive with for the
   * whole wallet path. Use {@link hardened} for hardened indices.
   *
   * This is the default because it is what the Decred ecosystem derives; see
   * {@link deriveBip32Std} for the strict form and the module docs for why they
   * differ.
   */
  derive(index: number): ExtendedKey {
    return this.deriveInner(index, false);
  }

  /**
   * Derive a child key by **strict BIP32** — the equivalent of dcrd
   * `hdkeychain.ChildBIP32Std`, retaining the leading zero bytes of the parent
   * private key that {@link derive} strips.
   *
   * Produces different hardened children from {@link derive} for any parent
   * scalar with a leading zero byte, which is about 1 key in 256 at each
   * hardened step. Use it only when strict BIP32 is what you want; anything that
   * has to agree with a dcrwallet or Decrediton seed must not.
   */
  deriveBip32Std(index: number): ExtendedKey {
    return this.deriveInner(index, true);
  }

  private deriveInner(index: number, strictBip32: boolean): ExtendedKey {
    // The serialized depth is a single byte, so refuse to go past what can be
    // round-tripped. (dcrd keeps depth as a uint16 and serializes depth%256, so
    // it will happily derive further and wrap; this is the stricter choice.)
    if (this.depth >= 255) throw err("max-depth", "ExtendedKey.derive", "cannot derive beyond depth 255, which is all a single byte can serialize");
    if (!Number.isInteger(index)) throw err("not-an-integer", "ExtendedKey.derive", `index must be an integer, got ${shown(index)}`);
    if (index < 0 || index > 0xffffffff) throw err("out-of-range", "ExtendedKey.derive", `index ${index} is outside 0..2^32-1`);
    const idx = index >>> 0;
    const isHardened = idx >= HARDENED_OFFSET;

    const data = new Uint8Array(37);
    if (isHardened) {
      if (!this.privateKey) {
        throw err("hardened-from-public", "ExtendedKey.derive", "cannot derive a hardened child from a public key");
      }
      // dcrd zeroes a 37-byte buffer, copies the parent scalar in at offset 1
      // and writes ser32(index) at offset 33. In the Decred variant the stored
      // scalar has had its leading zero bytes stripped, so it lands
      // LEFT-aligned at offset 1 and the gap before ser32(index) stays zero:
      //
      //   strict:  0x00 ‖ 0x00 ‖ key31 ‖ ser32(i)
      //   Decred:  0x00 ‖ key31 ‖ 0x00 ‖ ser32(i)
      //
      // Same length, different bytes — hence a different child.
      //
      // How the PARENT is read depends only on how the parent is stored, never on
      // which variant is being requested: dcrd's `copy(data[1:], k.key)` makes no
      // reference to its strictBIP32 flag, which gates only whether the *child*
      // it derives gets stripped. Letting `strictBip32` suppress this would make
      // derive(a).deriveBip32Std(b) disagree with dcrd's Child(a).ChildBIP32Std(b).
      const skip = this.scalarStripped ? leadingZeros(this.privateKey) : 0;
      data.set(this.privateKey.subarray(skip), 1);
    } else {
      // Non-hardened derivation commits to the public key, which is unchanged by
      // stripping (a stripped scalar has the same value), so both variants agree.
      data.set(this.compressedPublicKey, 0);
    }
    data.set(ser32(idx), 33);

    const I = hmac(sha512, this.chainCodeBytes, data);
    const il = I.subarray(0, 32);
    const childChainCode = I.subarray(32, 64).slice();
    const parentFp = this.fingerprint();
    const childDepth = this.depth + 1;

    if (this.privateKey) {
      const childPriv = privateKeyTweakAdd(this.privateKey, il);
      if (!childPriv) throw err("invalid-child", "ExtendedKey.derive", "derived an invalid child key; retry with the next index");
      return new ExtendedKey(
        this.network,
        true,
        childPriv,
        publicKeyFromPrivate(childPriv),
        childChainCode,
        childDepth,
        parentFp,
        idx,
        // dcrd's `child` strips the derived scalar unless strict BIP32 was asked
        // for, and that state is what the next hardened step reads.
        !strictBip32,
      );
    }

    if (this.cachedPoint === undefined) {
      const parsed = parsePublicKeyPoint(this.compressedPublicKey);
      if (parsed === null) throw err("invalid-public-key", "ExtendedKey.derive", "public key is not a valid curve point");
      this.cachedPoint = parsed;
    }
    const childPub = publicKeyTweakAddPoint(this.cachedPoint, il);
    if (!childPub) throw err("invalid-child", "ExtendedKey.derive", "derived an invalid child key; retry with the next index");
    return new ExtendedKey(
      this.network,
      false,
      null,
      childPub,
      childChainCode,
      childDepth,
      parentFp,
      idx,
    );
  }

  /**
   * Derive along a path like `m/44'/42'/0'/0/0`, the **Decred way** (see
   * {@link derive}). An apostrophe or `h` marks a hardened index.
   */
  derivePath(path: string): ExtendedKey {
    return this.derivePathInner(path, false);
  }

  /**
   * Derive along a path using **strict BIP32** (see {@link deriveBip32Std}).
   * Diverges from {@link derivePath} below any hardened step whose parent scalar
   * has a leading zero byte, so do not use it to reproduce a wallet seed.
   */
  derivePathBip32Std(path: string): ExtendedKey {
    return this.derivePathInner(path, true);
  }

  private derivePathInner(path: string, strictBip32: boolean): ExtendedKey {
    // Proven before `.trim()`, so both public path entries report a typed code
    // rather than a bare TypeError for a caller who passes a number or nothing.
    if (typeof path !== "string") {
      throw err("invalid-path", "ExtendedKey.derivePath", `path must be a string, got ${typeName(path)}`);
    }
    const parts = path.trim().split("/");
    // BIP32 writes the public chain as `M/…` and the private one as `m/…`. Both
    // name the same path; only the key you start from differs, and deriving a
    // hardened element from a public key is already rejected below. Refusing `M`
    // would break the notation a watch-only caller naturally writes.
    if (parts[0] === "m" || parts[0] === "M") parts.shift();
    let key: ExtendedKey = this;
    for (const raw of parts) {
      const isH = raw.endsWith("'") || raw.endsWith("h") || raw.endsWith("H");
      const numStr = isH ? raw.slice(0, -1) : raw;
      // Strict decimal only — `Number()` would accept "0x10", "1e2", "", etc.
      if (!/^\d+$/.test(numStr)) {
        // `shown` caps and escapes: a path segment is any run of characters
        // between slashes, so this is the one message here whose length the
        // caller picks outright.
        throw err("invalid-path", "ExtendedKey.derivePath", `invalid path element ${shown(raw)}`);
      }
      const n = Number(numStr);
      if (n >= HARDENED_OFFSET) {
        throw err("invalid-path", "ExtendedKey.derivePath", `path index ${n} is at or above the hardened offset; write it as ${n - HARDENED_OFFSET}' instead`);
      }
      const idx = isH ? hardened(n) : n;
      key = strictBip32 ? key.deriveBip32Std(idx) : key.derive(idx);
    }
    return key;
  }

  /** Return the public (watch-only) version of this key. */
  neuter(): ExtendedKey {
    if (!this.isPrivate) return this;
    return new ExtendedKey(
      this.network,
      false,
      null,
      this.compressedPublicKey,
      this.chainCodeBytes,
      this.depth,
      this.parentFingerprintBytes,
      this.childNumber,
    );
  }

  /** The standard P2PKH address for this key on its network. */
  address(network: Network = this.network): string {
    // Through the memo rather than a second `hash160`: the value that decides
    // where funds go is computed in one place. `pubKeyHashAddress` only copies
    // out of what it is given and keeps nothing, so the memo is not exposed.
    return pubKeyHashAddress(this.identifierBytes(), network);
  }

  /** Serialize to the 78-byte BIP32 form (without the base58check checksum). */
  serialize(): Uint8Array {
    const version = this.isPrivate ? this.network.hdPrivateKeyId : this.network.hdPublicKeyId;
    const out = new Uint8Array(SERIALIZED_LENGTH);
    out[0] = version[0];
    out[1] = version[1];
    out[2] = version[2];
    out[3] = version[3];
    out[4] = this.depth & 0xff;
    out.set(this.parentFingerprintBytes, 5);
    out.set(ser32(this.childNumber), 9);
    out.set(this.chainCodeBytes, 13);
    if (this.isPrivate) {
      out[45] = 0x00;
      out.set(this.privateKey!, 46);
    } else {
      out.set(this.compressedPublicKey, 45);
    }
    return out;
  }

  /** Encode as a `dprv`/`dpub` (or per-network) base58check string. */
  toString(): string {
    return checkEncode(this.serialize());
  }

  /** Parse an extended key string, validating the checksum and version. */
  static fromString(str: string): ExtendedKey {
    // Bound before decoding; base58 decoding is quadratic, so an unbounded string
    // burns CPU proportional to its length squared. dcrd caps identically
    // (hdkeychain.NewKeyFromString's maxKeyLen).
    if (typeof str !== "string") {
      throw err(
        "invalid-argument",
        "ExtendedKey.fromString",
        `extended key must be a string, got ${typeName(str)}`,
      );
    }
    if (str.length > MAX_EXTENDED_KEY_LENGTH) {
      throw err(
        "input-too-long",
        "ExtendedKey.fromString",
        `${str.length} characters exceeds the ${MAX_EXTENDED_KEY_LENGTH}-character maximum`,
      );
    }
    const data = checkDecode(str);
    return ExtendedKey.fromSerialized(data);
  }

  /**
   * Parse a raw 78-byte serialization (checksum already verified/absent).
   *
   * Every field is copied out of `data`, so the returned key does not alias the
   * caller's buffer — which matters most here, because a caller doing the right
   * thing and wiping the serialization after parsing would otherwise destroy the
   * key it just parsed. See {@link copyOf}.
   */
  static fromSerialized(data: Uint8Array): ExtendedKey {
    if (!isBytes(data)) {
      throw err("invalid-argument", "ExtendedKey.fromSerialized", `serialization must be a Uint8Array, got ${typeName(data)}`);
    }
    if (data.length !== SERIALIZED_LENGTH) throw err("bad-length", "ExtendedKey.fromSerialized", `expected ${SERIALIZED_LENGTH} bytes, got ${data.length}`);
    const version: [number, number, number, number] = [data[0]!, data[1]!, data[2]!, data[3]!];
    const depth = data[4]!;
    const parentFingerprint = copyOf(data, 5, 4);
    const childNumber =
      ((data[9]! << 24) | (data[10]! << 16) | (data[11]! << 8) | data[12]!) >>> 0;
    const chainCode = copyOf(data, 13, 32);
    const keyData = copyOf(data, 45, 33);

    const found = matchVersion(version);
    if (!found) throw err("unknown-version", "ExtendedKey.fromSerialized", `no network has the extended-key version 0x${version.map((b) => b.toString(16).padStart(2, "0")).join("")}`);
    const { network, isPrivate } = found;

    if (isPrivate) {
      if (keyData[0] !== 0x00) throw err("invalid-private-key", "ExtendedKey.fromSerialized", `a private key must be padded with a leading 0x00, got 0x${keyData[0]!.toString(16).padStart(2, "0")}`);
      const priv = copyOf(keyData, 1, 32);
      if (!isValidPrivateKey(priv)) throw err("invalid-private-key", "ExtendedKey.fromSerialized", "not a valid secp256k1 scalar");
      return new ExtendedKey(
        network,
        true,
        priv,
        publicKeyFromPrivate(priv),
        chainCode,
        depth,
        parentFingerprint,
        childNumber,
      );
    }
    if (keyData[0] !== 0x02 && keyData[0] !== 0x03) {
      throw err("invalid-public-key", "ExtendedKey.fromSerialized", `a compressed public key must start with 0x02 or 0x03, got 0x${keyData[0]!.toString(16).padStart(2, "0")}`);
    }
    const point = parsePublicKeyPoint(keyData);
    if (point === null) {
      throw err("invalid-public-key", "ExtendedKey.fromSerialized", "public key is not a valid curve point");
    }
    const key = new ExtendedKey(
      network,
      false,
      null,
      keyData,
      chainCode,
      depth,
      parentFingerprint,
      childNumber,
    );
    // Keep the validated point so the first public derive() does not pay a
    // second modular square root decompression.
    key.cachedPoint = point;
    return key;
  }
}

interface VersionMatch {
  network: Network;
  isPrivate: boolean;
}

function matchVersion(v: readonly number[]): VersionMatch | null {
  for (const network of Object.values(networks)) {
    if (eq4(v, network.hdPrivateKeyId)) return { network, isPrivate: true };
    if (eq4(v, network.hdPublicKeyId)) return { network, isPrivate: false };
  }
  return null;
}

function eq4(a: readonly number[], b: readonly number[]): boolean {
  return a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3];
}

