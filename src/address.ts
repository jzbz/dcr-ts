/**
 * Decred addresses.
 *
 * A Decred address is `base58check(versionPrefix || payload)` where the version
 * prefix is **two** bytes (unlike Bitcoin's one) and the checksum is the
 * double-BLAKE-256 one from {@link checkEncode}. The two-byte prefix encodes
 * both the network and the address kind, which is how an address advertises the
 * signature suite it commits to.
 *
 * Supported kinds:
 * - pay-to-pubkey-hash (secp256k1 ECDSA) — the everyday `Ds…` address
 * - pay-to-pubkey-hash (Ed25519 and secp256k1 Schnorr)
 * - pay-to-script-hash
 * - pay-to-pubkey (secp256k1 ECDSA, Ed25519, and secp256k1 Schnorr) — the `Dk…` full-pubkey address
 */
import { err } from "./errors.js";
import { checkDecode, checkEncode, maxBase58Length } from "./base58.js";
import { hash160 } from "./hash.js";
import type { Network } from "./networks.js";
import { isPrefixBytes, networks } from "./networks.js";
import {
  classifyScriptUnchecked,
  OP,
  payToPubKeyAltScriptUnchecked,
  payToPubKeyHashAltScript,
  payToPubKeyHashScript,
  payToPubKeyScriptUnchecked,
  payToScriptHashScript,
} from "./script.js";
import { copyOf, isBytes, shown, typeName } from "./bytes.js";
import {
  assertCompressedPubKey,
  assertEd25519PubKey,
  assertPubKey,
  isValidEd25519PublicKey,
  isValidPublicKey,
} from "./keys.js";

export type AddressKind =
  | "pubkeyhash-ecdsa"
  | "pubkeyhash-ed25519"
  | "pubkeyhash-schnorr"
  | "scripthash"
  | "pubkey-ecdsa"
  | "pubkey-ed25519"
  | "pubkey-schnorr";

/** The hash-based address kinds, which carry a 20-byte `hash`. */
export type HashAddressKind =
  | "pubkeyhash-ecdsa"
  | "pubkeyhash-ed25519"
  | "pubkeyhash-schnorr"
  | "scripthash";

/** The pay-to-pubkey kinds, which carry a serialized `pubKey`. */
export type PubKeyAddressKind = "pubkey-ecdsa" | "pubkey-ed25519" | "pubkey-schnorr";

/**
 * A decoded address.
 *
 * A discriminated union on `kind`, so `hash` and `pubKey` are present exactly
 * where they exist — narrowing on `kind` (or on `"hash" in decoded`) replaces
 * what would otherwise be a non-null assertion at every use.
 */
export type DecodedAddress =
  | {
      readonly network: Network;
      readonly kind: HashAddressKind;
      /** 20-byte hash. */
      readonly hash: Uint8Array;
      /** The original address string. */
      readonly address: string;
    }
  | {
      readonly network: Network;
      readonly kind: PubKeyAddressKind;
      /**
       * The serialized public key: 33-byte compressed secp256k1 for
       * `pubkey-ecdsa` and `pubkey-schnorr`, 32-byte Ed25519 for
       * `pubkey-ed25519`.
       */
      readonly pubKey: Uint8Array;
      readonly address: string;
    };

interface PrefixEntry {
  network: Network;
  kind: AddressKind;
  prefix: readonly [number, number];
}

/**
 * Longest a version-0 address can be: a 33-byte payload (the pay-to-pubkey kind)
 * plus a 2-byte version prefix and a 4-byte checksum. Matches dcrd's
 * `maxV0AddrLen`.
 */
export const MAX_ADDRESS_LENGTH = maxBase58Length(33 + 2 + 4);

// Every (network, kind) → 2-byte prefix, used to classify on decode.
const PREFIXES: PrefixEntry[] = [];
for (const network of Object.values(networks)) {
  PREFIXES.push(
    { network, kind: "pubkeyhash-ecdsa", prefix: network.pubKeyHashAddrId },
    { network, kind: "pubkeyhash-ed25519", prefix: network.pubKeyHashEdwardsAddrId },
    { network, kind: "pubkeyhash-schnorr", prefix: network.pubKeyHashSchnorrAddrId },
    { network, kind: "scripthash", prefix: network.scriptHashAddrId },
    { network, kind: "pubkey-ecdsa", prefix: network.pubKeyAddrId },
  );
}

function eq2(a: readonly [number, number], b: readonly [number, number]): boolean {
  return a[0] === b[0] && a[1] === b[1];
}

/** The five prefixes {@link sameNetwork} compares, and every decode consults. */
const ADDRESS_PREFIX_FIELDS = [
  "pubKeyAddrId",
  "pubKeyHashAddrId",
  "pubKeyHashEdwardsAddrId",
  "pubKeyHashSchnorrAddrId",
  "scriptHashAddrId",
] as const;

/**
 * Throw unless `network` carries the fields this module is about to read.
 *
 * A name alone is not enough. Checking only `typeof network.name === "string"`
 * admitted a partial object — a hand-rolled stub, a test mock, a `Network` that
 * lost fields on the way through a config — and `sameNetwork` then dereferenced
 * five prefixes that were not there, for a bare `TypeError` where 0.2.x had
 * given a typed `wrong-network`. Proving the shape here keeps every failure a
 * `DcrError`, which is the contract `hasErrorCode` callers rely on.
 *
 * Each prefix must also be two integers in 0..255, since `encode` writes them
 * into a `Uint8Array` that would otherwise wrap them; see `isPrefixBytes`.
 */
function assertNetwork(network: Network, who: string): void {
  const shaped =
    typeof network === "object" &&
    network !== null &&
    typeof network.name === "string" &&
    ADDRESS_PREFIX_FIELDS.every((f) => isPrefixBytes(network[f], 2));
  if (!shaped) {
    throw err(
      "invalid-argument",
      who,
      `network must be a Network with its address prefixes as byte pairs, got ${typeName(network)} ` +
        `(pass mainnet, testnet3, simnet or regnet)`,
    );
  }
}

/**
 * True when two `Network` values name the same network for address purposes.
 *
 * Compared field by field rather than with `===`, because a `Network` reaches
 * this module from further away than the module that defines it. This package
 * ships both an ESM and a CJS build and its own `exports` map hands `import` one
 * and `require` the other, so a single process can hold two `mainnet` objects
 * that agree in every byte and are not the same object; `structuredClone`, a
 * worker or `postMessage` boundary, and a network round-tripped through a JSON
 * config all do the same. {@link DcrError} is branded with a registry symbol for
 * exactly this reason. Identity was the one place a `Network` still turned on
 * the object rather than its contents, and the symptom was absurd: a perfectly
 * good address rejected as `wrong-network`, reported as "for mainnet, not
 * mainnet". Note that the encoders never had the problem — they read the prefix
 * fields off whatever object they are handed — so the same pair of objects could
 * encode an address that then failed to decode.
 *
 * The five address version prefixes are the comparison, rather than `net` or
 * `name`, because they are what this module consumes: two networks that agree on
 * them classify and encode every address identically, which is the only sense in
 * which "the same network" means anything here. Identity is kept as the first
 * test, so the ordinary case still costs one comparison.
 */
function sameNetwork(a: Network, b: Network): boolean {
  return (
    a === b ||
    (eq2(a.pubKeyAddrId, b.pubKeyAddrId) &&
      eq2(a.pubKeyHashAddrId, b.pubKeyHashAddrId) &&
      eq2(a.pubKeyHashEdwardsAddrId, b.pubKeyHashEdwardsAddrId) &&
      eq2(a.pubKeyHashSchnorrAddrId, b.pubKeyHashSchnorrAddrId) &&
      eq2(a.scriptHashAddrId, b.scriptHashAddrId))
  );
}

/** A network name plain enough to repeat in an error message as it stands. */
const PLAIN_NETWORK_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$/;

/**
 * Render a caller's `network.name` for an error message.
 *
 * The name is the caller's own text: {@link assertNetwork} asks only that it be
 * a string, and a `Network` read out of a config file carries whatever the file
 * said. So it gets what every other string argument gets — `shown`, which
 * escapes control characters and clips — except when it is an ordinary short
 * name, which is printed bare, so that the message for the four built-in
 * networks reads exactly as it always has.
 */
function networkLabel(name: string): string {
  return PLAIN_NETWORK_NAME.test(name) ? name : shown(name);
}

/**
 * base58check-encode `payload` under one of `network`'s address prefixes.
 *
 * The network is proven here, where its prefix is read, so that every encoder
 * gets the check: none of them used to make it, so a `null` network escaped as a
 * bare TypeError and an out-of-range prefix was wrapped into a byte rather than
 * refused (see `isPrefixBytes`).
 */
function encodeValidated(
  network: Network,
  field: (typeof ADDRESS_PREFIX_FIELDS)[number],
  payload: Uint8Array,
): string {
  const prefix = network[field];
  const data = new Uint8Array(2 + payload.length);
  data[0] = prefix[0];
  data[1] = prefix[1];
  data.set(payload, 2);
  return checkEncode(data);
}

function encode(
  network: Network,
  field: (typeof ADDRESS_PREFIX_FIELDS)[number],
  payload: Uint8Array,
  who: string,
): string {
  assertNetwork(network, who);
  return encodeValidated(network, field, payload);
}

/**
 * Throw unless `hash` is really a byte array, before its length is consulted.
 *
 * The same guard, for the same reason, as `assertHash160` on the script side:
 * `length` alone cannot carry this, because `encode` below reaches
 * `Uint8Array.prototype.set`, which coerces element by element rather than
 * failing. A 20-character string, a 20-element `Array<number>` and a
 * `Float64Array` all satisfy `.length === 20`, and what comes back is a
 * well-formed, valid-checksum address for a hash nobody holds the preimage of.
 *
 * Worse here than for a script: a script is assembled inside a wallet, but an
 * address is the string handed to a payer. The most realistic way in is not a
 * bare string but a hash split into hex pairs and never parsed — `"0a"` coerces
 * to 0 and `"10"` to decimal 10, so the result shares a prefix with the address
 * the caller meant and differs in the middle.
 */
function assertHash20(hash: Uint8Array, who: string): void {
  if (!isBytes(hash)) {
    throw err("invalid-argument", who, `hash must be a Uint8Array, got ${typeName(hash)}`);
  }
}

/** Encode a 20-byte pubkey hash as a P2PKH (secp256k1 ECDSA) address. */
export function pubKeyHashAddress(hash: Uint8Array, network: Network): string {
  assertHash20(hash, "pubKeyHashAddress");
  if (hash.length !== 20) throw err("bad-length", "pubKeyHashAddress", `hash must be 20 bytes, got ${hash.length}`);
  return encode(network, "pubKeyHashAddrId", hash, "pubKeyHashAddress");
}

/** Encode a 20-byte script hash as a P2SH address. */
export function scriptHashAddress(hash: Uint8Array, network: Network): string {
  assertHash20(hash, "scriptHashAddress");
  if (hash.length !== 20) throw err("bad-length", "scriptHashAddress", `hash must be 20 bytes, got ${hash.length}`);
  return encode(network, "scriptHashAddrId", hash, "scriptHashAddress");
}

/** Encode a 20-byte pubkey hash as a P2PKH (Ed25519) address. */
export function pubKeyHashEd25519Address(hash: Uint8Array, network: Network): string {
  assertHash20(hash, "pubKeyHashEd25519Address");
  if (hash.length !== 20) throw err("bad-length", "pubKeyHashEd25519Address", `hash must be 20 bytes, got ${hash.length}`);
  return encode(network, "pubKeyHashEdwardsAddrId", hash, "pubKeyHashEd25519Address");
}

/** Encode a 20-byte pubkey hash as a P2PKH (secp256k1 Schnorr) address. */
export function pubKeyHashSchnorrAddress(hash: Uint8Array, network: Network): string {
  assertHash20(hash, "pubKeyHashSchnorrAddress");
  if (hash.length !== 20) throw err("bad-length", "pubKeyHashSchnorrAddress", `hash must be 20 bytes, got ${hash.length}`);
  return encode(network, "pubKeyHashSchnorrAddrId", hash, "pubKeyHashSchnorrAddress");
}

// A secp256k1 pay-to-pubkey address does not store the raw compressed key.
// Instead the 33-byte data is `identifier || X`, where the identifier is the
// signature type (0 for ECDSA) with the high bit set when the key's Y is odd.
const SIG_TYPE_ODD_FLAG = 0x80;

function encodeSecp256k1PubKeyPayload(compressedPubKey: Uint8Array, sigType: number): Uint8Array {
  const data = new Uint8Array(33);
  data[0] = sigType | (compressedPubKey[0] === 0x03 ? SIG_TYPE_ODD_FLAG : 0);
  data.set(compressedPubKey.subarray(1), 1);
  return data;
}

function encodePubKeyData(compressedPubKey: Uint8Array): Uint8Array {
  assertCompressedPubKey(compressedPubKey, "pubKeyAddress");
  return encodeSecp256k1PubKeyPayload(compressedPubKey, SignatureTypeEcdsa);
}

/**
 * Decode a pay-to-pubkey payload for any of the three signature suites.
 *
 * All three share the layout `identifier || 32 bytes`, where the identifier is
 * the suite with the high bit set when a secp256k1 key's Y is odd. dcrd's
 * `DecodeAddressV0` accepts all three under one address ID, so handling only
 * ECDSA reported a legitimate mainnet address as invalid.
 *
 * Ed25519 is the one suite where the decoder is **not** canonical, and it is
 * dcrd-faithful in being so. The oddness bit means nothing for an Ed25519 key,
 * so it is masked off rather than required to be clear, and identifier bytes
 * `0x01` and `0x81` therefore name the same address: two distinct strings that
 * decode to the same key and the same pkScript, of which only the `0x01` form is
 * what {@link pubKeyEd25519Address} emits. `encode(decode(x))` is consequently
 * not always `x` for this one kind. dcrd's `stdaddr.DecodeAddressV0` does the
 * same masking and its `AddressPubKeyEd25519V0.String()` likewise re-emits the
 * `0x01` form, so both implementations agree address-for-address and script-for-
 * script; matching it is the point. A sweep of every identifier byte across all
 * four networks, every WIF suite byte and every extended-key version found this
 * to be the only such alias anywhere in the decoders — `0x00`/`0x80` and
 * `0x02`/`0x82` name genuinely different secp256k1 keys and both round-trip.
 *
 * Do not treat a decoded address string as a stable identity for an Ed25519
 * pay-to-pubkey address: compare the key bytes, or re-encode first.
 */
function decodePubKeyData(data: Uint8Array): { kind: PubKeyAddressKind; pubKey: Uint8Array } {
  const sigType = data[0]! & ~SIG_TYPE_ODD_FLAG;
  const odd = (data[0]! & SIG_TYPE_ODD_FLAG) !== 0;

  if (sigType === SignatureTypeEd25519) {
    // The payload *is* the Ed25519 key; there is no oddness bit to apply.
    const pubKey = copyOf(data, 1, 32);
    if (!isValidEd25519PublicKey(pubKey)) {
      throw err("invalid-public-key", "decodeAddress", "pubkey is not a valid Ed25519 curve point");
    }
    return { kind: "pubkey-ed25519", pubKey };
  }

  if (sigType !== SignatureTypeEcdsa && sigType !== SignatureTypeSchnorr) {
    throw err("unsupported-signature-type", "decodeAddress", `unsupported pubkey signature type ${sigType}`);
  }
  // secp256k1: rebuild the compressed serialization from X plus the oddness bit.
  const pubKey = new Uint8Array(33);
  pubKey[0] = odd ? 0x03 : 0x02;
  pubKey.set(data.subarray(1), 1);
  if (!isValidPublicKey(pubKey)) {
    throw err("invalid-public-key", "decodeAddress", "pubkey is not a valid curve point");
  }
  return { kind: sigType === SignatureTypeEcdsa ? "pubkey-ecdsa" : "pubkey-schnorr", pubKey };
}

// dcrec.SignatureType values.
const SignatureTypeEcdsa = 0;
const SignatureTypeEd25519 = 1;
const SignatureTypeSchnorr = 2;

/** Encode a compressed public key as a pay-to-pubkey (secp256k1 ECDSA) address. */
export function pubKeyAddress(compressedPubKey: Uint8Array, network: Network): string {
  return encode(network, "pubKeyAddrId", encodePubKeyData(compressedPubKey), "pubKeyAddress");
}

/**
 * Encode a 32-byte Ed25519 public key as a pay-to-pubkey address.
 *
 * This is the one address kind where a decoded string is not a stable identity.
 * Identifier bytes `0x01` and `0x81` name the same address — same key, same
 * pkScript — and only the `0x01` form is emitted here, so `encode(decode(x))`
 * does not always give back `x`. dcrd behaves identically; see
 * {@link decodeAddress}. Compare the key bytes, or re-encode first, rather than
 * comparing address strings.
 */
export function pubKeyEd25519Address(pubKey: Uint8Array, network: Network): string {
  assertEd25519PubKey(pubKey, "pubKeyEd25519Address");
  const data = new Uint8Array(33);
  data[0] = SignatureTypeEd25519;
  data.set(pubKey, 1);
  return encode(network, "pubKeyAddrId", data, "pubKeyEd25519Address");
}

/** Encode a compressed public key as a pay-to-pubkey (secp256k1 Schnorr) address. */
export function pubKeySchnorrAddress(compressedPubKey: Uint8Array, network: Network): string {
  assertCompressedPubKey(compressedPubKey, "pubKeySchnorrAddress");
  return encode(
    network,
    "pubKeyAddrId",
    encodeSecp256k1PubKeyPayload(compressedPubKey, SignatureTypeSchnorr),
    "pubKeySchnorrAddress",
  );
}

/**
 * Derive the standard P2PKH address for a public key (`hash160` of the key).
 *
 * Accepts **either** serialization: 33-byte compressed or 65-byte uncompressed.
 * They hash to different addresses, and both are legitimate — dcrd hashes
 * whichever form the caller holds — so refusing the uncompressed form would break
 * the only address a signature script built with
 * `signatureScript(..., compressed = false)` can ever satisfy.
 *
 * The key is validated as a real curve point. Without that, any byte string
 * hashes to something and produces a well-formed, valid-checksum address that no
 * key can ever spend from — and the way to hit it is mundane: passing
 * `privateKeyBytes()` where `publicKey()` was meant type-checks silently, because
 * both are `Uint8Array`, and 32 vs 33 bytes is invisible at the call site.
 */
export function addressFromPubKey(pubKey: Uint8Array, network: Network): string {
  assertPubKey(pubKey, "addressFromPubKey");
  return pubKeyHashAddress(hash160(pubKey), network);
}

/**
 * Derive the P2SH address that pays to `redeemScript` (`hash160(redeemScript)`).
 *
 * To decode an output's locking script (`pkScript`) back into an address, use
 * {@link addressFromPkScript} instead.
 */
export function addressFromScript(redeemScript: Uint8Array, network: Network): string {
  return scriptHashAddress(hash160(redeemScript), network);
}

/**
 * Decode and validate an address. When `network` is given the address must
 * belong to it; otherwise the network is inferred from the version prefix.
 *
 * "Given" means a `Network`: omit the argument to infer, but anything else
 * supplied for it — including a partial network missing its prefixes — is
 * rejected with `invalid-argument` rather than treated as an omission. A network
 * is matched by comparing its five address version prefixes rather than by object
 * identity, so a second copy of this package, a `structuredClone` or a
 * config-file round trip all work.
 *
 * One decoded string is not canonical: for the Ed25519 pay-to-pubkey kind the
 * identifier bytes `0x01` and `0x81` decode to the same key and the same
 * pkScript, and re-encoding always emits the `0x01` form. dcrd does the same.
 */
export function decodeAddress(address: string, network?: Network): DecodedAddress {
  // Bound the input before decoding. base58 decoding is quadratic, so without
  // this a long string is a cheap way to stall the event loop — and every length
  // check below happens after the decode. dcrd caps identically
  // (stdaddr.DecodeAddressV0's maxV0AddrLen): the largest version-0 address holds
  // a 33-byte payload plus a 2-byte prefix and a 4-byte checksum.
  if (typeof address !== "string") {
    throw err("invalid-argument", "decodeAddress", `address must be a string, got ${typeName(address)}`);
  }
  // Omitting the network means "infer it from the prefix". Passing something
  // that is not a network does not: falling back to network-agnostic decoding
  // for a `null` that a caller meant as a network is the failure `addressToScript`
  // already refuses, and `network ?? null` is an ordinary way to arrive at one.
  if (network !== undefined) assertNetwork(network, "decodeAddress");
  if (address.length > MAX_ADDRESS_LENGTH) {
    throw err(
      "input-too-long",
      "decodeAddress",
      `${address.length} characters exceeds the ${MAX_ADDRESS_LENGTH}-character maximum`,
    );
  }
  const data = checkDecode(address); // throws on bad checksum
  if (data.length < 3) throw err("bad-length", "decodeAddress", `payload is ${data.length} bytes, too short to hold a prefix and data`);
  const prefix: [number, number] = [data[0]!, data[1]!];
  const payload = data.subarray(2);

  // All twenty (network, kind) prefix pairs are distinct, so the pair identifies
  // the entry on its own. Searching by prefix and then checking the network is
  // what keeps the two failures below distinguishable — a UI needs to say
  // different things about "this is not an address" and "this is an address for
  // another network" — and it means the network is compared exactly once.
  const match = PREFIXES.find((e) => e.prefix[0] === prefix[0] && e.prefix[1] === prefix[1]);
  if (!match) {
    const hex = `0x${prefix[0]!.toString(16).padStart(2, "0")}${prefix[1]!
      .toString(16)
      .padStart(2, "0")}`;
    throw err("unknown-prefix", "decodeAddress", `unknown address prefix ${hex}`);
  }
  if (network && !sameNetwork(match.network, network)) {
    throw err(
      "wrong-network",
      "decodeAddress",
      `address is a ${match.kind} address for ${match.network.name}, not ${networkLabel(network.name)}`,
    );
  }

  if (match.kind === "pubkey-ecdsa") {
    // One address ID covers all three signature suites; the payload's first byte
    // says which, so the concrete kind comes from decoding rather than the prefix.
    if (payload.length !== 33) throw err("bad-length", "decodeAddress", `pay-to-pubkey payload must be 33 bytes, got ${payload.length}`);
    const { kind, pubKey } = decodePubKeyData(payload);
    return { network: match.network, kind, pubKey, address };
  }
  if (payload.length !== 20) throw err("bad-length", "decodeAddress", `hash payload must be 20 bytes, got ${payload.length}`);
  return {
    network: match.network,
    kind: match.kind as HashAddressKind,
    hash: copyOf(payload, 0, 20),
    address,
  };
}

/** True when `address` is a well-formed address (optionally for `network`). */
export function isValidAddress(address: string, network?: Network): boolean {
  try {
    decodeAddress(address, network);
    return true;
  } catch {
    return false;
  }
}

/**
 * Build the pkScript that pays to `address`.
 *
 * `network` is **required**, and deliberately so. A payment script commits only
 * to the 20-byte hash, not to the network, so `addressToScript` on a testnet
 * address produces bytes byte-identical to the mainnet address for the same hash
 * — a pasted testnet address would quietly pay whoever controls that hash on
 * mainnet. Naming the expected network here is the only thing that catches it.
 *
 * Use {@link decodeAddress} without a network when you genuinely want to inspect
 * an address of unknown origin; it returns the network it found.
 */
export function addressToScript(address: string, network: Network): Uint8Array {
  // Checked at runtime, not just by the type system: a JavaScript caller (or a
  // stale `.d.ts`) can still pass nothing, and silently falling back to
  // network-agnostic decoding is the exact failure this parameter exists to stop.
  assertNetwork(network, "addressToScript");
  const d = decodeAddress(address, network);
  switch (d.kind) {
    case "pubkeyhash-ecdsa":
      return payToPubKeyHashScript(d.hash);
    // The alternative signature suites use OP_CHECKSIGALT with the signature
    // type pushed as a small integer (Ed25519 = 1, Schnorr = 2).
    case "pubkeyhash-ed25519":
      return payToPubKeyHashAltScript(d.hash, 1);
    case "pubkeyhash-schnorr":
      return payToPubKeyHashAltScript(d.hash, 2);
    case "scripthash":
      return payToScriptHashScript(d.hash);
    case "pubkey-ecdsa":
      return payToPubKeyScriptUnchecked(d.pubKey);
    case "pubkey-ed25519":
      return payToPubKeyAltScriptUnchecked(d.pubKey, 1);
    case "pubkey-schnorr":
      return payToPubKeyAltScriptUnchecked(d.pubKey, 2);
  }
}

/**
 * Decode a standard version-0 payment `pkScript` back into an address for
 * `network`, or return `null` if the script is not a recognised single-address
 * payment template or `scriptVersion` is not 0.
 *
 * Inverse of {@link addressToScript} for all seven templates it produces:
 * P2PKH (secp256k1 ECDSA, Ed25519, secp256k1 Schnorr), P2SH, and bare P2PK
 * (compressed secp256k1 ECDSA, Ed25519, secp256k1 Schnorr). Returns `null` for
 * `OP_RETURN`, multi-sig, stake, treasury, non-standard scripts, or bare P2PK
 * scripts whose embedded key is not a valid curve point.
 *
 * That is narrower than dcrd's `stdscript.ExtractAddrs`, deliberately. dcrd
 * also returns an address for a bare P2PK script holding an *uncompressed*
 * key (the address of the compressed form, which {@link addressToScript} turns
 * back into a different script), for a stake- or treasury-tagged P2PKH or P2SH
 * script, and for a multi-signature script with one valid key. All three are
 * `null` here, so that whatever is returned maps back to the very script it
 * came from.
 *
 * `scriptVersion` is **required**, and is the output's own: `TxOutput.version`,
 * the 16-bit field serialized beside the script. Only version 0 scripts mean
 * anything yet. dcrd's script engine treats every other version as an
 * unconditional success, so an output carrying one can be spent by anyone,
 * whatever its bytes look like — a P2PKH-shaped script under version 1 is not
 * a payment to that hash. Anything other than 0 therefore answers `null`, as
 * dcrd's `stdscript.ExtractAddrs` answers nothing. It is an argument rather
 * than a caller's precondition for the reason `network` is one on
 * {@link addressToScript}: the check that matters is the one that is easy to
 * leave out, and a deposit watcher that left it out would credit coins their
 * sender can take straight back.
 *
 * Do not confuse this with {@link addressFromScript}, which hashes a *redeem
 * script* to derive a P2SH address rather than decoding an output's `pkScript`.
 */
export function addressFromPkScript(
  pkScript: Uint8Array,
  network: Network,
  scriptVersion: number,
): string | null {
  if (!isBytes(pkScript)) {
    throw err("invalid-argument", "addressFromPkScript", `pkScript must be a Uint8Array, got ${typeName(pkScript)}`);
  }
  assertNetwork(network, "addressFromPkScript");
  // Checked at runtime and not defaulted: a JavaScript caller, or one compiled
  // against a stale `.d.ts`, can still pass nothing, and reading that as 0 is
  // the silent fallback this parameter exists to rule out.
  if (typeof scriptVersion !== "number") {
    throw err(
      "invalid-argument",
      "addressFromPkScript",
      `scriptVersion must be a number, got ${typeName(scriptVersion)} (pass the output's version)`,
    );
  }
  if (!Number.isInteger(scriptVersion) || scriptVersion < 0 || scriptVersion > 0xffff) {
    throw err(
      Number.isInteger(scriptVersion) ? "out-of-range" : "not-an-integer",
      "addressFromPkScript",
      `scriptVersion must be an integer in 0..2^16-1, got ${shown(scriptVersion)}`,
    );
  }
  if (scriptVersion !== 0) return null;

  const classified = classifyScriptUnchecked(pkScript);
  if (classified) {
    switch (classified.kind) {
      case "pubkeyhash-ecdsa":
        return encodeValidated(network, "pubKeyHashAddrId", classified.hash);
      case "pubkeyhash-ed25519":
        return encodeValidated(network, "pubKeyHashEdwardsAddrId", classified.hash);
      case "pubkeyhash-schnorr":
        return encodeValidated(network, "pubKeyHashSchnorrAddrId", classified.hash);
      case "scripthash":
        return encodeValidated(network, "scriptHashAddrId", classified.hash);
    }
  }

  // Bare P2PK (compressed secp256k1 ECDSA): OP_DATA_33 <33B pubkey> OP_CHECKSIG.
  if (
    pkScript.length === 35 &&
    pkScript[0] === OP.DATA_33 &&
    (pkScript[1] === 0x02 || pkScript[1] === 0x03) &&
    pkScript[34] === OP.CHECKSIG
  ) {
    const pubKey = pkScript.subarray(1, 34);
    return isValidPublicKey(pubKey)
      ? encodeValidated(
          network,
          "pubKeyAddrId",
          encodeSecp256k1PubKeyPayload(pubKey, SignatureTypeEcdsa),
        )
      : null;
  }

  // Bare P2PK (Ed25519): OP_DATA_32 <32B pubkey> OP_1 OP_CHECKSIGALT.
  if (
    pkScript.length === 35 &&
    pkScript[0] === OP.DATA_32 &&
    pkScript[33] === OP.OP_1 &&
    pkScript[34] === OP.CHECKSIGALT
  ) {
    const pubKey = pkScript.subarray(1, 33);
    if (!isValidEd25519PublicKey(pubKey)) return null;
    const payload = new Uint8Array(33);
    payload[0] = SignatureTypeEd25519;
    payload.set(pubKey, 1);
    return encodeValidated(network, "pubKeyAddrId", payload);
  }

  // Bare P2PK (secp256k1 Schnorr): OP_DATA_33 <33B pubkey> OP_2 OP_CHECKSIGALT.
  if (
    pkScript.length === 36 &&
    pkScript[0] === OP.DATA_33 &&
    (pkScript[1] === 0x02 || pkScript[1] === 0x03) &&
    pkScript[34] === OP.OP_2 &&
    pkScript[35] === OP.CHECKSIGALT
  ) {
    const pubKey = pkScript.subarray(1, 34);
    return isValidPublicKey(pubKey)
      ? encodeValidated(
          network,
          "pubKeyAddrId",
          encodeSecp256k1PubKeyPayload(pubKey, SignatureTypeSchnorr),
        )
      : null;
  }

  return null;
}

