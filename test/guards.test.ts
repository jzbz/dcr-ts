import { describe, expect, test } from "vitest";
import { ExtendedKey, hardened, MAX_EXTENDED_KEY_LENGTH } from "../src/hd.js";
import { MAX_ADDRESS_LENGTH, decodeAddress, isValidAddress } from "../src/address.js";
import { MAX_WIF_LENGTH, decodeWif, encodeWif, SignatureType } from "../src/wif.js";
import { base58Decode, base58Encode, checkDecode, checkEncode, maxBase58Length } from "../src/base58.js";
import {
  englishWordlist,
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  mnemonicToMasterKey,
  mnemonicToSeed,
  validateMnemonic,
} from "../src/bip39.js";
import { wordlist as spanish } from "@scure/bip39/wordlists/spanish.js";
import {
  mnemonicToEntropy as scureMnemonicToEntropy,
  mnemonicToSeedSync as scureMnemonicToSeedSync,
} from "@scure/bip39";
import { networks } from "../src/networks.js";
import {
  addressFromScript,
  addressToScript,
  pubKeyAddress,
  pubKeyEd25519Address,
  pubKeyHashAddress,
  pubKeyHashEd25519Address,
  pubKeyHashSchnorrAddress,
  pubKeySchnorrAddress,
  scriptHashAddress,
} from "../src/address.js";
import { DcrError, hasErrorCode, isDcrError } from "../src/errors.js";
import {
  assertSignableSigHashType,
  calcSignatureHash,
  isSignableSigHashType,
  SigHashType,
  sigHashPrefixAll,
} from "../src/sighash.js";
import {
  rawTxInSignature,
  signatureScript,
  signHash,
  signP2PKHInput,
  signP2PKHInputs,
  verifyHash,
} from "../src/sign.js";
import {
  classifyScript,
  isPayToPubKeyHash,
  isPayToScriptHash,
  payToPubKeyAltScript,
  payToPubKeyHashAltScript,
  payToPubKeyHashScript,
  payToScriptHashScript,
  pushData,
  scriptParses,
} from "../src/script.js";
import {
  assertCompressedPubKey,
  assertPubKey,
  CURVE_ORDER,
  isValidEd25519PublicKey,
  isValidPrivateKey,
  isValidPublicKey,
  publicKeyFromPrivate,
  scalarToBytes,
} from "../src/keys.js";
import { blake256, hash160 } from "../src/hash.js";
import { NULL_VALUE_IN, packVersion, Transaction, TxTree } from "../src/tx.js";
import { copyOf, isBytes, Reader, Writer } from "../src/bytes.js";
import { atomsToDcr, dcrToAtoms } from "../src/amount.js";
import { bytesToHex, hexToBytes, nonEmpty, vectors, errorCode } from "./helpers.js";

const priv = hexToBytes(vectors.keys.privHex);
const pkh = hexToBytes(vectors.keys.pubkeyHash160);
const subScript = payToPubKeyHashScript(pkh);

function masterKey(): ExtendedKey {
  return ExtendedKey.fromSeed(new Uint8Array(32).fill(3), networks.mainnet);
}

function oneInputTx(): Transaction {
  const tx = new Transaction();
  tx.version = 1;
  tx.addInput(
    { hash: new Uint8Array(32).fill(0xaa), index: 0, tree: TxTree.Regular },
    { valueIn: 100000000n, blockHeight: 1, blockIndex: 0 },
  );
  tx.addOutput(99000000n, subScript);
  return tx;
}

describe("signature hash guards", () => {
  test("scriptParses agrees with dcrd on every generated case", () => {
    // These verdicts are generated, not transcribed. Each script was passed to
    // dcrd's txscript.CalcSignatureHash — whose only structural gate is
    // checkScriptParses — and the presence of an error recorded. The table used
    // to live here as a literal, labelled ground truth from dcrd but produced
    // out of band, which made it the one dcrd-parity claim in the repo that CI
    // could not regenerate and so the only one that could drift silently.
    const cases = nonEmpty(vectors.scriptParse, "scriptParse");
    for (const c of cases) {
      expect(scriptParses(hexToBytes(c.script)), `"${c.script}"`).toBe(c.parses);
    }
    // Non-vacuous in both directions: a set that was all-accept or all-reject
    // would pass against a predicate that ignores its argument.
    expect(cases.filter((c) => c.parses).length, "accepting cases").toBeGreaterThan(5);
    expect(cases.filter((c) => !c.parses).length, "rejecting cases").toBeGreaterThan(5);
    expect(scriptParses(subScript), "the library's own P2PKH script").toBe(true);
  });

  test("calcSignatureHash rejects a subScript that does not parse", () => {
    // dcrd's exported CalcSignatureHash gates on checkScriptParses first, so
    // hashing one of these would produce a signature over a message dcrd would
    // never compute — an unspendable input.
    for (const bad of ["76a914aabb", "4c", "21", "4effffffff"]) {
      expect(errorCode(() => calcSignatureHash(hexToBytes(bad), SigHashType.All, oneInputTx(), 0)),
        bad,
      ).toBe("malformed-script");
    }
  });

  test("calcSignatureHash rejects a hash type wider than a byte", () => {
    // The preimage commits to hashType as a uint32 but a signature script carries
    // only its low byte, so 0x101 would be committed in full and transmitted as
    // 0x01: the verifier recomputes a different hash and the signature can never
    // verify. dcrd's SigHashType is a byte, so this is unrepresentable there.
    for (const bad of [0x100, 0x101, 0x10001, -1, 1.5, NaN, Infinity]) {
      expect(errorCode(() => calcSignatureHash(subScript, bad, oneInputTx(), 0)), `${bad}`).toBe(
        "invalid-hash-type",
      );
    }
    // Undefined-but-byte-sized types still hash, matching dcrd, and are pinned
    // by the tx3 vectors.
    for (const ok of [0x00, 0x04, 0x1f, 0x84, 0xff]) {
      expect(calcSignatureHash(subScript, ok, oneInputTx(), 0).length).toBe(32);
    }
  });

  test("calcSignatureHash rejects a non-integer input index", () => {
    // NaN slipped past both range checks, since every relational test against NaN
    // is false, leaving a hash that committed the subScript to no input at all.
    for (const bad of [NaN, 1.5, Infinity, -Infinity]) {
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, oneInputTx(), bad)),
        `${bad}`,
      ).toBe("not-an-integer");
    }
    for (const bad of [-1, 1, 99]) {
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, oneInputTx(), bad)),
        `${bad}`,
      ).toBe("out-of-range");
    }
  });

  test("only the six hash types dcrd accepts can produce a signature", () => {
    // dcrd's CheckHashTypeEncoding: hashType & ~AnyOneCanPay must be All..Single.
    const good = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
    for (const ht of good) expect(isSignableSigHashType(ht), `0x${ht.toString(16)}`).toBe(true);
    for (const ht of [0x00, 0x04, 0x05, 0x1f, 0x80, 0x84, 0xff, 0x100, -1, 1.5, NaN]) {
      expect(isSignableSigHashType(ht), `0x${Number(ht).toString(16)}`).toBe(false);
      expect(errorCode(() => assertSignableSigHashType(ht))).toBe("invalid-hash-type");
    }
    // AnyOneCanPay alone is exported but invalid on its own.
    expect(isSignableSigHashType(SigHashType.AnyOneCanPay)).toBe(false);

    for (const ht of good) {
      expect(() => rawTxInSignature(oneInputTx(), 0, subScript, ht, priv), `sign 0x${ht.toString(16)}`)
        .not.toThrow();
    }
    for (const ht of [0x00, 0x04, 0x80, 0xff]) {
      expect(
        errorCode(() => rawTxInSignature(oneInputTx(), 0, subScript, ht, priv)),
        `sign 0x${ht.toString(16)}`,
      ).toBe("invalid-hash-type");
      expect(errorCode(() => signP2PKHInput(oneInputTx(), 0, subScript, priv, ht))).toBe(
        "invalid-hash-type",
      );
    }
  });
});

describe("verifyHash is strictly DER and low-S", () => {
  const hash = new Uint8Array(32).fill(9);
  const der = signHash(hash, priv);
  const pub = publicKeyFromPrivate(priv);

  test("accepts the canonical DER signature it produced", () => {
    expect(verifyHash(hash, der, pub)).toBe(true);
  });

  test("rejects the 64-byte compact encoding", () => {
    // @noble's verify() fell back from DER to compact r||s at 1.x, and decodes
    // compact by default at 2.x, but dcrd's engine requires DER — so accepting
    // compact would pass locally and fail consensus.
    const rLen = der[3]!;
    const r = der.subarray(4, 4 + rLen);
    const sLen = der[5 + rLen]!;
    const s = der.subarray(6 + rLen, 6 + rLen + sLen);
    const compact = new Uint8Array(64);
    compact.set(r.subarray(Math.max(0, r.length - 32)), 32 - Math.min(32, r.length));
    compact.set(s.subarray(Math.max(0, s.length - 32)), 64 - Math.min(32, s.length));
    expect(compact.length).toBe(64);
    expect(verifyHash(hash, compact, pub)).toBe(false);
  });

  test("rejects non-canonical DER, a tampered signature and a wrong key", () => {
    // Trailing garbage after a valid DER body.
    const padded = new Uint8Array(der.length + 1);
    padded.set(der);
    expect(verifyHash(hash, padded, pub)).toBe(false);
    // Overlong length prefix.
    const bumped = Uint8Array.from(der);
    bumped[1] = (bumped[1]! + 1) & 0xff;
    expect(verifyHash(hash, bumped, pub)).toBe(false);
    // Flipped byte inside r.
    const tampered = Uint8Array.from(der);
    tampered[6] = tampered[6]! ^ 0xff;
    expect(verifyHash(hash, tampered, pub)).toBe(false);
    // Right signature, wrong key and wrong message.
    expect(verifyHash(hash, der, publicKeyFromPrivate(new Uint8Array(32).fill(7)))).toBe(false);
    expect(verifyHash(new Uint8Array(32).fill(8), der, pub)).toBe(false);
    // Garbage.
    expect(verifyHash(hash, new Uint8Array(0), pub)).toBe(false);
    expect(verifyHash(hash, hexToBytes("deadbeef"), pub)).toBe(false);
  });
});

describe("base58 decoders bound their input", () => {
  // base58 decoding is quadratic, so an unbounded string is a cheap way to stall
  // the event loop. dcrd caps every decoder the same way.
  test("the caps match the ceil(len * log_58(256)) bound dcrd uses", () => {
    expect(maxBase58Length(39)).toBe(MAX_WIF_LENGTH);
    expect(MAX_ADDRESS_LENGTH).toBe(54); // dcrd's maxV0AddrLen
    expect(MAX_EXTENDED_KEY_LENGTH).toBe(maxBase58Length(82));
  });

  test("an over-long string is refused before decoding, and fast", () => {
    const huge = "z".repeat(200_000);
    for (const [what, fn] of [
      ["decodeAddress", () => decodeAddress(huge)],
      ["decodeWif", () => decodeWif(huge)],
      ["ExtendedKey.fromString", () => ExtendedKey.fromString(huge)],
    ] as const) {
      const started = process.hrtime.bigint();
      expect(errorCode(fn), what).toBe("input-too-long");
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      // Before the cap this took ~6 s for a 128 KB string and grew quadratically.
      expect(ms, `${what} took ${ms.toFixed(1)}ms`).toBeLessThan(50);
    }
    expect(isValidAddress(huge)).toBe(false);
  });

  test("real values are comfortably inside the caps", () => {
    const a = vectors.keys.addresses.mainnet!;
    expect(a.p2pkh.length).toBeLessThanOrEqual(MAX_ADDRESS_LENGTH);
    expect(a.pubkeyAddr.length).toBeLessThanOrEqual(MAX_ADDRESS_LENGTH);
    expect(vectors.keys.wif.mainnet!.wif.length).toBeLessThanOrEqual(MAX_WIF_LENGTH);
    expect(vectors.hd.nets.mainnet!.masterPriv.length).toBeLessThanOrEqual(
      MAX_EXTENDED_KEY_LENGTH,
    );
    // And they all still decode.
    expect(decodeAddress(a.pubkeyAddr).kind).toBe("pubkey-ecdsa");
    expect(decodeWif(vectors.keys.wif.mainnet!.wif).signatureType).toBe(0);
    expect(ExtendedKey.fromString(vectors.hd.nets.mainnet!.masterPriv).isPrivate).toBe(true);
  });
});

describe("mnemonicToMasterKey validates the phrase", () => {
  const good = "legal winner thank year wave sausage worth useful legal winner thank yellow";

  test("accepts a valid mnemonic", () => {
    expect(mnemonicToMasterKey(good, networks.mainnet).isPrivate).toBe(true);
  });

  test("accepts a non-English mnemonic against its own wordlist", () => {
    // validateMnemonic only knows the list it is given, so gating on the English
    // one would reject a perfectly valid Spanish or Japanese phrase. The seed
    // itself does not depend on the wordlist at all.
    const es = generateMnemonic(128, spanish);
    expect(errorCode(() => mnemonicToMasterKey(es, networks.mainnet))).toBe("invalid-mnemonic");
    const key = mnemonicToMasterKey(es, networks.mainnet, "", spanish);
    expect(key.isPrivate).toBe(true);
    // Same key as the unchecked primitive: validation gates, it does not alter.
    expect(key.toString()).toBe(
      ExtendedKey.fromSeed(mnemonicToSeed(es), networks.mainnet).toString(),
    );
    expect(validateMnemonic(es, spanish)).toBe(true);
    expect(validateMnemonic(es)).toBe(false);
  });

  test("rejects a bad checksum or an unknown word", () => {
    // Seed derivation consults no wordlist and does not check the checksum, so
    // without this a typo'd phrase of the right length expands into a different
    // valid-looking wallet and every operation appears to succeed.
    const badChecksum = good.replace(/yellow$/, "zoo");
    const notAWord = good.replace(/^legal/, "zzzzzz");
    for (const bad of [badChecksum, notAWord, "", "legal winner"]) {
      expect(errorCode(() => mnemonicToMasterKey(bad, networks.mainnet)), JSON.stringify(bad))
        .toBe("invalid-mnemonic");
    }
    // The unchecked primitive is still available for callers who want it.
    expect(mnemonicToSeed(badChecksum).length).toBe(64);
  });
});

describe("every private-key entry point rejects an unusable key", () => {
  // `@noble` checks the same two conditions, but throws its own untyped error — so
  // without the guard a zeroed or wrong-length key buffer escapes the contract
  // and `hasErrorCode` cannot classify the one key mistake worth classifying.
  // dcrd is no help here: `PrivKeyFromBytes` cannot fail, so signing with a zero
  // key there yields a real DER signature under an all-zero-X public key, and a
  // short key is silently left-padded. Rejecting is deliberate.
  const unusable: Array<[string, Uint8Array, string]> = [
    ["zero", new Uint8Array(32), "invalid-private-key"],
    ["n", scalarToBytes(CURVE_ORDER), "invalid-private-key"],
    ["all-ff", new Uint8Array(32).fill(0xff), "invalid-private-key"],
    ["31 bytes", new Uint8Array(31).fill(7), "bad-length"],
    ["33 bytes", new Uint8Array(33).fill(7), "bad-length"],
  ];

  test("through all six of them", () => {
    for (const [name, key, code] of unusable) {
      const calls: Array<[string, () => unknown]> = [
        ["signHash", () => signHash(new Uint8Array(32).fill(9), key)],
        ["publicKeyFromPrivate", () => publicKeyFromPrivate(key)],
        [
          "rawTxInSignature",
          () => rawTxInSignature(oneInputTx(), 0, subScript, SigHashType.All, key),
        ],
        [
          "signatureScript",
          () => signatureScript(oneInputTx(), 0, subScript, SigHashType.All, key),
        ],
        ["signP2PKHInput", () => signP2PKHInput(oneInputTx(), 0, subScript, key)],
        [
          "signP2PKHInputs",
          () => signP2PKHInputs(oneInputTx(), [{ idx: 0, subScript, privateKey: key }]),
        ],
      ];
      for (const [who, fn] of calls) expect(errorCode(fn), `${who}(${name})`).toBe(code);
    }
  });

  test("and 1 and n - 1 still sign, so the bound is not off by one", () => {
    const h = new Uint8Array(32).fill(9);
    for (const key of [scalarToBytes(1n), scalarToBytes(CURVE_ORDER - 1n)]) {
      expect(verifyHash(h, signHash(h, key), publicKeyFromPrivate(key))).toBe(true);
    }
    // Non-vacuous the other way: the full script path still runs end to end.
    const script = signatureScript(oneInputTx(), 0, subScript, SigHashType.All, priv);
    expect(script.length).toBeGreaterThan(70);
    expect(scriptParses(script)).toBe(true);
  });
});

describe("length alone does not make something a byte array", () => {
  // `v.length === 32` is satisfied by a 32-character string, a 32-element
  // Array<number> and an Int8Array. Anything that then reads the value byte by
  // byte gets an unrelated number, so isValidPrivateKey answered *true* for
  // values that are not keys — a wrong answer, not a failure — and a string of
  // non-digits escaped as a bare SyntaxError out of BigInt().
  const notBytes: Array<[string, unknown]> = [
    ["32-char digit string", "1".repeat(32)],
    ["32-char letter string", "a".repeat(32)],
    ["Array<number> of 32", Array.from({ length: 32 }, (_, i) => i + 1)],
    ["Int8Array of 32", new Int8Array(32).fill(7)],
    ["Float64Array of 32", new Float64Array(32).fill(7)],
  ];

  test("isValidPrivateKey answers false rather than true or throwing", () => {
    for (const [name, v] of notBytes) {
      expect(isValidPrivateKey(v as Uint8Array), name).toBe(false);
    }
  });

  test("the key and hash guards reject them with a code", () => {
    const h = new Uint8Array(32).fill(9);
    for (const [name, v] of notBytes) {
      expect(errorCode(() => signHash(h, v as Uint8Array)), `signHash ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => publicKeyFromPrivate(v as Uint8Array)), `pubkey ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => encodeWif(v as Uint8Array, networks.mainnet, SignatureType.Ed25519)),
        `encodeWif ${name}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => signHash(v as Uint8Array, priv)), `hash ${name}`).toBe(
        "invalid-argument",
      );
    }
  });

  test("the script, hashing and transaction boundaries reject them too", () => {
    // The same guard the key entry points already had, at the boundaries that
    // were missed. `Array<number>` is the case that mattered most: it satisfies
    // `.length === 20`, and `Uint8Array.prototype.set` coerces each element, so
    // a 20-character *string* produced twenty zero bytes — a well-formed script
    // paying to a hash nobody holds.
    const wrong20: Array<[string, unknown]> = [
      ["undefined", undefined],
      ["null", null],
      ["number", 42],
      ["20-char string", "a".repeat(20)],
      ["Array<number> of 20", Array.from({ length: 20 }, () => 1)],
      ["Float64Array of 20", new Float64Array(20).fill(1)],
    ];
    for (const [name, v] of wrong20) {
      for (const [who, fn] of [
        // The four address encoders. They were left out of this table when the
        // guard was added to their script-side siblings, and were the one hash
        // boundary in the library that still minted a valid-checksum address
        // from a coerced value.
        ["pubKeyHashAddress", () => pubKeyHashAddress(v as Uint8Array, networks.mainnet)],
        ["scriptHashAddress", () => scriptHashAddress(v as Uint8Array, networks.mainnet)],
        ["pubKeyHashEd25519Address", () => pubKeyHashEd25519Address(v as Uint8Array, networks.mainnet)],
        ["pubKeyHashSchnorrAddress", () => pubKeyHashSchnorrAddress(v as Uint8Array, networks.mainnet)],
        ["payToPubKeyHashScript", () => payToPubKeyHashScript(v as Uint8Array)],
        ["payToScriptHashScript", () => payToScriptHashScript(v as Uint8Array)],
        ["payToPubKeyHashAltScript", () => payToPubKeyHashAltScript(v as Uint8Array, 1)],
        ["pushData", () => pushData(v as Uint8Array)],
        ["blake256", () => blake256(v as Uint8Array)],
        ["hash160", () => hash160(v as Uint8Array)],
        ["addOutput", () => new Transaction().addOutput(1n, v as Uint8Array)],
      ] as const) {
        expect(errorCode(fn), `${who}(${name})`).toBe("invalid-argument");
      }
    }

    // Public keys, both validators.
    for (const [name, v] of [
      ["undefined", undefined],
      ["null", null],
      ["33-char string", "a".repeat(33)],
      ["Array<number> of 33", Array.from({ length: 33 }, () => 2)],
      ["{length:33}", { length: 33 }],
    ] as const) {
      expect(errorCode(() => assertCompressedPubKey(v as Uint8Array, "t")), `compressed ${name}`)
        .toBe("invalid-argument");
      expect(errorCode(() => assertPubKey(v as Uint8Array, "t")), `pubkey ${name}`)
        .toBe("invalid-argument");
      // And through a real entry point, not just the validator.
      expect(errorCode(() => pubKeyAddress(v as Uint8Array, networks.mainnet)), `addr ${name}`)
        .toBe("invalid-argument");
    }

    // Outpoints: the shape is read two levels deep, so both levels need it.
    expect(errorCode(() => new Transaction().addInput(undefined as never))).toBe(
      "invalid-argument",
    );
    expect(
      errorCode(() => new Transaction().addInput({ hash: "x".repeat(32), index: 0, tree: 0 } as never)),
    ).toBe("invalid-argument");

    // The string entry points — the paste-an-address path, where a `null` from
    // an unchecked form field is the likeliest input of all.
    for (const [who, fn] of [
      ["decodeAddress", () => decodeAddress(undefined as never, networks.mainnet)],
      ["addressToScript", () => addressToScript(null as never, networks.mainnet)],
      ["decodeWif", () => decodeWif(42 as never)],
      ["ExtendedKey.fromString", () => ExtendedKey.fromString(undefined as never)],
    ] as const) {
      expect(errorCode(fn), who).toBe("invalid-argument");
    }
  });

  test("the predicates answer instead of throwing", () => {
    // A predicate that throws is a worse contract than one that says false, and
    // these are the shapes a caller reaches for a predicate *with*.
    for (const v of [undefined, null, 42, "aaaa", [1, 2, 3], { length: 25 }]) {
      expect(isValidEd25519PublicKey(v as Uint8Array), `ed25519 ${String(v)}`).toBe(false);
      expect(isValidPublicKey(v as Uint8Array), `pubkey ${String(v)}`).toBe(false);
      expect(isPayToPubKeyHash(v as Uint8Array), `p2pkh ${String(v)}`).toBe(false);
      expect(isPayToScriptHash(v as Uint8Array), `p2sh ${String(v)}`).toBe(false);
      expect(scriptParses(v as Uint8Array), `parses ${String(v)}`).toBe(false);
      expect(classifyScript(v as Uint8Array), `classify ${String(v)}`).toBeNull();
      expect(isValidAddress(v as string), `isValidAddress ${String(v)}`).toBe(false);
    }

    // Those shapes are refused by `@noble` on their own, so they do not exercise
    // isValidPublicKey's own guard. The value that did is a hex *string* of a
    // real key, which 1.x's `fromHex` accepted: the predicate attested to a key
    // the caller was not holding as bytes, and `verifyHash` took the same string.
    // Its two siblings in that file had the check; this one did not. 2.x's
    // `fromBytes` refuses the string too, so the guard is deliberately redundant
    // there and this pins the answer rather than the line that gives it.
    const realKey = publicKeyFromPrivate(priv);
    expect(isValidPublicKey(realKey), "precondition: the bytes are a key").toBe(true);
    expect(isValidPublicKey(bytesToHex(realKey) as unknown as Uint8Array), "hex string").toBe(
      false,
    );
  });

  test("a Buffer and a cross-realm Uint8Array still work", async () => {
    // The check is tag-based, not instanceof, for the same reason DcrError is
    // branded: instanceof is false for a typed array from another realm. Buffer
    // is a Uint8Array subclass and is the single most likely input in Node.
    const fromBuffer = Buffer.alloc(32, 7);
    expect(isValidPrivateKey(fromBuffer)).toBe(true);
    expect(signHash(new Uint8Array(32).fill(9), fromBuffer).length).toBeGreaterThan(64);

    const vm = await import("node:vm");
    const foreign = vm.runInNewContext("new Uint8Array(32).fill(7)") as Uint8Array;
    expect(foreign instanceof Uint8Array, "precondition: instanceof fails cross-realm").toBe(false);
    expect(isValidPrivateKey(foreign)).toBe(true);
    // Same key, same signature, whichever realm the bytes came from.
    expect(bytesToHex(signHash(new Uint8Array(32).fill(9), foreign))).toBe(
      bytesToHex(signHash(new Uint8Array(32).fill(9), new Uint8Array(32).fill(7))),
    );
  });
});

describe("the signature hash must be exactly 32 bytes", () => {
  // Scalar reduction is not injective, and neither @noble nor dcrd checks the
  // length — they agree byte-for-byte on what the malformed cases produce, which
  // is why this is a shared hazard rather than a divergence. dcrd needs no guard
  // because chainhash.Hash is [32]byte; a Uint8Array carries no length.
  const h32 = new Uint8Array(32).fill(9);

  test("a wrong-length hash is refused by both signHash and verifyHash", () => {
    for (const n of [0, 1, 31, 33, 64]) {
      const h = new Uint8Array(n).fill(9);
      expect(errorCode(() => signHash(h, priv)), `signHash ${n}`).toBe("bad-length");
      expect(
        errorCode(() => verifyHash(h, signHash(h32, priv), publicKeyFromPrivate(priv))),
        `verifyHash ${n}`,
      ).toBe("bad-length");
    }
    // The 32-byte case is unaffected, and still round-trips.
    expect(verifyHash(h32, signHash(h32, priv), publicKeyFromPrivate(priv))).toBe(true);
  });

  test("the guard closes two collisions, not just a length mismatch", () => {
    // Reverting it brings both of these back, and they are the actual defect:
    // the caller holds one byte string and the signature commits to another.
    const h31 = new Uint8Array(31).fill(9);
    const padLeft = new Uint8Array(32);
    padLeft.set(h31, 1); // 0x00 || h31 — signs identically to h31
    const h33 = new Uint8Array(33).fill(9);
    const truncated = h33.slice(0, 32); // h33 is silently cut down to this

    expect(errorCode(() => signHash(h31, priv))).toBe("bad-length");
    expect(errorCode(() => signHash(h33, priv))).toBe("bad-length");
    // Both of the colliding partners are legal 32-byte hashes and still sign,
    // so the guard rejects the ambiguous input without narrowing the valid set.
    expect(signHash(padLeft, priv).length).toBeGreaterThan(64);
    expect(signHash(truncated, priv).length).toBeGreaterThan(64);
    // And they are genuinely different messages, which is what made the silent
    // collision dangerous: distinct 32-byte hashes, distinct signatures.
    expect(bytesToHex(signHash(padLeft, priv))).not.toBe(bytesToHex(signHash(truncated, priv)));
  });
});

describe("the mnemonic wrappers keep their own errors", () => {
  // @scure throws untyped errors with messages that vary by case — for an
  // unknown word 1.x inlined the entire 2048-word list and 2.x echoes the word
  // as-is — so these are wrapped rather than matched on.
  const phrase = generateMnemonic(128);

  test("strength, entropy size and wordlist size are rejected with their own codes", () => {
    for (const s of [0, 64, 127, 129, 288]) {
      expect(errorCode(() => generateMnemonic(s)), `strength ${s}`).toBe("out-of-range");
    }
    for (const s of [NaN, 128.5, Infinity]) {
      expect(errorCode(() => generateMnemonic(s)), `strength ${s}`).toBe("not-an-integer");
    }
    for (const n of [15, 17, 18, 33, 0]) {
      expect(errorCode(() => entropyToMnemonic(new Uint8Array(n))), `entropy ${n}`).toBe(
        "bad-length",
      );
    }
    // `Wordlist` is readonly string[], so a short list type-checks fine.
    const short = ["abandon", "ability"];
    expect(errorCode(() => generateMnemonic(128, short))).toBe("invalid-argument");
    expect(errorCode(() => entropyToMnemonic(new Uint8Array(16), short))).toBe("invalid-argument");
    expect(errorCode(() => mnemonicToEntropy(phrase, short))).toBe("invalid-argument");
    expect(errorCode(() => mnemonicToMasterKey(phrase, networks.mainnet, "", short))).toBe(
      "invalid-argument",
    );
  });

  test("mnemonicToSeed decides exactly what @scure decides", () => {
    // The word-count and type checks are made here rather than caught from
    // @scure, so they have to agree with it exactly or a phrase that works today
    // starts throwing. Normalization is the subtle part: NFKD maps a no-break
    // space to a plain one, *creating* a word boundary, so the count has to be
    // taken after normalizing and split on a single space, as @scure does.
    const w = "abandon";
    const nbsp = "\u00a0";
    const probes: string[] = [
      Array(12).fill(w).join(" "),
      Array(11).fill(w).join(" "),
      Array(13).fill(w).join(" "),
      Array(15).fill(w).join(" "),
      Array(24).fill(w).join(" "),
      Array(25).fill(w).join(" "),
      "",
      "   ",
      Array(12).fill(w).join("\t"),
      Array(12).fill(w).join("  "),
      // NFKD-active: the no-break space becomes a separator, so this is 12 words.
      Array(6).fill(w).join(" ") + nbsp + Array(6).fill(w).join(" "),
      // A compatibility ligature and a combining sequence, neither of which
      // changes the word count but both of which change the normalized string.
      "ﬁ " + Array(11).fill(w).join(" "),
      "ẛ̣ " + Array(11).fill(w).join(" "),
      Array(12).fill("zzzzzz").join(" "), // legal count, unknown words: accepted
    ];
    for (const p of probes) {
      const label = JSON.stringify(p).slice(0, 48);
      // Each accepted probe costs two PBKDF2 runs of 2048 HMAC-SHA512 rounds, one
      // per side, so the seeds are kept rather than recomputed for the byte
      // comparison below — recomputing doubled the cost of the whole test.
      let theirs: Uint8Array | null = null;
      try {
        theirs = scureMnemonicToSeedSync(p);
      } catch {
        theirs = null;
      }
      let ours: Uint8Array | null = null;
      try {
        ours = mnemonicToSeed(p);
      } catch (e) {
        ours = null;
        // It must be *our* check that rejected, not a throw leaking out of
        // @scure. Without this the assertion below cannot tell the two apart —
        // a pre-check that is too permissive still ends up rejecting, just with
        // an untyped error, which is the failure this function was rewritten to
        // remove.
        expect(isDcrError(e), `DcrError for ${label}`).toBe(true);
      }
      expect(ours !== null, `verdict for ${label}`).toBe(theirs !== null);
      // And where both accept, the bytes must be identical — this is a
      // key-derivation primitive, so the check must gate without altering.
      if (theirs !== null && ours !== null) {
        expect(bytesToHex(ours), `bytes for ${label}`).toBe(bytesToHex(theirs));
      }
    }
    // 2048 HMAC-SHA512 rounds per side per accepted probe is real work, and the
    // default 5s bound is not a meaningful statement about it — this timed out on
    // CI at 5264ms while passing locally in 2011ms.
  }, 30_000);

  test("a non-string is an argument fault, not a bad mnemonic", () => {
    // @scure conflates the two: mnemonicToEntropy and mnemonicToSeed throw the
    // same untyped error for a number as for a bad checksum, and
    // validateMnemonic just answers false — so mnemonicToMasterKey told a caller
    // who passed a number that their checksum was wrong.
    for (const bad of [12345, null, undefined, new Uint8Array(12), {}, ["a"]]) {
      const label = `${Object.prototype.toString.call(bad)}`;
      for (const [who, fn] of [
        ["mnemonicToSeed", () => mnemonicToSeed(bad as unknown as string)],
        ["mnemonicToEntropy", () => mnemonicToEntropy(bad as unknown as string)],
        [
          "mnemonicToMasterKey",
          () => mnemonicToMasterKey(bad as unknown as string, networks.mainnet),
        ],
      ] as Array<[string, () => unknown]>) {
        expect(errorCode(fn), `${who}(${label})`).toBe("invalid-argument");
      }
    }
    // A string that is a bad phrase still reports the phrase, not the type.
    const w = "abandon";
    expect(errorCode(() => mnemonicToSeed(Array(11).fill(w).join(" ")))).toBe("invalid-mnemonic");
    expect(errorCode(() => mnemonicToSeed(""))).toBe("invalid-mnemonic");
    expect(errorCode(() => mnemonicToEntropy(Array(12).fill("zzzzzz").join(" ")))).toBe(
      "invalid-mnemonic",
    );
  });

  test("mnemonicToSeed names the word count it got", () => {
    const w = "abandon";
    try {
      mnemonicToSeed(Array(13).fill(w).join(" "));
      throw new Error("expected a throw");
    } catch (e) {
      expect((e as Error).message).toMatch(/got 13$/);
    }
  });

  test("a bad phrase is invalid-mnemonic, whichever way it is bad", () => {
    const wrongCount = "abandon abandon abandon";
    const unknownWord = phrase.replace(/^\S+/, "zzzzzz");
    for (const bad of [wrongCount, unknownWord, ""]) {
      expect(errorCode(() => mnemonicToEntropy(bad)), JSON.stringify(bad)).toBe("invalid-mnemonic");
    }
    // The word count is enforced by @scure even on the unchecked primitive, so
    // this one is a DcrError too rather than a bare Error.
    expect(errorCode(() => mnemonicToSeed(wrongCount))).toBe("invalid-mnemonic");
    // Round-trip still works, so the wrappers are not swallowing valid input.
    expect(entropyToMnemonic(mnemonicToEntropy(phrase))).toBe(phrase);
  });

  test("an unpaired surrogate is a typed fault, not @scure's bare TypeError", () => {
    // A string holding half a UTF-16 surrogate pair has no UTF-8 encoding. @scure
    // 1.x encoded each half as U+FFFD, so "\uD800", "\uDBFF" and "\uFFFD" keyed
    // one seed; 2.x refuses the string inside its own `nfkd`, as a bare
    // TypeError. The phrase is invalid-mnemonic, which is what the checksummed
    // paths already report for it; the passphrase is an argument fault.
    const twelve = Array(12).fill("abandon").join(" ");
    for (const lone of ["\uD800", "\uDBFF", "\uDC00", "\uDFFF", "\uDE00\uD83D"]) {
      const label = JSON.stringify(lone);
      // Precondition: without the guards these reach @scure, which throws
      // something that is not a DcrError.
      expect(() => scureMnemonicToSeedSync(twelve + lone), `@scure phrase ${label}`).toThrow(
        TypeError,
      );
      expect(() => scureMnemonicToSeedSync(twelve, lone), `@scure passphrase ${label}`).toThrow(
        TypeError,
      );

      expect(errorCode(() => mnemonicToSeed(twelve + lone)), `seed phrase ${label}`).toBe(
        "invalid-mnemonic",
      );
      expect(errorCode(() => mnemonicToSeed(lone + twelve)), `seed phrase ${label} first`).toBe(
        "invalid-mnemonic",
      );
      expect(errorCode(() => mnemonicToSeed(phrase, lone)), `seed passphrase ${label}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => mnemonicToMasterKey(phrase, networks.mainnet, "x" + lone)),
        `masterKey passphrase ${label}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => mnemonicToMasterKey(phrase + lone, networks.mainnet)),
        `masterKey phrase ${label}`,
      ).toBe("invalid-mnemonic");
      expect(errorCode(() => mnemonicToEntropy(phrase + lone)), `entropy ${label}`).toBe(
        "invalid-mnemonic",
      );
      expect(validateMnemonic(phrase + lone), `validate ${label}`).toBe(false);
    }
    // A *paired* surrogate is well-formed: still a passphrase, still a word, and
    // still the bytes @scure derives.
    const key = "\uD83D\uDD11";
    expect(bytesToHex(mnemonicToSeed(phrase, key))).toBe(
      bytesToHex(scureMnemonicToSeedSync(phrase, key)),
    );
    const withPair = key + " " + Array(11).fill("abandon").join(" ");
    expect(bytesToHex(mnemonicToSeed(withPair))).toBe(
      bytesToHex(scureMnemonicToSeedSync(withPair)),
    );
  });
});

describe("typed errors", () => {
  // The motivating case: a wallet UI needs different copy for a mistyped address
  // than for a right-address-wrong-network paste. Message matching could not tell
  // them apart, and matching on prose is not an API in the first place.
  test("distinguish the failures a caller must react to differently", () => {
    const hash = hexToBytes(vectors.keys.pubkeyHash160);
    const onTestnet = pubKeyHashAddress(hash, networks.testnet3);
    const mainnetAddr = pubKeyHashAddress(hash, networks.mainnet);
    const typo = mainnetAddr.slice(0, -1) + (mainnetAddr.endsWith("X") ? "Y" : "X");

    expect(errorCode(() => addressToScript(onTestnet, networks.mainnet))).toBe("wrong-network");
    expect(errorCode(() => addressToScript(typo, networks.mainnet))).toBe("bad-checksum");
    expect(errorCode(() => addressToScript("not an address", networks.mainnet))).toBe(
      "invalid-base58",
    );
    expect(errorCode(() => addressToScript("z".repeat(500), networks.mainnet))).toBe(
      "input-too-long",
    );
  });

  test("every throw is a DcrError carrying a code", () => {
    const thrown = [
      () => decodeWif("nonsense"),
      () => ExtendedKey.fromString("nonsense"),
      () => mnemonicToMasterKey("not a mnemonic", networks.mainnet),
      () => calcSignatureHash(subScript, 0x100, oneInputTx(), 0),
      () => new Transaction().addInput({ hash: new Uint8Array(3), index: 0, tree: 0 }),
      () => signHash(new Uint8Array(32), new Uint8Array(32)),
      () => publicKeyFromPrivate(new Uint8Array(32)),
      () => signP2PKHInput(oneInputTx(), 0, subScript, new Uint8Array(32)),
      () => mnemonicToEntropy("not a mnemonic"),
      () => new Writer().varInt(1.5),
      // A non-number, not just a non-integer: the guard beside it tests
      // `typeof v === "number"` first, so this is the case that used to slip
      // past it into `BigInt()` and out as a bare TypeError.
      () => new Writer().varInt(null as unknown as number),
    ];
    for (const fn of thrown) {
      let caught: unknown;
      try {
        fn();
      } catch (e) {
        caught = e;
      }
      expect(caught, `${fn}`).toBeInstanceOf(DcrError);
      expect(isDcrError(caught)).toBe(true);
      expect(typeof (caught as DcrError).code).toBe("string");
      // The message still reads for humans, and names the operation.
      expect((caught as DcrError).message).toMatch(/^\w[\w.]*: \S/);
      expect((caught as DcrError).name).toBe("DcrError");
    }
  });

  test("no thrown message carries content the caller chose", () => {
    // Two ways a caller's value used to reach the message verbatim: a string
    // echoed as-is (a pasted address with a newline or an ESC in it), and an
    // object's own `toString` invoked by the interpolation. Neither is a break
    // in a library that logs nothing, but the message is exactly what ends up in
    // someone else's log line or UI, and unbounded echo makes it a log-flood
    // primitive besides.
    const INJ = "[31mINJECT\nSECOND LINE ";
    const hostile = { toString: () => INJ, valueOf: () => INJ };
    const huge = "9".repeat(200);

    // `viaObject` marks the cases where the caller's value is an object: there,
    // its `toString` must never run at all. Where the value is a string, the
    // text is legitimately echoed back — escaped and clipped, not redacted.
    const calls: Array<[string, () => unknown, boolean]> = [
      ["base58Decode via decodeAddress", () => decodeAddress("Ds" + INJ, networks.mainnet), false],
      ["hardened", () => hardened(hostile as unknown as number), true],
      ["ExtendedKey.derive", () => masterKey().derive(hostile as unknown as number), true],
      ["ExtendedKey.derivePath", () => masterKey().derivePath("m/" + INJ), false],
      ["derivePath long segment", () => masterKey().derivePath("m/" + huge + "x"), false],
      ["copyOf", () => copyOf(new Uint8Array(4), hostile as unknown as number, 1), true],
      ["Writer.u32", () => new Writer().u32(hostile as unknown as number), true],
      ["Writer.varInt", () => new Writer().varInt(hostile as unknown as number), true],
      ["Reader.bytes object", () => new Reader(new Uint8Array(4)).bytes(hostile as unknown as number), true],
      ["Reader.bytes string", () => new Reader(new Uint8Array(4)).bytes(INJ as unknown as number), false],
      ["Reader.bytes symbol", () => new Reader(new Uint8Array(4)).bytes(Symbol("x") as unknown as number), true],
      ["addInput tree", () => oneInputTx().addInput({ hash: new Uint8Array(32), index: 0, tree: hostile as unknown as number }), true],
      ["calcSignatureHash hash type", () => calcSignatureHash(subScript, hostile as unknown as number, oneInputTx(), 0), true],
      ["calcSignatureHash index", () => calcSignatureHash(subScript, SigHashType.All, oneInputTx(), hostile as unknown as number), true],
      ["signP2PKHInput index", () => signP2PKHInput(oneInputTx(), hostile as unknown as number, subScript, priv), true],
      ["signP2PKHInputs duplicate object idx", () => signP2PKHInputs(oneInputTx(), [{ idx: hostile as unknown as number, subScript, privateKey: priv }, { idx: hostile as unknown as number, subScript, privateKey: priv }]), true],
      ["signP2PKHInputs duplicate string idx", () => signP2PKHInputs(oneInputTx(), [{ idx: INJ as unknown as number, subScript, privateKey: priv }, { idx: INJ as unknown as number, subScript, privateKey: priv }]), false],
      ["signP2PKHInputs duplicate symbol idx", () => { const sym = Symbol("x") as unknown as number; return signP2PKHInputs(oneInputTx(), [{ idx: sym, subScript, privateKey: priv }, { idx: sym, subScript, privateKey: priv }]); }, true],
      ["assertSignableSigHashType", () => assertSignableSigHashType(hostile as unknown as number), true],
      ["generateMnemonic", () => generateMnemonic(hostile as unknown as number), true],
      ["wordlist repeated entry", () => {
        const list = [...englishWordlist];
        list[0] = list[1] = INJ + huge;
        return validateMnemonic("x", list);
      }, false],
      ["dcrToAtoms", () => dcrToAtoms(INJ), false],
      ["dcrToAtoms long", () => dcrToAtoms(huge + "x"), false],
      ["payToPubKeyHashAltScript sigType", () => payToPubKeyHashAltScript(pkh, hostile as unknown as 1), true],
      ["packVersion version", () => packVersion(hostile as unknown as number, 0), true],
      ["packVersion serType", () => packVersion(1, hostile as unknown as number), true],
      ["tx.version via serialize", () => {
        const tx = oneInputTx();
        tx.version = hostile as unknown as number;
        return tx.serialize();
      }, true],
      ["tx.version long", () => {
        const tx = oneInputTx();
        tx.version = (huge + "x") as unknown as number;
        return tx.serialize();
      }, false],
    ];

    for (const [who, fn, viaObject] of calls) {
      let message = "";
      try {
        fn();
      } catch (e) {
        expect(e, who).toBeInstanceOf(DcrError);
        message = (e as DcrError).message;
      }
      expect(message, `${who} threw nothing`).not.toBe("");
      // No control characters, whatever the source: the message stays one line
      // and cannot start a terminal escape sequence.
      // eslint-disable-next-line no-control-regex
      expect(message, `${who}: ${JSON.stringify(message)}`).not.toMatch(/[\u0000-\u001f\u007f]/);
      // Bounded, so a long argument cannot become a long log line.
      expect(message.length, `${who} message length`).toBeLessThan(200);
      // An object never gets to speak: its `toString`/`valueOf` is not called.
      if (viaObject) expect(message, `${who} invoked toString`).not.toContain("INJECT");
    }
  });

  test("a string's C1 controls and line separators are escaped like its C0 ones", () => {
    // The escape used to stop at the ASCII controls. U+0080 to U+009F are
    // controls too — U+009B is a one-character CSI, U+0085 a next-line — and
    // U+2028 and U+2029 end a line wherever Unicode line breaks are honoured,
    // so each of them could still split a log line or start a terminal sequence.
    const calls: Array<[string, string, () => unknown]> = [
      ["base58Decode", "\\u009b", () => base58Decode("\u009b31mDs")],
      ["decodeAddress", "\\u0085", () => decodeAddress("Ds\u0085x", networks.mainnet)],
      ["dcrToAtoms", "\\u2028", () => dcrToAtoms("1\u2028FAKE")],
      ["ExtendedKey.derivePath", "\\u2029", () => masterKey().derivePath("m/\u2029x")],
      ["dcrToAtoms, both ends of the range", "\\u0080", () => dcrToAtoms("\u0080\u009f")],
    ];
    for (const [who, escaped, fn] of calls) {
      let caught: unknown;
      try {
        fn();
      } catch (e) {
        caught = e;
      }
      expect(caught, who).toBeInstanceOf(DcrError);
      const message = (caught as DcrError).message;
      // eslint-disable-next-line no-control-regex
      expect(message, `${who}: ${JSON.stringify(message)}`).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
      // Still says which character it was.
      expect(message, who).toContain(escaped);
    }
    // Printable text beyond ASCII is not a control and is left as it was.
    let plain = "";
    try {
      dcrToAtoms("1é€");
    } catch (e) {
      plain = (e as DcrError).message;
    }
    expect(plain).toContain('"1é€"');
  });

  test("surrogate pairs are never split, lone surrogates are escaped, and huge BigInts are clipped", () => {
    // base58Decode indexed by UTF-16 code unit, turning a pasted supplementary
    // character into its bare high surrogate, while shown sliced at code unit 32
    // before iterating code points and left lone surrogates unescaped.
    let base58Msg = "";
    try {
      decodeAddress("Ds🔑", networks.mainnet);
    } catch (e) {
      base58Msg = (e as DcrError).message;
    }
    expect(base58Msg).not.toMatch(/\p{Surrogate}/u);
    expect(base58Msg).toContain('"🔑"');

    let straddleMsg = "";
    try {
      dcrToAtoms("1".repeat(31) + "🔑");
    } catch (e) {
      straddleMsg = (e as DcrError).message;
    }
    expect(straddleMsg).not.toMatch(/\p{Surrogate}/u);
    expect(straddleMsg).not.toContain("\\ud83d");
    expect(straddleMsg).toContain(`"${"1".repeat(31)}"… (33 characters)`);

    for (const [who, expected, fn] of [
      ["high surrogate", "\\ud800", () => dcrToAtoms("1\ud800")],
      ["low surrogate", "\\udfff", () => dcrToAtoms("1\udfff")],
      ["base58 lone surrogate", "\\ud83d", () => base58Decode("Ds\ud83d")],
    ] as const) {
      let msg = "";
      try {
        fn();
      } catch (e) {
        msg = (e as DcrError).message;
      }
      expect(msg, who).not.toMatch(/\p{Surrogate}/u);
      expect(msg, who).toContain(expected);
    }

    // Oversized BigInts stay bounded like oversized strings; short ones stay bare.
    let hugeBigMsg = "";
    try {
      hardened((10n ** 500n) as unknown as number);
    } catch (e) {
      hugeBigMsg = (e as DcrError).message;
    }
    expect(hugeBigMsg.length).toBeLessThan(200);
    expect(hugeBigMsg).toContain("… (501 characters)");

    let smallBigMsg = "";
    try {
      hardened(42n as unknown as number);
    } catch (e) {
      smallBigMsg = (e as DcrError).message;
    }
    expect(smallBigMsg).toContain("got 42");
  });

  test("an object's own Symbol.toStringTag cannot write the message", () => {
    // The third way in, after a string echoed as-is and an object's `toString`:
    // a rejected value is named through `Object.prototype.toString`, which reads
    // `Symbol.toStringTag` off the value itself. A data property put the whole
    // tag into the message, an accessor did the same, and one that throws
    // replaced the `DcrError` with whatever it threw.
    const INJ = "x\n2026-01-01 FAKE LOG LINE \u001b[31m";
    const hostile: Array<[string, object]> = [
      ["data property", { [Symbol.toStringTag]: INJ + "A".repeat(5000) }],
      ["accessor", { get [Symbol.toStringTag]() { return INJ; } }],
      ["throwing accessor", { get [Symbol.toStringTag](): string { throw new Error("from the caller's getter"); } }],
    ];
    for (const [how, v] of hostile) {
      const calls: Array<[string, () => unknown]> = [
        ["base58Decode", () => base58Decode(v as unknown as string)],
        ["dcrToAtoms", () => dcrToAtoms(v as unknown as string)],
        // Through `shown`, which hands anything that is not a primitive on.
        ["hardened", () => hardened(v as unknown as number)],
      ];
      for (const [who, fn] of calls) {
        let caught: unknown;
        try {
          fn();
        } catch (e) {
          caught = e;
        }
        expect(caught, `${who}, ${how}`).toBeInstanceOf(DcrError);
        const message = (caught as DcrError).message;
        // eslint-disable-next-line no-control-regex
        expect(message, `${who}, ${how}: ${JSON.stringify(message).slice(0, 120)}`).not.toMatch(/[\u0000-\u001f\u007f]/);
        expect(message.length, `${who}, ${how} message length`).toBeLessThan(200);
        expect(message, `${who}, ${how}`).toContain("got object");
      }
    }

    // Honest values keep the names they had, built-in tags with a space or a
    // dot in them included.
    const named: Array<[unknown, string]> = [
      [new Map(), "got map"],
      [new ArrayBuffer(4), "got arraybuffer"],
      [new Int8Array(4), "got int8array"],
      [[].values(), "got array iterator"],
      [new Intl.Collator(), "got intl.collator"],
      [null, "got null"],
      [undefined, "got undefined"],
      [7, "got number"],
    ];
    for (const [v, expected] of named) {
      let message = "";
      try {
        base58Decode(v as string);
      } catch (e) {
        message = (e as DcrError).message;
      }
      expect(message, expected).toContain(expected);
    }
  });

  test("the guards a mutation could delete unnoticed", () => {
    // Each assertion here corresponds to a guard that could be removed from
    // src/ with the entire suite still passing. Grouped rather than scattered
    // because what they have in common is precisely that nothing reached them.

    // copyOf's overrun check. `subarray` clamps instead of throwing, so without
    // it an over-long read silently returns a short buffer zero-padded to the
    // requested length — a truncated key or hash that looks the right size.
    expect(errorCode(() => copyOf(new Uint8Array(4), 0, 5))).toBe("out-of-range");
    expect(errorCode(() => copyOf(new Uint8Array(4), 3, 2))).toBe("out-of-range");
    expect(errorCode(() => copyOf(new Uint8Array(4), 5, 0))).toBe("out-of-range");
    expect(copyOf(new Uint8Array(4).fill(7), 2, 2)).toEqual(Uint8Array.of(7, 7)); // exact fit still works

    // assertPubKey's prefix check. Length alone admits 33 or 65 bytes of
    // anything; the prefix is what says which serialization the bytes claim to
    // be, and a mismatch means the remaining bytes are being read as the wrong
    // coordinate form.
    const compressed = publicKeyFromPrivate(priv, true);
    const uncompressed = publicKeyFromPrivate(priv, false);
    expect(() => assertPubKey(compressed, "t")).not.toThrow();
    expect(() => assertPubKey(uncompressed, "t")).not.toThrow();
    for (const bad of [0x00, 0x01, 0x04, 0x05, 0xff]) {
      const k = Uint8Array.from(compressed);
      k[0] = bad; // 33 bytes, but 0x04 is the uncompressed marker
      expect(errorCode(() => assertPubKey(k, "t")), `33-byte prefix 0x${bad.toString(16)}`).toBe(
        "invalid-public-key",
      );
    }
    for (const bad of [0x02, 0x03, 0x00, 0xff]) {
      const k = Uint8Array.from(uncompressed);
      k[0] = bad; // 65 bytes, but 0x02/0x03 are compressed markers
      expect(errorCode(() => assertPubKey(k, "t")), `65-byte prefix 0x${bad.toString(16)}`).toBe(
        "invalid-public-key",
      );
    }

    // ExtendedKey.fromSeed's 16..64 byte bound — BIP32's stated range. Outside
    // it HMAC-SHA512 still yields a usable-looking master key, so without the
    // check a 1-byte "seed" produces a real wallet with almost no entropy.
    for (const n of [0, 1, 15, 65, 128]) {
      expect(errorCode(() => ExtendedKey.fromSeed(new Uint8Array(n).fill(1), networks.mainnet)),
        `seed ${n}`).toBe("out-of-range");
    }
    for (const n of [16, 32, 64]) {
      expect(ExtendedKey.fromSeed(new Uint8Array(n).fill(1), networks.mainnet).isPrivate,
        `seed ${n}`).toBe(true);
    }

    // decodeAddress's unknown-prefix code. Every other rejection on this path
    // has its own code, and a UI branching on hasErrorCode needs to tell "this
    // is not a Decred address" from "this is a testnet address" — the two are
    // different messages to show a user.
    const twoByte = (a: number, b: number): string =>
      checkEncode(Uint8Array.from([a, b, ...new Uint8Array(20)]));
    expect(errorCode(() => decodeAddress(twoByte(0x00, 0x00)))).toBe("unknown-prefix");
    expect(errorCode(() => decodeAddress(twoByte(0xff, 0xff)))).toBe("unknown-prefix");
    // Not merely "any bad address": a real address on another network is a
    // *different* code, which is the distinction the guard exists to make.
    const onTestnet = pubKeyHashAddress(pkh, networks.testnet3);
    expect(errorCode(() => decodeAddress(onTestnet, networks.mainnet))).toBe("wrong-network");
  });

  test("hasErrorCode is safe on an unknown value", () => {
    expect(hasErrorCode(new Error("plain"), "bad-checksum")).toBe(false);
    expect(hasErrorCode(undefined, "bad-checksum")).toBe(false);
    expect(hasErrorCode("a string", "bad-checksum")).toBe(false);
    expect(isDcrError(new Error("plain"))).toBe(false);
    // A look-alike is not a DcrError: the brand is what counts, not the name.
    const lookAlike = Object.assign(new Error("x"), { name: "DcrError", code: "bad-checksum" });
    expect(isDcrError(lookAlike)).toBe(false);
    expect(hasErrorCode(lookAlike, "bad-checksum")).toBe(false);
  });

  test("the guards accept a DcrError from a second copy of the module", async () => {
    // A dual ESM+CJS install hands `import` one bundle and `require` the other,
    // so one process holds two DcrError classes and `instanceof` is false across
    // them. A query string makes the loader instantiate the module again, which
    // reproduces exactly that. Built at runtime so `tsc` does not resolve it.
    const other: typeof import("../src/errors.js") = await import(
      /* @vite-ignore */ "../src/errors.js" + "?copy=2"
    );
    expect(other.DcrError).not.toBe(DcrError);
    const foreign = other.err("bad-checksum", "decodeWif", "checksum does not match");
    expect(foreign instanceof DcrError).toBe(false);
    expect(isDcrError(foreign)).toBe(true);
    expect(hasErrorCode(foreign, "bad-checksum")).toBe(true);
    expect(hasErrorCode(foreign, "wrong-network")).toBe(false);
  });
});

describe("a wrong shape must not be allowed to answer", () => {
  // The boundaries below all had a length or a range test but no shape test, so
  // the wrong shape was coerced instead of refused and the caller got a plausible
  // answer rather than an error: a different master key, a signature over a
  // different message, an output worth nothing. Each test names the value that
  // was silently accepted; deleting the guard it covers brings that value back.

  const wrongShapes: Array<[string, unknown]> = [
    ["undefined", undefined],
    ["null", null],
    ["number", 42],
    ["empty string", ""],
    ["blank string", " "],
    ["array", []],
    ["boolean", true],
    ["plain object", {}],
  ];

  test("fromSeed refuses a seed that is not bytes, however long it is", () => {
    // The worst of these: a 64-character hex seed sits inside the 16..64 window,
    // and @noble 1.x UTF-8-encoded a string before its own byte check ran, so
    // this did not fail — it returned a complete, valid, signable master key
    // derived from the ASCII text of the seed. 2.x throws, but a bare TypeError.
    const seed = new Uint8Array(32).fill(3);
    const asHex = bytesToHex(seed);
    for (const [name, v] of [
      ["hex string of a real seed", asHex],
      ["32-char string", "a".repeat(32)],
      ["Array<number> of 32", Array.from({ length: 32 }, () => 3)],
      ["array-like of 32", { length: 32 }],
      ["Int8Array of 32", new Int8Array(32).fill(3)],
      ...wrongShapes,
    ] as Array<[string, unknown]>) {
      expect(
        errorCode(() => ExtendedKey.fromSeed(v as Uint8Array, networks.mainnet)),
        `fromSeed ${name}`,
      ).toBe("invalid-argument");
    }

    // Not a vacuous guard: had the hex string been accepted it would have keyed a
    // different wallet, which is exactly what makes silence here expensive.
    const fromText = ExtendedKey.fromSeed(new TextEncoder().encode(asHex), networks.mainnet);
    expect(fromText.toString()).not.toBe(
      ExtendedKey.fromSeed(seed, networks.mainnet).toString(),
    );
  });

  test("the other extended-key entries reject a wrong shape with a code", () => {
    const key = masterKey();
    const serialized = key.serialize();
    for (const [name, v] of wrongShapes) {
      expect(
        errorCode(() => ExtendedKey.fromSerialized(v as Uint8Array)),
        `fromSerialized ${name}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => key.derivePath(v as string)), `derivePath ${name}`).toBe(
        "invalid-path",
      );
      expect(
        errorCode(() => key.derivePathBip32Std(v as string)),
        `derivePathBip32Std ${name}`,
      ).toBe("invalid-path");
    }
    // A 78-character string has the right length and was accepted by the length
    // test that used to stand alone here.
    expect(
      errorCode(() => ExtendedKey.fromSerialized("a".repeat(serialized.length) as unknown as Uint8Array)),
      "fromSerialized right-length string",
    ).toBe("invalid-argument");
  });

  test("a cached prefix that is not 32 real bytes cannot sign", () => {
    const tx = oneInputTx();
    const good = sigHashPrefixAll(tx);
    const truth = calcSignatureHash(subScript, SigHashType.All, tx, 0);

    // The cache is honoured when it is right: the guard must not cost the fast
    // path it protects.
    expect(bytesToHex(calcSignatureHash(subScript, SigHashType.All, tx, 0, good))).toBe(
      bytesToHex(truth),
    );

    // A 32-character string passed the length test and was written with
    // Writer.bytes, which coerces — so the preimage committed to 32 zero bytes
    // and stopped distinguishing transactions at all, while still returning a
    // well-formed signature.
    for (const [name, v] of [
      ["32-char string", "a".repeat(32)],
      ["Array<number> of 32", Array.from({ length: 32 }, () => 1)],
      ["array-like of 32", { length: 32 }],
      ["Float64Array of 32", new Float64Array(32).fill(1)],
    ] as Array<[string, unknown]>) {
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0, v as Uint8Array)),
        `calcSignatureHash ${name}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => rawTxInSignature(tx, 0, subScript, SigHashType.All, priv, v as Uint8Array)),
        `rawTxInSignature ${name}`,
      ).toBe("invalid-argument");
    }
  });

  test("an output value that is not a bigint is refused, not rounded to zero", () => {
    // "" and " " and [] all coerce to 0n through the BigInt range comparison, so
    // an output the caller meant to carry value serialized, hashed and signed as
    // a zero-atom output and handed the whole input to the miner as fee. The
    // plain number that looks like the likelier mistake already threw.
    for (const [name, v] of [...wrongShapes, ["numeric string", "100000000"]] as Array<
      [string, unknown]
    >) {
      expect(
        errorCode(() => new Transaction().addOutput(v as bigint, subScript)),
        `addOutput ${name}`,
      ).toBe("invalid-argument");
    }
    // And the same value on the input side, which reaches the same writer.
    const outPoint = { hash: new Uint8Array(32).fill(0xaa), index: 0, tree: TxTree.Regular };
    for (const [name, v] of [...wrongShapes, ["numeric string", "100000000"]] as Array<
      [string, unknown]
    >) {
      // null and undefined are how the documented default is taken; see below.
      if (v === undefined || v === null) continue;
      expect(
        errorCode(() => new Transaction().addInput(outPoint, { valueIn: v as bigint })),
        `addInput valueIn ${name}`,
      ).toBe("invalid-argument");
    }
    expect(
      errorCode(() =>
        new Transaction().addInput(outPoint, {
          signatureScript: "a".repeat(25) as unknown as Uint8Array,
        }),
      ),
      "addInput signatureScript",
    ).toBe("invalid-argument");
  });

  test("an option guard agrees with the default standing beside it", () => {
    // `opts.valueIn ?? NULL_VALUE_IN` and the truthiness test on
    // `signatureScript` both treat "not supplied" as including null, so a guard
    // testing `!== undefined` made these two options behave differently from
    // `sequence` and `blockHeight` next to them, and threw where 0.2.x returned
    // the documented default. JSON carries null and never undefined, so an input
    // rebuilt from an RPC response is the ordinary way to arrive here.
    const outPoint = { hash: new Uint8Array(32).fill(0xaa), index: 0, tree: TxTree.Regular };
    const omitted = new Transaction().addInput(outPoint, {});
    for (const [name, opts] of [
      ["valueIn null", { valueIn: null }],
      ["signatureScript null", { signatureScript: null }],
      ["signatureScript empty string", { signatureScript: "" }],
      ["sequence null", { sequence: null }],
      ["blockHeight null", { blockHeight: null }],
      ["blockIndex null", { blockIndex: null }],
    ] as Array<[string, object]>) {
      const tx = new Transaction().addInput(outPoint, opts);
      expect(bytesToHex(tx.serialize()), name).toBe(bytesToHex(omitted.serialize()));
    }
    // Explicitly: the value that used to come back, and came back again.
    expect(new Transaction().addInput(outPoint, { valueIn: null } as object).inputs[0]!.valueIn)
      .toBe(NULL_VALUE_IN);
  });

  test("the writer and its helpers refuse what they would otherwise coerce", () => {
    for (const [name, v] of [...wrongShapes, ["numeric string", "1"]] as Array<[string, unknown]>) {
      expect(errorCode(() => new Writer().u64(v as bigint)), `u64 ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => new Writer().i64(v as bigint)), `i64 ${name}`).toBe(
        "invalid-argument",
      );
    }
    for (const [name, v] of [
      ["4-char string", "abcd"],
      ["Array<number> of 4", [1, 2, 3, 4]],
      ["array-like of 4", { length: 4 }],
      ...wrongShapes,
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => new Writer().bytes(v as Uint8Array)), `bytes ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => copyOf(v as Uint8Array, 0, 4)), `copyOf ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => base58Encode(v as Uint8Array)), `base58Encode ${name}`).toBe(
        "invalid-argument",
      );
    }
    // A digit string was the dangerous one for base58Encode: it did not throw, it
    // encoded, producing a plausible string for bytes nobody held.
    expect(errorCode(() => base58Encode("1234" as unknown as Uint8Array)), "digits").toBe(
      "invalid-argument",
    );
  });

  test("amounts report an amount fault rather than a bare engine error", () => {
    for (const [name, v] of wrongShapes) {
      if (typeof v !== "string") {
        expect(errorCode(() => dcrToAtoms(v as string)), `dcrToAtoms ${name}`).toBe(
          "invalid-amount",
        );
      }
      if (typeof v !== "bigint") {
        expect(errorCode(() => atomsToDcr(v as bigint)), `atomsToDcr ${name}`).toBe(
          "invalid-amount",
        );
      }
    }
    // Still parses and formats what it always did.
    expect(dcrToAtoms(" 1.5 ")).toBe(150000000n);
    expect(atomsToDcr(150000000n)).toBe("1.50000000");
  });

  test("a passphrase is a string, or it is a fault — never String(v)", () => {
    // @scure 1.x's salt was "mnemonic" + passphrase, a concatenation that
    // stringified whatever it was handed, so null silently meant the passphrase
    // "null" and mnemonicToMasterKey silently returned a different wallet.
    // `?? null` is ordinary JavaScript and a NULL database column is the ordinary
    // way there. 2.x refuses a non-string itself, but as a bare TypeError.
    const phrase = generateMnemonic(128);
    for (const [name, v] of wrongShapes) {
      if (typeof v === "string") continue; // "" and " " are passphrases, and stay ones
      if (v === undefined) continue; // omitting it is how the default is taken
      expect(errorCode(() => mnemonicToSeed(phrase, v as string)), `seed ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => mnemonicToMasterKey(phrase, networks.mainnet, v as string)),
        `masterKey ${name}`,
      ).toBe("invalid-argument");
    }
    // Not vacuous: the string form these coerced to keys a different wallet.
    expect(bytesToHex(mnemonicToSeed(phrase, "null"))).not.toBe(
      bytesToHex(mnemonicToSeed(phrase)),
    );
  });

  test("validateMnemonic answers, but not about a wordlist it cannot use", () => {
    // The phrase is the subject of the predicate, so a non-string is `false` —
    // the same contract mnemonicToMasterKey already documents relying on. The
    // wordlist is the caller's configuration, so it throws, as it does at every
    // other entry in the module.
    for (const [, v] of wrongShapes) {
      if (typeof v === "string") continue;
      expect(validateMnemonic(v as string), `validateMnemonic ${String(v)}`).toBe(false);
    }
    expect(errorCode(() => validateMnemonic("x", ["a", "b"])), "short wordlist").toBe(
      "invalid-argument",
    );
    expect(validateMnemonic(generateMnemonic(128))).toBe(true);
  });

  test("encodeWif names a rejected signature type without quoting it", () => {
    // The one ${} interpolation left in the library that a caller-chosen object
    // could reach, and so the one place an argument could write the message.
    const hostile = { toString: () => "\n[ALERT] " + "A".repeat(500) };
    // That it throws at all, first: the assertions below all hold for a message
    // that was never set, so on their own they pass when the object is let
    // through and stored as whatever byte it coerces to.
    expect(errorCode(() => encodeWif(priv, networks.mainnet, hostile as unknown as SignatureType))).toBe(
      "unsupported-signature-type",
    );
    let message = "";
    try {
      encodeWif(priv, networks.mainnet, hostile as unknown as SignatureType);
    } catch (e) {
      message = (e as DcrError).message;
    }
    expect(message).not.toContain("ALERT");
    expect(message).not.toContain("\n");
    expect(message.length).toBeLessThan(120);
  });
});

describe("a network is the same network when its bytes are", () => {
  const hash = new Uint8Array(20).fill(0xab);
  const addr = pubKeyHashAddress(hash, networks.mainnet);

  test("a second copy of the module decodes what it encodes", async () => {
    // The real case, not a stand-in: a dual ESM+CJS install hands `import` one
    // bundle and `require` the other, so one process holds two `mainnet` objects
    // that agree in every byte and are not the same object. A query string makes
    // the loader instantiate the module again, which is the same shape.
    const other: typeof import("../src/networks.js") = await import(
      /* @vite-ignore */ "../src/networks.js" + "?copy=2"
    );
    expect(other.mainnet).not.toBe(networks.mainnet);
    expect(JSON.stringify(other.mainnet)).toBe(JSON.stringify(networks.mainnet));

    // The encoders always read the fields, so this half never broke...
    expect(pubKeyHashAddress(hash, other.mainnet)).toBe(addr);
    // ...while decoding compared the object, so it rejected its own output.
    expect(decodeAddress(addr, other.mainnet).network.name).toBe("mainnet");
    expect(isValidAddress(addr, other.mainnet)).toBe(true);
    expect(bytesToHex(addressToScript(addr, other.mainnet))).toBe(
      bytesToHex(addressToScript(addr, networks.mainnet)),
    );
  });

  test("so does a structural clone, however it was made", () => {
    for (const [name, clone] of [
      ["spread", { ...networks.mainnet }],
      ["JSON round trip", JSON.parse(JSON.stringify(networks.mainnet))],
      ["structuredClone", structuredClone(networks.mainnet)],
      ["renamed", { ...networks.mainnet, name: "my mainnet" }],
    ] as Array<[string, typeof networks.mainnet]>) {
      expect(decodeAddress(addr, clone).kind, name).toBe("pubkeyhash-ecdsa");
      expect(isValidAddress(addr, clone), name).toBe(true);
    }
  });

  test("a different network is still a different network", () => {
    // The fix must not make every network match every other one.
    expect(errorCode(() => decodeAddress(addr, networks.testnet3))).toBe("wrong-network");
    expect(isValidAddress(addr, networks.testnet3)).toBe(false);
    for (const net of Object.values(networks)) {
      const its = pubKeyHashAddress(hash, net);
      for (const other of Object.values(networks)) {
        expect(isValidAddress(its, other), `${net.name} address as ${other.name}`).toBe(
          net.name === other.name,
        );
      }
    }
    // A clone with one prefix altered is not mainnet, because that prefix is
    // what "the same network" means to this module.
    const altered = { ...networks.mainnet, pubKeyHashAddrId: [0x01, 0x02] as [number, number] };
    expect(errorCode(() => decodeAddress(addr, altered))).toBe("wrong-network");
  });

  test("the wrong-network message can no longer contradict itself", () => {
    // It used to read "address is a pubkeyhash-ecdsa address for mainnet, not
    // mainnet", because the branch was reached by identity failing rather than
    // by the networks actually differing.
    let message = "";
    try {
      decodeAddress(addr, networks.testnet3);
    } catch (e) {
      message = (e as DcrError).message;
    }
    expect(message).toContain("for mainnet");
    expect(message).toContain("not testnet3");
  });

  test("the wrong-network message does not repeat a network's name verbatim", () => {
    // `name` is the caller's: a `Network` is only required to carry a string
    // there, and one read out of a config file carries whatever the file said.
    // It was interpolated as-is, the one string argument left that reached a
    // message without being escaped or clipped.
    const named = (name: string) => {
      let message = "";
      try {
        decodeAddress(addr, { ...networks.testnet3, name });
      } catch (e) {
        expect(e).toBeInstanceOf(DcrError);
        expect((e as DcrError).code).toBe("wrong-network");
        message = (e as DcrError).message;
      }
      return message;
    };
    for (const name of ["x\n[ALERT] " + "A".repeat(5000), "\u001b[31mred", "a".repeat(300), ""]) {
      const message = named(name);
      expect(message, JSON.stringify(name).slice(0, 40)).toContain("for mainnet, not ");
      // eslint-disable-next-line no-control-regex
      expect(message, JSON.stringify(message).slice(0, 120)).not.toMatch(/[\u0000-\u001f\u007f]/);
      expect(message.length).toBeLessThan(200);
    }
    // An ordinary name still reads as it did, unquoted.
    expect(named("my-private-net.2")).toContain("for mainnet, not my-private-net.2");
  });

  test("an unknown prefix is still told apart from a wrong network", () => {
    const nonsense = checkEncode(new Uint8Array([0xff, 0xff, ...hash]));
    expect(errorCode(() => decodeAddress(nonsense, networks.mainnet))).toBe("unknown-prefix");
    expect(errorCode(() => decodeAddress(nonsense))).toBe("unknown-prefix");
  });

  test("omitting the network infers it; passing a non-network does not", () => {
    expect(decodeAddress(addr).network.name).toBe("mainnet");
    expect(decodeAddress(addr, undefined).network.name).toBe("mainnet");
    // A supplied argument that is not a network used to fall through to
    // network-agnostic decoding, which is the failure the parameter exists to
    // stop — `addressToScript` already refused it, and now so does this.
    for (const [name, v] of [
      ["null", null],
      ["number", 42],
      ["string", "mainnet"],
      ["empty object", {}],
      ["array", []],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => decodeAddress(addr, v as never)), `decodeAddress ${name}`).toBe(
        "invalid-argument",
      );
      expect(isValidAddress(addr, v as never), `isValidAddress ${name}`).toBe(false);
    }
  });
});

describe("the Ed25519 pay-to-pubkey alias is dcrd's, and is pinned here", () => {
  // The oddness bit means nothing for an Ed25519 key, so `decodePubKeyData`
  // masks it off rather than requiring it clear. Identifier bytes 0x01 and 0x81
  // therefore name the same address. That is not a bug to fix — dcrd's
  // stdaddr.DecodeAddressV0 masks identically and its AddressPubKeyEd25519V0
  // re-emits the 0x01 form, so both agree address-for-address and script-for-
  // script — but it is the one place `encode(decode(x)) === x` does not hold,
  // and nothing recorded it. Verified against the dcrd checkout: both bytes
  // decode, both give pkScript 20…51be, and dcrd re-encodes 0x81 as 0x01 too.
  const key = hexToBytes("0300000000000000000000000000000000000000000000000000000000000011");

  function pubKeyOf(address: string, net = networks.mainnet): Uint8Array {
    const d = decodeAddress(address, net);
    if (!("pubKey" in d)) throw new Error(`expected a pay-to-pubkey address, got ${d.kind}`);
    return d.pubKey;
  }

  function withIdentifier(ident: number, net = networks.mainnet): string {
    const data = new Uint8Array(1 + 32);
    data[0] = ident;
    data.set(key, 1);
    const full = new Uint8Array(2 + data.length);
    full[0] = net.pubKeyAddrId[0];
    full[1] = net.pubKeyAddrId[1];
    full.set(data, 2);
    return checkEncode(full);
  }

  test("both identifier bytes decode to the same key and the same script", () => {
    const canonical = withIdentifier(0x01);
    const alias = withIdentifier(0x81);
    expect(alias).not.toBe(canonical);
    // Pinned literally: these are the strings dcrd produced for this key.
    expect(canonical).toBe("DkM4SfQo6X7EVdti2hh2HXin7dcUHQokweXfEdxDhTXKaGeVHNA6B");
    expect(alias).toBe("DkRMFwzUYcBh4d9iQyjDjRoprkq57L1tojFUJRBPkCmCRuozsrZhg");

    for (const a of [canonical, alias]) {
      expect(decodeAddress(a, networks.mainnet).kind, a).toBe("pubkey-ed25519");
      expect(bytesToHex(pubKeyOf(a)), a).toBe(bytesToHex(key));
      expect(isValidAddress(a, networks.mainnet), a).toBe(true);
    }
    expect(bytesToHex(addressToScript(alias, networks.mainnet))).toBe(
      bytesToHex(addressToScript(canonical, networks.mainnet)),
    );
    // dcrd's script for this key, byte for byte.
    expect(bytesToHex(addressToScript(alias, networks.mainnet))).toBe(
      "20030000000000000000000000000000000000000000000000000000000000001151be",
    );
  });

  test("re-encoding normalises the alias away, as dcrd's String() does", () => {
    const alias = withIdentifier(0x81);
    const back = pubKeyEd25519Address(pubKeyOf(alias), networks.mainnet);
    expect(back).toBe(withIdentifier(0x01));
    expect(back).not.toBe(alias);

    // So an address string is not a stable identity for this one kind. It is for
    // every other: the same high bit on the secp256k1 suites names a genuinely
    // different key — the Y coordinate's oddness — and both forms round-trip.
    for (const ident of [0x00, 0x80]) {
      const a = withIdentifier(ident);
      const pub = pubKeyOf(a);
      expect(bytesToHex(pub).slice(0, 2), `identifier 0x${ident.toString(16)}`).toBe(
        ident & 0x80 ? "03" : "02",
      );
      expect(pubKeyAddress(pub, networks.mainnet), `round trip 0x${ident.toString(16)}`).toBe(a);
    }
    expect(pubKeyOf(withIdentifier(0x00))).not.toStrictEqual(pubKeyOf(withIdentifier(0x80)));
  });

  test("an unsupported suite byte is still refused", () => {
    for (const ident of [0x03, 0x04, 0x7f, 0x83, 0xff]) {
      expect(errorCode(() => decodeAddress(withIdentifier(ident), networks.mainnet)), `0x${ident.toString(16)}`)
        .toBe("unsupported-signature-type");
    }
  });
});

describe("signP2PKHInputs will not silently drop a signing it was asked for", () => {
  function threeInputTx(): Transaction {
    const tx = new Transaction();
    tx.version = 1;
    for (let i = 0; i < 3; i++) {
      const h = new Uint8Array(32);
      h[0] = 0x10 + i;
      tx.addInput({ hash: h, index: i, tree: TxTree.Regular }, { valueIn: 100000n });
    }
    tx.addOutput(250000n, subScript);
    return tx;
  }

  test("a repeated index is the caller's mistake, and is reported", () => {
    // The realistic shape is an off-by-one in a generated list: idx 1 written
    // twice and idx 2 never, so input 1 kept the *second* entry's signature —
    // over a different subScript, hence unspendable — and input 2 was left
    // unsigned. Both fail closed, and neither said anything.
    const tx = threeInputTx();
    expect(
      errorCode(() =>
        signP2PKHInputs(tx, [
          { idx: 0, subScript, privateKey: priv },
          { idx: 1, subScript, privateKey: priv },
          { idx: 1, subScript, privateKey: priv },
        ]),
      ),
    ).toBe("invalid-argument");
    // Rejected before anything was written, so the transaction is untouched.
    for (const input of tx.inputs) expect(input.signatureScript.length).toBe(0);
  });

  test("distinct indices in any order still sign, and are unchanged", () => {
    const straight = signP2PKHInputs(threeInputTx(), [
      { idx: 0, subScript, privateKey: priv },
      { idx: 1, subScript, privateKey: priv },
      { idx: 2, subScript, privateKey: priv },
    ]);
    const shuffled = signP2PKHInputs(threeInputTx(), [
      { idx: 2, subScript, privateKey: priv },
      { idx: 0, subScript, privateKey: priv },
      { idx: 1, subScript, privateKey: priv },
    ]);
    expect(bytesToHex(shuffled.serialize())).toBe(bytesToHex(straight.serialize()));
    for (const input of straight.inputs) expect(input.signatureScript.length).toBeGreaterThan(64);
    // Signing a subset is still allowed; only a repeat is not.
    const partial = signP2PKHInputs(threeInputTx(), [{ idx: 1, subScript, privateKey: priv }]);
    expect(partial.inputs[0]!.signatureScript.length).toBe(0);
    expect(partial.inputs[1]!.signatureScript.length).toBeGreaterThan(64);
  });

  test("a toSign that is not a list of entries is an argument fault", () => {
    // `""` was the one that answered: the old `for…of` walked no characters
    // and returned the transaction unsigned, as though it were done.
    for (const [name, v] of [
      ["empty string", ""],
      ["string", "ab"],
      ["undefined", undefined],
      ["null", null],
      ["plain object", {}],
      ["array holding a number", [1]],
      ["array holding null", [null]],
    ] as Array<[string, unknown]>) {
      const tx = threeInputTx();
      expect(errorCode(() => signP2PKHInputs(tx, v as never)), name).toBe("invalid-argument");
      for (const input of tx.inputs) expect(input.signatureScript.length, name).toBe(0);
    }
    // An empty list is still a list, and signs nothing.
    const tx = threeInputTx();
    expect(signP2PKHInputs(tx, []).serialize()).toEqual(threeInputTx().serialize());
  });

  test("an entry refused late leaves no input half-signed", () => {
    // Each script used to be assigned as soon as it was built, so a fault in the
    // last entry left the earlier inputs signed and the rest not. Entry 0 is
    // valid in every case; the fault is in the last.
    const zeroKey = new Uint8Array(32);
    for (const [name, last, code] of [
      ["unparseable subScript", { idx: 2, subScript: Uint8Array.of(0x4c), privateKey: priv }, "malformed-script"],
      ["unusable key", { idx: 2, subScript, privateKey: zeroKey }, "invalid-private-key"],
      ["index past the end", { idx: 3, subScript, privateKey: priv }, "out-of-range"],
    ] as const) {
      const tx = threeInputTx();
      const before = tx.inputs.map((input) => input.signatureScript);
      expect(
        errorCode(() =>
          signP2PKHInputs(tx, [
            { idx: 0, subScript, privateKey: priv },
            { idx: 1, subScript, privateKey: priv },
            last,
          ]),
        ),
        name,
      ).toBe(code);
      tx.inputs.forEach((input, i) => {
        expect(input.signatureScript, `${name}: input ${i}`).toBe(before[i]);
      });
    }
  });
});

describe("everything thrown is still a DcrError, including from the new guards", () => {
  // The guards added for the review found their own way to break the contract
  // they exist to serve: each proved one field and then read others that a
  // partial value does not have, so `hasErrorCode` went false and a catch that
  // rethrows anything that is not a DcrError started rethrowing. 0.2.x gave a
  // typed error for both of these.
  const hash = new Uint8Array(20).fill(0xab);
  const addr = pubKeyHashAddress(hash, networks.mainnet);
  const phrase = generateMnemonic(128);

  test("a partial network is an argument fault, not a TypeError", () => {
    const partials: Array<[string, unknown]> = [
      ["name only", { name: "mainnet" }],
      ["name and one prefix", { name: "mainnet", pubKeyHashAddrId: [0x07, 0x3f] }],
      ["a network missing one prefix", (() => {
        const n: Record<string, unknown> = { ...networks.mainnet };
        delete n.scriptHashAddrId;
        return n;
      })()],
      ["prefix of the wrong length", { ...networks.mainnet, pubKeyAddrId: [1] }],
      ["prefix holding non-numbers", { ...networks.mainnet, pubKeyAddrId: ["a", "b"] }],
      ["name of the wrong type", { ...networks.mainnet, name: 42 }],
    ];
    for (const [name, v] of partials) {
      expect(errorCode(() => decodeAddress(addr, v as never)), `decodeAddress ${name}`)
        .toBe("invalid-argument");
      expect(errorCode(() => addressToScript(addr, v as never)), `addressToScript ${name}`)
        .toBe("invalid-argument");
      expect(isValidAddress(addr, v as never), `isValidAddress ${name}`).toBe(false);
    }
    // Still a complete network, so it still works.
    expect(decodeAddress(addr, { ...networks.mainnet }).network.name).toBe("mainnet");
  });

  test("a wordlist that is not a list is an argument fault, not a TypeError", () => {
    for (const [name, v] of [
      ["null", null],
      ["number", 7],
      ["string", "english"],
      ["object", {}],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => validateMnemonic(phrase, v as never)), `validateMnemonic ${name}`)
        .toBe("invalid-argument");
      expect(errorCode(() => mnemonicToEntropy(phrase, v as never)), `mnemonicToEntropy ${name}`)
        .toBe("invalid-argument");
      expect(
        errorCode(() => mnemonicToMasterKey(phrase, networks.mainnet, "", v as never)),
        `mnemonicToMasterKey ${name}`,
      ).toBe("invalid-argument");
    }
    expect(validateMnemonic(phrase)).toBe(true);
  });

  test("a wordlist entry that is not a well-formed string is an argument fault", () => {
    // @scure 2.x checks every entry, but throws a bare TypeError out of
    // entropyToMnemonic and generateMnemonic, and inside validateMnemonic and
    // mnemonicToEntropy it catches its own throw, so a wordlist fault came out
    // as `false` and invalid-mnemonic, blaming the phrase. A non-string entry
    // escaped the first two as a bare error under 1.x as well.
    const lone = [...englishWordlist];
    lone[2047] = "zoo\uD800";
    const numeric: unknown[] = [...englishWordlist];
    numeric[5] = 42;
    for (const [name, list] of [
      ["unpaired surrogate", lone],
      ["non-string", numeric],
    ] as Array<[string, string[]]>) {
      expect(errorCode(() => generateMnemonic(128, list)), `generateMnemonic ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => entropyToMnemonic(new Uint8Array(16), list)),
        `entropyToMnemonic ${name}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => validateMnemonic(phrase, list)), `validateMnemonic ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => mnemonicToEntropy(phrase, list)), `mnemonicToEntropy ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => mnemonicToMasterKey(phrase, networks.mainnet, "", list)),
        `mnemonicToMasterKey ${name}`,
      ).toBe("invalid-argument");
    }
    // A well-formed copy of the list is still a list.
    expect(validateMnemonic(phrase, [...englishWordlist])).toBe(true);
    expect(entropyToMnemonic(new Uint8Array(16), [...englishWordlist])).toBe(
      entropyToMnemonic(new Uint8Array(16)),
    );
  });

  test("a wordlist that holds a word twice is an argument fault", () => {
    // A repeated entry gives a phrase word two readings, and @scure checks for
    // it in neither version: 1.x decoded through a Map built from the list, so
    // the word meant its last index, and 2.x uses `indexOf`, its first. "laptop"
    // is English index 1000; this list holds it at 5 as well.
    const dup = [...englishWordlist];
    dup[5] = englishWordlist[1000]!;
    const ends = [...englishWordlist];
    ends[2047] = englishWordlist[0]!;
    // The English phrase for this entropy ends in "laptop", and both readings of
    // that word pass the checksum.
    const laptop = "animal abandon abandon abandon abandon code abandon abandon abandon abandon abandon laptop";
    expect(entropyToMnemonic(hexToBytes("090000000000005a000000000000003e"))).toBe(laptop);
    expect(dup[5], "precondition: the word is at both positions").toBe(dup[1000]);
    // Precondition: @scure 2.x takes the list, reads "laptop" as index 5, and
    // returns different entropy without complaint. 0.3.0, on @scure 1.6.0,
    // returned the ...3e reading for the same phrase and list.
    expect(bytesToHex(scureMnemonicToEntropy(laptop, dup)), "@scure 2.x reading").toBe(
      "090000000000005a0000000000000000",
    );
    expect(bytesToHex(mnemonicToEntropy(laptop)), "the English reading").toBe(
      "090000000000005a000000000000003e",
    );

    for (const [name, list] of [
      ["repeat in the middle", dup],
      ["repeat at the ends", ends],
      ["repeat, frozen", Object.freeze([...dup])],
    ] as Array<[string, readonly string[]]>) {
      expect(errorCode(() => generateMnemonic(128, list)), `generateMnemonic ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => entropyToMnemonic(new Uint8Array(16), list)),
        `entropyToMnemonic ${name}`,
      ).toBe("invalid-argument");
      for (const p of [phrase, laptop]) {
        expect(errorCode(() => validateMnemonic(p, list)), `validateMnemonic ${name}`).toBe(
          "invalid-argument",
        );
        expect(errorCode(() => mnemonicToEntropy(p, list)), `mnemonicToEntropy ${name}`).toBe(
          "invalid-argument",
        );
        expect(
          errorCode(() => mnemonicToMasterKey(p, networks.mainnet, "", list)),
          `mnemonicToMasterKey ${name}`,
        ).toBe("invalid-argument");
      }
    }

    // The message names both positions, so the list can be fixed.
    let message = "";
    try {
      validateMnemonic(laptop, dup);
    } catch (e) {
      message = (e as DcrError).message;
    }
    expect(message).toBe('validateMnemonic: wordlist entries 5 and 1000 are both "laptop"');

    // A list that passed once is checked again after it is edited. Only the
    // verdict on a list that cannot change is remembered.
    const editable = [...englishWordlist];
    expect(validateMnemonic(laptop, editable)).toBe(true);
    editable[5] = editable[1000]!;
    expect(errorCode(() => validateMnemonic(laptop, editable)), "edited after a pass").toBe(
      "invalid-argument",
    );
    const frozen = Object.freeze([...englishWordlist]);
    expect(validateMnemonic(laptop, frozen)).toBe(true);
    expect(validateMnemonic(laptop, frozen), "a frozen list passes again").toBe(true);

    // Frozen is not enough on its own. A getter entry can answer differently on
    // each read, so a frozen list holding one is checked on every call.
    let repeat = false;
    const getter = [...englishWordlist];
    Object.defineProperty(getter, 5, {
      get: () => (repeat ? englishWordlist[1000]! : englishWordlist[5]!),
      enumerable: true,
    });
    Object.freeze(getter);
    expect(validateMnemonic(laptop, getter), "a frozen list with a getter entry").toBe(true);
    repeat = true;
    expect(errorCode(() => validateMnemonic(laptop, getter)), "the getter now repeats a word").toBe(
      "invalid-argument",
    );
    // Nor is a hole: it reads through to Array.prototype, which stays writable.
    const holed = [...englishWordlist];
    delete holed[5];
    Object.freeze(holed);
    const proto = Array.prototype as unknown as Record<number, string>;
    try {
      proto[5] = englishWordlist[5]!;
      expect(validateMnemonic(laptop, holed), "a frozen list with a hole").toBe(true);
      proto[5] = englishWordlist[1000]!;
      expect(errorCode(() => validateMnemonic(laptop, holed)), "the hole now repeats a word").toBe(
        "invalid-argument",
      );
    } finally {
      delete proto[5];
    }
  });

  test("verifyHash holds the same line its predicate does", () => {
    // `@noble` 1.x's verify accepted a hex string as the key, so this answered
    // `true` for a value `isValidPublicKey` answers `false` for. 2.x refuses it,
    // but inside verifyHash's try, where it would have become a quiet `false`.
    const priv = new Uint8Array(32).fill(3);
    const pub = publicKeyFromPrivate(priv);
    const h = new Uint8Array(32).fill(9);
    const sig = signHash(h, priv);
    expect(verifyHash(h, sig, pub), "the real key still verifies").toBe(true);
    for (const [name, v] of [
      ["hex string of that key", bytesToHex(pub)],
      ["null", null],
      ["Array<number> of 33", Array.from(pub)],
      ["array-like", { length: 33 }],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => verifyHash(h, sig, v as Uint8Array)), `verifyHash ${name}`)
        .toBe("invalid-argument");
      expect(isValidPublicKey(v as Uint8Array), `isValidPublicKey ${name}`).toBe(false);
    }
    for (const [name, v] of [
      ["hex string of that signature", bytesToHex(sig)],
      ["null", null],
      ["undefined", undefined],
      ["Array<number>", Array.from(sig)],
      ["array-like", { length: sig.length }],
    ] as Array<[string, unknown]>) {
      expect(
        errorCode(() => verifyHash(h, v as Uint8Array, pub)),
        `verifyHash derSignature ${name}`,
      ).toBe("invalid-argument");
    }
  });
});

describe("a CSPRNG that breaks after import is not reported as an invalid child", () => {
  // `@noble/curves` 2.x blinds every multiplication of the base point with fresh
  // bytes from `crypto.getRandomValues`. Public derivation used to catch
  // whatever its multiply threw and answer "invalid child", so with the CSPRNG
  // broken every index threw `invalid-child` — whose advice is to retry the
  // next index — and a watch-only wallet following dcrd's skip-on-
  // `ErrInvalidChild` rule walked index after index. SECURITY.md says these
  // calls throw `@noble`'s own error instead; this holds derive to that.
  test("neutered derive surfaces the failure itself", () => {
    const master = ExtendedKey.fromSeed(new Uint8Array(32).fill(1), networks.mainnet);
    const pubStr = master.derive(hardened(0)).neuter().toString();
    const expected = [0, 1, 2].map((i) => ExtendedKey.fromString(pubStr).derive(i).toString());

    const cr = globalThis.crypto;
    const own = Object.getOwnPropertyDescriptor(cr, "getRandomValues");
    const thrown = new Error("stubbed CSPRNG failure");
    const failures: Array<[string, (a: Uint8Array) => Uint8Array]> = [
      ["throws", () => {
        throw thrown;
      }],
      // Hands back fewer bytes than were asked for.
      ["short", (a) => a.subarray(0, a.length - 1)],
    ];
    for (const [mode, stub] of failures) {
      // Parsed fresh, so the first derive below also decompresses the point
      // while the CSPRNG is broken, and must not cache anything bad.
      const pub = ExtendedKey.fromString(pubStr);
      cr.getRandomValues = stub as typeof cr.getRandomValues;
      const caught: unknown[] = [];
      try {
        for (const i of [0, 1, 2]) {
          try {
            pub.derive(i);
            caught.push(undefined);
          } catch (e) {
            caught.push(e);
          }
        }
      } finally {
        if (own) Object.defineProperty(cr, "getRandomValues", own);
        else delete (cr as { getRandomValues?: unknown }).getRandomValues;
      }
      caught.forEach((e, i) => {
        expect(e, `${mode} derive(${i}) threw`).toBeInstanceOf(Error);
        expect(hasErrorCode(e, "invalid-child"), `${mode} derive(${i}) is not invalid-child`).toBe(false);
        if (mode === "throws") expect(e, `${mode} derive(${i}) is the CSPRNG's own error`).toBe(thrown);
      });
      // Non-vacuous: with the CSPRNG back, the same key derives what it should.
      expect([0, 1, 2].map((i) => pub.derive(i).toString()), `${mode} after restore`).toEqual(expected);
    }
  });
});

describe("the boundaries that still read a foreign argument before proving it", () => {
  // Each of these read a length, a buffer or a prefix off an argument before
  // checking what the argument was, so a wrong shape escaped as a bare engine
  // error past the DcrError contract, or answered: base58Decode returned the
  // empty byte array for a number, and an out-of-range prefix minted a valid
  // address for another network. Deleting any one guard fails its row here.

  const notString: Array<[string, unknown]> = [
    ["undefined", undefined],
    ["null", null],
    ["number", 123],
    ["plain object", {}],
    ["array", ["1", "1"]],
    ["boolean", true],
  ];

  test("base58Decode refuses a non-string instead of decoding it as empty", () => {
    for (const [name, v] of notString) {
      expect(errorCode(() => base58Decode(v as string)), `base58Decode ${name}`).toBe("invalid-argument");
      expect(errorCode(() => checkDecode(v as string)), `checkDecode ${name}`).toBe("invalid-argument");
    }
    // Not a vacuous guard: the empty string really does decode to nothing, which
    // is what a number used to be indistinguishable from.
    expect(base58Decode("").length).toBe(0);
  });

  test("maxBase58Length refuses a length it cannot answer for", () => {
    // NaN mattered most: every bounded decoder compares against this, and
    // `length > NaN` is false for any input, so the cap switched itself off.
    for (const v of [NaN, undefined, "20", -1, 1.5, Infinity]) {
      expect(errorCode(() => maxBase58Length(v as number)), `maxBase58Length ${String(v)}`).toBe(
        "not-an-integer",
      );
    }
    expect(maxBase58Length(0)).toBe(1);
    expect(maxBase58Length(25)).toBe(35);
  });

  test("Reader and Transaction.fromBytes refuse what is not bytes", () => {
    // The impostor is the one that answered rather than threw: a real buffer and
    // no length built a DataView, and `need` compared against undefined.
    const impostor = { buffer: new ArrayBuffer(2), byteOffset: 0, byteLength: 2 };
    for (const [name, v] of [
      ...notString,
      ["hex string", "01000000"],
      ["Array<number>", [1, 0, 0, 0]],
      ["buffer without a length", impostor],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => new Reader(v as Uint8Array)), `Reader ${name}`).toBe("invalid-argument");
      expect(errorCode(() => Transaction.fromBytes(v as Uint8Array)), `fromBytes ${name}`).toBe(
        "invalid-argument",
      );
    }
    // Reader's check alone would give the same code, naming itself; the
    // operation the caller called is the one the message should name.
    expect(() => Transaction.fromBytes("01000000" as never)).toThrow(/^tx\.fromBytes: /);
  });

  test("both Ed25519 pay-to-pubkey builders prove the key's shape first", () => {
    for (const [name, v] of [
      ...notString,
      ["32-char string", "a".repeat(32)],
      ["Array<number> of 32", Array.from({ length: 32 }, () => 1)],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => pubKeyEd25519Address(v as Uint8Array, networks.mainnet)), `address ${name}`)
        .toBe("invalid-argument");
      expect(errorCode(() => payToPubKeyAltScript(v as Uint8Array, 1)), `script ${name}`)
        .toBe("invalid-argument");
    }
    // Real bytes of the wrong length, and 32 bytes off the curve, are still a
    // public-key fault rather than an argument fault.
    const offCurve = new Uint8Array(32);
    offCurve[0] = 2;
    expect(isValidEd25519PublicKey(offCurve), "precondition: off the curve").toBe(false);
    for (const v of [new Uint8Array(31), offCurve]) {
      expect(errorCode(() => pubKeyEd25519Address(v, networks.mainnet))).toBe("invalid-public-key");
      expect(errorCode(() => payToPubKeyAltScript(v, 1))).toBe("invalid-public-key");
    }
  });

  test("entropyToMnemonic proves its entropy is bytes before the length window", () => {
    // A 32-character hex string of 16 bytes sits inside 16..32 and reached
    // @scure, which threw a bare TypeError. One of the gaps 0.4.0 left open.
    for (const [name, v] of [
      ...notString,
      ["32-char hex string", "00".repeat(16)],
      ["Array<number> of 16", Array.from({ length: 16 }, () => 1)],
      ["Int8Array of 16", new Int8Array(16)],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => entropyToMnemonic(v as Uint8Array)), `entropyToMnemonic ${name}`).toBe(
        "invalid-argument",
      );
    }
  });

  test("a compressed flag that is not a boolean is an argument fault", () => {
    // @noble refuses it with a bare TypeError; this was the other gap 0.4.0 left
    // open, reached through all four functions that take the flag.
    const tx = oneInputTx();
    for (const v of ["yes", 1, 0, null]) {
      const c = v as unknown as boolean;
      expect(errorCode(() => publicKeyFromPrivate(priv, c)), `publicKeyFromPrivate ${String(v)}`)
        .toBe("invalid-argument");
      expect(errorCode(() => signatureScript(tx, 0, subScript, SigHashType.All, priv, c)), `signatureScript ${String(v)}`)
        .toBe("invalid-argument");
      expect(errorCode(() => signP2PKHInput(tx, 0, subScript, priv, SigHashType.All, c)), `signP2PKHInput ${String(v)}`)
        .toBe("invalid-argument");
      expect(
        errorCode(() => signP2PKHInputs(tx, [{ idx: 0, subScript, privateKey: priv, compressed: c }])),
        `signP2PKHInputs ${String(v)}`,
      ).toBe("invalid-argument");
    }
    // Both real values, and the default, still work.
    expect(publicKeyFromPrivate(priv, false).length).toBe(65);
    expect(publicKeyFromPrivate(priv, true).length).toBe(33);
    expect(publicKeyFromPrivate(priv).length).toBe(33);
  });

  test("an object faking the Uint8Array tag is not bytes", () => {
    // Object.prototype.toString reads Symbol.toStringTag as an ordinary property,
    // so these passed the old check. The plain object then went through
    // Uint8Array.prototype.set, which copies an array-like element by element,
    // and came out as a valid-checksum address for bytes nobody holds.
    const fake20 = Object.assign({ [Symbol.toStringTag]: "Uint8Array", length: 20 }, new Array(20).fill(1));
    const fake32 = Object.assign({ [Symbol.toStringTag]: "Uint8Array", length: 32 }, new Array(32).fill(7));
    const taggedInt8 = Object.defineProperty(new Int8Array(32).fill(7), Symbol.toStringTag, {
      value: "Uint8Array",
    });
    for (const v of [fake20, fake32, taggedInt8]) {
      expect(Object.prototype.toString.call(v), "precondition: the old check passed it").toBe(
        "[object Uint8Array]",
      );
      expect(isBytes(v)).toBe(false);
    }
    expect(errorCode(() => pubKeyHashAddress(fake20 as unknown as Uint8Array, networks.mainnet))).toBe(
      "invalid-argument",
    );
    expect(errorCode(() => payToPubKeyHashScript(fake20 as unknown as Uint8Array))).toBe("invalid-argument");
    // The two the 0.4.0 changelog named, which escaped as @noble's TypeError.
    for (const v of [fake32, taggedInt8]) {
      expect(errorCode(() => ExtendedKey.fromSeed(v as unknown as Uint8Array, networks.mainnet))).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => signHash(v as unknown as Uint8Array, priv))).toBe("invalid-argument");
    }
    // A Proxy around real bytes was already refused, and still is.
    expect(isBytes(new Proxy(new Uint8Array(4), {}))).toBe(false);
  });

  test("every encoder proves the network whose prefix it writes", () => {
    const hash = new Uint8Array(20).fill(0xab);
    const pub = publicKeyFromPrivate(priv);
    const edKey = ExtendedKey.fromSeed(new Uint8Array(32).fill(5), networks.mainnet);
    const encoders = (n: unknown): Array<[string, () => unknown]> => [
      ["pubKeyHashAddress", () => pubKeyHashAddress(hash, n as never)],
      ["scriptHashAddress", () => scriptHashAddress(hash, n as never)],
      ["pubKeyHashEd25519Address", () => pubKeyHashEd25519Address(hash, n as never)],
      ["pubKeyHashSchnorrAddress", () => pubKeyHashSchnorrAddress(hash, n as never)],
      ["pubKeyAddress", () => pubKeyAddress(pub, n as never)],
      ["pubKeySchnorrAddress", () => pubKeySchnorrAddress(pub, n as never)],
      // `undefined` is this one's default, the key's own network, not a fault.
      ...(n === undefined ? [] : [["ExtendedKey.address", () => edKey.address(n as never)] as [string, () => unknown]]),
    ];
    for (const [name, n] of [
      ["undefined", undefined],
      ["null", null],
      ["name only", { name: "mainnet" }],
      ["prefix holding strings", { ...networks.mainnet, pubKeyHashAddrId: ["7", "63"] }],
    ] as Array<[string, unknown]>) {
      for (const [who, fn] of encoders(n)) {
        expect(errorCode(fn), `${who}(${name})`).toBe("invalid-argument");
      }
    }
    // WIF and extended keys read other fields, so they are given networks that
    // lack those.
    for (const [name, n] of [
      ["undefined", undefined],
      ["null", null],
      ["name only", { name: "mainnet" }],
      ["prefix holding strings", { ...networks.mainnet, privateKeyId: ["34", "222"], hdPublicKeyId: [1, 2, 3] }],
    ] as Array<[string, unknown]>) {
      expect(errorCode(() => encodeWif(priv, n as never)), `encodeWif(${name})`).toBe("invalid-argument");
      expect(errorCode(() => ExtendedKey.fromSeed(new Uint8Array(32), n as never)), `fromSeed(${name})`)
        .toBe("invalid-argument");
    }
  });

  test("a prefix out of byte range is refused, not wrapped onto mainnet's", () => {
    // Each value's low byte is mainnet's, so a Uint8Array store turned the
    // custom network into mainnet with nothing raised.
    const m = networks.mainnet;
    const hash = new Uint8Array(20).fill(0xab);
    const wrapped = (p: readonly number[]) => p.map((b) => b & 0xff);
    const addrNet = { ...m, pubKeyHashAddrId: [0x107, 0x13f] as const };
    const wifNet = { ...m, privateKeyId: [m.privateKeyId[0] + 0x100, m.privateKeyId[1] + 0x100] as const };
    const hdNet = { ...m, hdPrivateKeyId: m.hdPrivateKeyId.map((b) => b + 0x100) as never };
    expect(wrapped(addrNet.pubKeyHashAddrId), "precondition").toEqual([...m.pubKeyHashAddrId]);
    expect(wrapped(wifNet.privateKeyId), "precondition").toEqual([...m.privateKeyId]);

    expect(errorCode(() => pubKeyHashAddress(hash, addrNet as never))).toBe("invalid-argument");
    expect(errorCode(() => encodeWif(priv, wifNet as never))).toBe("invalid-argument");
    expect(errorCode(() => ExtendedKey.fromSeed(new Uint8Array(32), hdNet))).toBe("invalid-argument");
    for (const bad of [-1, 1.5, NaN, Infinity, 256]) {
      const n = { ...m, scriptHashAddrId: [bad, 0] };
      expect(errorCode(() => scriptHashAddress(hash, n as never)), `prefix ${bad}`).toBe("invalid-argument");
      // The decoders share the check, so they refuse the same network.
      expect(errorCode(() => decodeAddress(pubKeyHashAddress(hash, m), n as never)), `decode ${bad}`)
        .toBe("invalid-argument");
    }

    // The ends of the range are bytes, and are accepted.
    const edges = { ...m, pubKeyHashAddrId: [0, 255] as const, privateKeyId: [255, 0] as const };
    expect([...checkDecode(pubKeyHashAddress(hash, edges)).subarray(0, 2)]).toEqual([0, 255]);
    expect([...base58Decode(encodeWif(priv, edges)).subarray(0, 2)]).toEqual([255, 0]);
  });

  test("a sparse prefix array is refused instead of coercing holes to zero", () => {
    // Array.prototype.every skips empty slots in sparse arrays, so a holey array
    // of the right length passed isPrefixBytes and was written into a Uint8Array
    // as 0x00 bytes.
    const m = networks.mainnet;
    const hash = new Uint8Array(20).fill(0xab);
    const empty2 = new Array<number>(2);
    const halfSparse2: number[] = [];
    halfSparse2[0] = 0x0e;
    halfSparse2.length = 2; // slot 1 is a hole
    const empty4 = new Array<number>(4);

    for (const [name, p2] of [
      ["new Array(2)", empty2],
      ["[0x0e, <empty>]", halfSparse2],
    ] as const) {
      const addrNet = { ...m, pubKeyHashAddrId: p2 };
      const wifNet = { ...m, privateKeyId: p2 };
      expect(errorCode(() => pubKeyHashAddress(hash, addrNet as never)), `addr ${name}`).toBe(
        "invalid-argument",
      );
      expect(
        errorCode(() => decodeAddress(pubKeyHashAddress(hash, m), addrNet as never)),
        `decode ${name}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => encodeWif(priv, wifNet as never)), `wif ${name}`).toBe(
        "invalid-argument",
      );
    }
    const hdNet = { ...m, hdPrivateKeyId: empty4 };
    expect(errorCode(() => ExtendedKey.fromSeed(new Uint8Array(32), hdNet as never))).toBe(
      "invalid-argument",
    );
  });

  test("sighash and signing entry points refuse a non-Transaction tx with invalid-argument", () => {
    for (const [name, bad] of [
      ["undefined", undefined],
      ["null", null],
      ["number", 42],
      ["plain object", {}],
      ["missing hash method", { inputs: [], outputs: [] }],
      ["non-array inputs", { inputs: null, outputs: [], hash: () => new Uint8Array(32) }],
    ] as Array<[string, unknown]>) {
      const tx = bad as Transaction;
      expect(errorCode(() => sigHashPrefixAll(tx)), `sigHashPrefixAll ${name}`).toBe("invalid-argument");
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, tx, 0)),
        `calcSignatureHash ${name}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => rawTxInSignature(tx, 0, subScript, SigHashType.All, priv)),
        `rawTxInSignature ${name}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => signatureScript(tx, 0, subScript, SigHashType.All, priv)),
        `signatureScript ${name}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => signP2PKHInput(tx, 0, subScript, priv)),
        `signP2PKHInput ${name}`,
      ).toBe("invalid-argument");
      expect(
        errorCode(() => signP2PKHInputs(tx, [])),
        `signP2PKHInputs ${name}`,
      ).toBe("invalid-argument");
    }
  });

  test("signP2PKHInput proves idx through signatureScript before indexing tx.inputs", () => {
    // Indexing tx.inputs[idx] on the assignment left-hand side ran ToPropertyKey
    // before signatureScript checked Number.isInteger(idx): Object.create(null)
    // escaped as a bare engine TypeError, and an object's toString/valueOf ran.
    expect(
      errorCode(() => signP2PKHInput(oneInputTx(), Object.create(null) as number, subScript, priv)),
    ).toBe("not-an-integer");

    let coerced = false;
    const spyIdx = {
      toString(): string {
        coerced = true;
        return "0";
      },
      valueOf(): number {
        coerced = true;
        return 0;
      },
    };
    expect(
      errorCode(() => signP2PKHInput(oneInputTx(), spyIdx as unknown as number, subScript, priv)),
    ).toBe("not-an-integer");
    expect(coerced).toBe(false);

    for (const badIdx of [-1, 1, 99]) {
      expect(errorCode(() => signP2PKHInput(oneInputTx(), badIdx, subScript, priv))).toBe(
        "out-of-range",
      );
    }
  });

  test("Transaction.addInput refuses a non-object opts argument", () => {
    const outPoint = { hash: new Uint8Array(32).fill(0xaa), index: 0, tree: TxTree.Regular };
    for (const [name, bad] of [
      ["null", null],
      ["number", 42],
      ["string", "opts"],
      ["boolean", true],
      ["array", []],
    ] as Array<[string, unknown]>) {
      expect(
        errorCode(() => new Transaction().addInput(outPoint, bad as never)),
        `addInput opts ${name}`,
      ).toBe("invalid-argument");
    }
    // Omitting opts or passing undefined still applies the documented defaults.
    expect(() => new Transaction().addInput(outPoint)).not.toThrow();
    expect(() => new Transaction().addInput(outPoint, undefined)).not.toThrow();
  });

  test("detached and out-of-bounds Uint8Array views are not bytes", () => {
    const ab = new ArrayBuffer(32);
    const detached = new Uint8Array(ab).fill(7);
    structuredClone(ab, { transfer: [ab] });

    const bufAb = new ArrayBuffer(32);
    const detachedBuf = Buffer.from(bufAb).fill(7);
    structuredClone(bufAb, { transfer: [bufAb] });

    const Resizable = ArrayBuffer as unknown as new (
      byteLength: number,
      options: { maxByteLength: number },
    ) => ArrayBuffer & { resize(newByteLength: number): void };
    const rab = new Resizable(32, { maxByteLength: 64 });
    const oob = new Uint8Array(rab, 16, 16).fill(7);
    const inBounds = new Uint8Array(rab, 0, 4).fill(9);
    rab.resize(8);

    for (const [name, v] of [
      ["detached Uint8Array", detached],
      ["detached Buffer", detachedBuf],
      ["shrunk ResizableArrayBuffer view", oob],
    ] as const) {
      expect(isBytes(v), name).toBe(false);
      expect(isValidPrivateKey(v), `isValidPrivateKey ${name}`).toBe(false);
      expect(isValidPublicKey(v), `isValidPublicKey ${name}`).toBe(false);
      expect(scriptParses(v), `scriptParses ${name}`).toBe(false);

      expect(
        errorCode(() => addressFromScript(v, networks.mainnet)),
        `addressFromScript ${name}`,
      ).toBe("invalid-argument");
      expect(errorCode(() => blake256(v)), `blake256 ${name}`).toBe("invalid-argument");
      expect(errorCode(() => hash160(v)), `hash160 ${name}`).toBe("invalid-argument");
      expect(errorCode(() => new Reader(v)), `Reader ${name}`).toBe("invalid-argument");
      expect(errorCode(() => Transaction.fromBytes(v)), `Transaction.fromBytes ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => copyOf(v, 0, 0)), `copyOf ${name}`).toBe("invalid-argument");
      expect(errorCode(() => new Writer().bytes(v)), `Writer.bytes ${name}`).toBe("invalid-argument");
      expect(errorCode(() => new Writer().varBytes(v)), `Writer.varBytes ${name}`).toBe(
        "invalid-argument",
      );
      expect(errorCode(() => base58Encode(v)), `base58Encode ${name}`).toBe("invalid-argument");
      expect(errorCode(() => checkEncode(v)), `checkEncode ${name}`).toBe("invalid-argument");
      expect(errorCode(() => pushData(v)), `pushData ${name}`).toBe("invalid-argument");
      expect(
        errorCode(() => calcSignatureHash(v, SigHashType.All, oneInputTx(), 0)),
        `calcSignatureHash subScript ${name}`,
      ).toBe("malformed-script");
      expect(
        errorCode(() => calcSignatureHash(subScript, SigHashType.All, oneInputTx(), 0, v)),
        `calcSignatureHash cachedPrefix ${name}`,
      ).toBe("invalid-argument");

      let msg = "";
      try {
        copyOf(v, 0, 0);
      } catch (e) {
        msg = (e as DcrError).message;
      }
      expect(msg, `message ${name}`).toContain("got detached uint8array");
    }

    // Live views over resizable and shared buffers remain accepted.
    expect(isBytes(inBounds)).toBe(true);
    expect(blake256(inBounds)).toEqual(blake256(new Uint8Array(4).fill(9)));
    const shared = new Uint8Array(new SharedArrayBuffer(4)).fill(5);
    expect(isBytes(shared)).toBe(true);
    expect(blake256(shared)).toEqual(blake256(new Uint8Array(4).fill(5)));

    // Node Buffer (Uint8Array subclass without own shadowed view properties) stays accepted.
    const nodeBuf = Buffer.from([1, 2, 3, 4]);
    expect(isBytes(nodeBuf)).toBe(true);
    expect(copyOf(nodeBuf, 1, 2)).toEqual(new Uint8Array([2, 3]));
    expect(new Reader(nodeBuf).u32()).toBe(0x04030201);
    expect(new Writer().bytes(nodeBuf).finish()).toEqual(new Uint8Array([1, 2, 3, 4]));

    // Own properties shadowing TypedArray view getters are rejected.
    for (const prop of ["buffer", "byteOffset", "byteLength", "length"] as const) {
      const tampered = new Uint8Array([1, 2, 3, 4]);
      Object.defineProperty(tampered, prop, {
        value: prop === "buffer" ? new ArrayBuffer(16) : 16,
      });
      expect(isBytes(tampered), `shadowed ${prop}`).toBe(false);
      expect(errorCode(() => copyOf(tampered, 0, 2)), `copyOf shadowed ${prop}`).toBe("invalid-argument");
      expect(errorCode(() => new Reader(tampered)), `Reader shadowed ${prop}`).toBe("invalid-argument");
      expect(errorCode(() => new Writer().bytes(tampered)), `Writer.bytes shadowed ${prop}`).toBe("invalid-argument");
    }
  });
});
