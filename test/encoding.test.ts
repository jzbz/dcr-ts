import { describe, expect, test } from "vitest";
import {
  base58Decode,
  base58Encode,
  checkDecode,
  checkEncode,
} from "../src/base58.js";
import { networks } from "../src/networks.js";
import {
  addressFromPkScript,
  addressFromPubKey,
  addressFromScript,
  addressToScript,
  decodeAddress,
  isValidAddress,
  pubKeyAddress,
  pubKeyEd25519Address,
  pubKeySchnorrAddress,
  pubKeyHashAddress,
  pubKeyHashEd25519Address,
  pubKeyHashSchnorrAddress,
  scriptHashAddress,
} from "../src/address.js";
import {
  ED25519_CURVE_ORDER,
  isValidEd25519PublicKey,
  isValidPublicKey,
  scalarToBytes,
} from "../src/keys.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake256, hash160 } from "../src/hash.js";
import { decodeWif, encodeWif, SignatureType } from "../src/wif.js";
import { bytesToHex, hexToBytes, nonEmpty, vectors, errorCode } from "./helpers.js";

describe("base58", () => {
  test("raw encode/decode matches dcrd", () => {
    for (const v of nonEmpty(vectors.base58, "base58")) {
      const input = hexToBytes(v.input);
      expect(base58Encode(input), `encode ${v.input}`).toBe(v.base58);
      expect(bytesToHex(base58Decode(v.base58)), `decode ${v.base58}`).toBe(v.input);
    }
  });

  test("checkEncode matches dcrd base58check (prefix 073f)", () => {
    for (const v of nonEmpty(vectors.base58, "base58")) {
      const data = hexToBytes("073f" + v.input);
      expect(checkEncode(data)).toBe(v.base58check);
      expect(bytesToHex(checkDecode(v.base58check))).toBe("073f" + v.input);
    }
  });

  test("checkDecode rejects a corrupted checksum", () => {
    const good = checkEncode(hexToBytes("073f00"));
    const bad = good.slice(0, -1) + (good.at(-1) === "A" ? "B" : "A");
    expect(errorCode(() => checkDecode(bad))).toBe("bad-checksum");
  });

  test("round-trips lengths 0..128 across leading zeros and high-bit bytes", () => {
    for (let len = 0; len <= 128; len++) {
      const zeros = new Uint8Array(len);
      expect(base58Decode(base58Encode(zeros))).toEqual(zeros);

      const ff = new Uint8Array(len).fill(0xff);
      expect(base58Decode(base58Encode(ff))).toEqual(ff);

      const leadZeros = Math.min(len, (len % 5) + 1);
      const mixed = new Uint8Array(len);
      for (let i = leadZeros; i < len; i++) mixed[i] = ((i * 131 + 0x80) & 0xff) || 1;
      expect(base58Decode(base58Encode(mixed))).toEqual(mixed);
    }

    // Exercise exact 58^9 and 2^32 chunk boundaries and multi-chunk invalid indices.
    const boundaryInts = [
      0n,
      1n,
      0xffffffffn,
      0x1_0000_0000n,
      58n ** 9n - 1n,
      58n ** 9n,
      58n ** 9n + 1n,
      58n ** 18n,
    ];
    for (const v of boundaryInts) {
      let hex = v.toString(16);
      if (hex.length % 2 !== 0) hex = "0" + hex;
      const bytes = v === 0n ? new Uint8Array(0) : hexToBytes(hex);
      const encoded = base58Encode(bytes);
      expect(base58Decode(encoded), `boundary ${v}`).toEqual(bytes);
    }
    const base9Hex = (58n ** 9n).toString(16).padStart(14, "0");
    expect(base58Encode(hexToBytes(base9Hex))).toBe("2111111111"); // 58^9
    // Invalid character in a later 9-char chunk still reports its exact index.
    let msg = "";
    try {
      base58Decode("1123456789ABCDEFGH0");
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toContain("at index 18");
  });
});

describe("networks", () => {
  test("constants match dcrd", () => {
    for (const [name, n] of Object.entries(networks)) {
      const g = vectors.networks[name]!;
      const hex2 = (a: readonly number[]) => a.map((b) => b.toString(16).padStart(2, "0")).join("");
      expect(hex2(n.pubKeyHashAddrId), `${name} pkh`).toBe(g.pubKeyHashAddrID);
      expect(hex2(n.scriptHashAddrId), `${name} sh`).toBe(g.scriptHashAddrID);
      expect(hex2(n.pubKeyAddrId), `${name} pk`).toBe(g.pubKeyAddrID);
      expect(hex2(n.pubKeyHashEdwardsAddrId), `${name} edw`).toBe(g.pkhEdwardsAddrID);
      expect(hex2(n.pubKeyHashSchnorrAddrId), `${name} schnorr`).toBe(g.pkhSchnorrAddrID);
      expect(hex2(n.privateKeyId), `${name} priv`).toBe(g.privateKeyID);
      expect(hex2(n.hdPrivateKeyId), `${name} hdpriv`).toBe(g.hdPrivateKeyID);
      expect(hex2(n.hdPublicKeyId), `${name} hdpub`).toBe(g.hdPublicKeyID);
      expect(n.slip44, `${name} slip44`).toBe(g.slip0044CoinType);
      expect(n.net >>> 0, `${name} net`).toBe(g.net);
    }
  });
});

describe("addresses", () => {
  const pkh = hexToBytes(vectors.keys.pubkeyHash160);
  const pub = hexToBytes(vectors.keys.pubkeyCompressed);

  test("P2PKH, P2SH and pubkey addresses match dcrd for all networks", () => {
    for (const [name, network] of Object.entries(networks)) {
      const a = vectors.keys.addresses[name]!;
      expect(pubKeyHashAddress(pkh, network), `${name} p2pkh`).toBe(a.p2pkh);
      expect(addressFromPubKey(pub, network), `${name} from pubkey`).toBe(a.p2pkh);
      expect(scriptHashAddress(hexToBytes(a.p2sh_scriptHash), network), `${name} p2sh`).toBe(a.p2sh);
      expect(addressFromScript(hexToBytes(a.p2pkh_script), network), `${name} from script`).toBe(
        a.p2sh,
      );
      expect(pubKeyAddress(pub, network), `${name} pubkey addr`).toBe(a.pubkeyAddr);
    }
  });

  test("decode classifies kind, hash and network", () => {
    const a = vectors.keys.addresses.mainnet!;
    // Narrowing on `kind` is what makes `hash`/`pubKey` reachable — the union
    // removes the non-null assertions these used to need.
    const d = decodeAddress(a.p2pkh);
    expect(d.kind).toBe("pubkeyhash-ecdsa");
    expect(d.network.name).toBe("mainnet");
    if (d.kind !== "pubkeyhash-ecdsa") throw new Error("unreachable");
    expect(bytesToHex(d.hash)).toBe(vectors.keys.pubkeyHash160);

    const s = decodeAddress(a.p2sh);
    expect(s.kind).toBe("scripthash");
    if (s.kind !== "scripthash") throw new Error("unreachable");
    expect(bytesToHex(s.hash)).toBe(a.p2sh_scriptHash);

    const p = decodeAddress(a.pubkeyAddr);
    expect(p.kind).toBe("pubkey-ecdsa");
    if (p.kind !== "pubkey-ecdsa") throw new Error("unreachable");
    expect(bytesToHex(p.pubKey)).toBe(vectors.keys.pubkeyCompressed);
  });

  test("addressToScript reproduces the dcrd pkScript", () => {
    const a = vectors.keys.addresses.mainnet!;
    expect(bytesToHex(addressToScript(a.p2pkh, networks.mainnet))).toBe(a.p2pkh_script);
    expect(bytesToHex(addressToScript(a.p2sh, networks.mainnet))).toBe(a.p2sh_script);
  });

  test("addressToScript refuses an address from another network", () => {
    // A payment script commits only to the 20-byte hash, so without the network
    // check a pasted testnet address produces bytes byte-identical to the mainnet
    // address for the same hash — paying whoever holds that hash on mainnet.
    const hash = hexToBytes(vectors.keys.pubkeyHash160);
    const onMainnet = pubKeyHashAddress(hash, networks.mainnet);
    const onTestnet = pubKeyHashAddress(hash, networks.testnet3);
    expect(onMainnet).not.toBe(onTestnet);
    // Not merely "invalid": the code says *why*, which is what a UI needs in
    // order to say "that is a testnet address" rather than "bad address".
    expect(errorCode(() => addressToScript(onTestnet, networks.mainnet))).toBe("wrong-network");
    expect(errorCode(() => addressToScript(onMainnet, networks.testnet3))).toBe("wrong-network");
    // The scripts really are identical, which is why the guard is load-bearing.
    expect(bytesToHex(addressToScript(onTestnet, networks.testnet3))).toBe(
      bytesToHex(addressToScript(onMainnet, networks.mainnet)),
    );
  });

  test("Ed25519 and Schnorr P2PKH addresses and scripts match dcrd", () => {
    for (const [name, network] of Object.entries(networks)) {
      const a = vectors.keys.addresses[name]!;
      expect(pubKeyHashEd25519Address(pkh, network), `${name} ed25519`).toBe(a.p2pkh_ed25519);
      expect(pubKeyHashSchnorrAddress(pkh, network), `${name} schnorr`).toBe(a.p2pkh_schnorr);

      const ed = decodeAddress(a.p2pkh_ed25519);
      expect(ed.kind).toBe("pubkeyhash-ed25519");
      expect(ed.network.name).toBe(name);
      const sch = decodeAddress(a.p2pkh_schnorr);
      expect(sch.kind).toBe("pubkeyhash-schnorr");

      // The OP_CHECKSIGALT payment scripts, byte-exact with dcrd.
      expect(bytesToHex(addressToScript(a.p2pkh_ed25519, network)), `${name} ed script`).toBe(
        a.p2pkh_ed25519_script,
      );
      expect(bytesToHex(addressToScript(a.p2pkh_schnorr, network)), `${name} sch script`).toBe(
        a.p2pkh_schnorr_script,
      );
    }
  });

  test("pay-to-pubkey addresses and scripts match dcrd for both Y parities", () => {
    // The fixture's main key is even-Y, so without the 6*G vector the encoder's
    // odd-Y flag branch would never run.
    for (const [name, network] of Object.entries(networks)) {
      const a = vectors.keys.addresses[name]!;
      expect(pubKeyAddress(pub, network), `${name} even-Y`).toBe(a.pubkeyAddr);
      expect(bytesToHex(addressToScript(a.pubkeyAddr, network)), `${name} even-Y script`).toBe(
        a.pubkeyAddr_script,
      );

      const oddPub = hexToBytes(a.pubkeyAddrOddY_script).subarray(1, 34);
      expect(oddPub[0], "the odd-Y vector really is odd-Y").toBe(0x03);
      expect(pubKeyAddress(oddPub, network), `${name} odd-Y`).toBe(a.pubkeyAddrOddY);
      expect(bytesToHex(addressToScript(a.pubkeyAddrOddY, network)), `${name} odd-Y script`).toBe(
        a.pubkeyAddrOddY_script,
      );
      // Decoding recovers the key with the right parity restored.
      const decodedOdd = decodeAddress(a.pubkeyAddrOddY);
      if (decodedOdd.kind !== "pubkey-ecdsa") throw new Error("unreachable");
      expect(bytesToHex(decodedOdd.pubKey), `${name} odd-Y decode`).toBe(bytesToHex(oddPub));
    }
  });

  test("pay-to-pubkey addresses for all three signature suites match dcrd", () => {
    // dcrd's DecodeAddressV0 accepts ECDSA, Ed25519 and Schnorr under one address
    // ID, distinguished by the payload's first byte. Handling only ECDSA meant
    // isValidAddress reported a legitimate mainnet address as invalid.
    for (const [name, network] of Object.entries(networks)) {
      const a = vectors.keys.addresses[name]!;

      // The Ed25519 key is the payload's 32 bytes; there is no oddness bit.
      const edPub = hexToBytes(a.pubkeyAddrEd25519_script).subarray(1, 33);
      expect(edPub.length).toBe(32);
      expect(pubKeyEd25519Address(edPub, network), `${name} ed25519 addr`).toBe(
        a.pubkeyAddrEd25519,
      );
      expect(bytesToHex(addressToScript(a.pubkeyAddrEd25519, network)), `${name} ed25519 script`)
        .toBe(a.pubkeyAddrEd25519_script);

      // Schnorr uses the compressed secp256k1 key, like ECDSA.
      expect(pubKeySchnorrAddress(pub, network), `${name} schnorr addr`).toBe(
        a.pubkeyAddrSchnorr,
      );
      expect(bytesToHex(addressToScript(a.pubkeyAddrSchnorr, network)), `${name} schnorr script`)
        .toBe(a.pubkeyAddrSchnorr_script);

      // All three decode, with the suite recovered from the payload.
      for (const [addr, kind, expectedKey] of [
        [a.pubkeyAddr, "pubkey-ecdsa", vectors.keys.pubkeyCompressed],
        [a.pubkeyAddrEd25519, "pubkey-ed25519", bytesToHex(edPub)],
        [a.pubkeyAddrSchnorr, "pubkey-schnorr", vectors.keys.pubkeyCompressed],
      ] as const) {
        const d = decodeAddress(addr, network);
        expect(d.kind, `${name} ${addr.slice(0, 8)}`).toBe(kind);
        expect(isValidAddress(addr, network), `${name} ${kind} valid`).toBe(true);
        if (d.kind === "pubkeyhash-ecdsa" || d.kind === "scripthash") throw new Error("unreachable");
        if ("pubKey" in d) expect(bytesToHex(d.pubKey), `${name} ${kind} key`).toBe(expectedKey);
      }
    }
  });

  test("a pay-to-pubkey address whose key is off the curve is refused", () => {
    // Same bug class as the ECDSA case: an unspendable address must not validate.
    const bad = new Uint8Array(35);
    bad[0] = networks.mainnet.pubKeyAddrId[0];
    bad[1] = networks.mainnet.pubKeyAddrId[1];
    bad[2] = 1; // Ed25519
    // Y = 2, for which (y^2-1)/(dy^2+1) is not a square, so no X exists — dcrd
    // rejects it with "point not on curve" for either sign bit. Filling the key
    // with 0xff would not do: that is Y = 2^255-1, which reduces to the perfectly
    // good point Y = 18 and is accepted by dcrd (see the ed25519Keys vectors).
    bad[3] = 2;
    const addr = checkEncode(bad);
    expect(errorCode(() => decodeAddress(addr))).toBe("invalid-public-key");
    expect(isValidAddress(addr)).toBe(false);
    // And an unknown suite byte is still rejected.
    bad[2] = 7;
    expect(errorCode(() => decodeAddress(checkEncode(bad)))).toBe("unsupported-signature-type");
  });

  test("Ed25519 keys are accepted exactly where dcrd accepts them", () => {
    // dcrd decodes the key through AGL's edwards25519, which masks off only the
    // sign bit, so an encoding of Y+P names the same point as Y and is accepted;
    // the one rejection in that range is X = 0 with the sign bit set, where
    // dcrd's sign fix-up produces exactly P. The fixture enumerates the entire
    // range where a stricter decoder can disagree (Y+P must fit in 255 bits, so
    // Y <= 18), with both sign bits, plus two ordinary keys.
    let accepted = 0;
    let refused = 0;
    for (const v of nonEmpty(vectors.ed25519Keys, "ed25519Keys")) {
      const key = hexToBytes(v.key);
      expect(isValidEd25519PublicKey(key), `${v.label} ${v.key}`).toBe(v.valid);
      expect(isValidAddress(v.addr, networks.mainnet), `${v.label} address`).toBe(v.valid);
      if (v.valid) {
        accepted++;
        const d = decodeAddress(v.addr, networks.mainnet);
        expect(d.kind, v.label).toBe("pubkey-ed25519");
        if (d.kind !== "pubkey-ed25519") throw new Error("unreachable");
        expect(bytesToHex(d.pubKey), `${v.label} round trip`).toBe(v.key);
        // The encoder shares the same check, so it must agree with the decoder.
        expect(pubKeyEd25519Address(key, networks.mainnet), `${v.label} encode`).toBe(v.addr);
      } else {
        refused++;
        expect(errorCode(() => decodeAddress(v.addr, networks.mainnet)), v.label).toBe(
          "invalid-public-key",
        );
        expect(
          errorCode(() => pubKeyEd25519Address(key, networks.mainnet)),
          `${v.label} encode`,
        ).toBe("invalid-public-key");
      }
    }
    // Neither branch is vacuous, and the accepted set really does include the
    // non-canonical encodings: 23 of them are on the curve.
    expect(accepted, "accepted").toBe(48);
    expect(refused, "refused").toBe(30);
    expect(
      vectors.ed25519Keys.filter((v) => v.valid && v.label.includes("+P")).length,
      "accepted non-canonical",
    ).toBe(23);
  });

  test("address encoders reject anything that is not a real public key", () => {
    // A well-formed address derived from non-key bytes is permanently
    // unspendable, and the way to produce one is mundane: passing a private key
    // where the public key was meant type-checks, since both are Uint8Array.
    const priv = hexToBytes(vectors.keys.privHex);
    expect(priv.length, "32 vs 33 is the whole trap").toBe(32);
    const offCurve = new Uint8Array(33);
    offCurve[0] = 0x02;
    offCurve.set(hexToBytes("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"), 1);

    for (const fn of [addressFromPubKey, pubKeyAddress]) {
      expect(errorCode(() => fn(priv, networks.mainnet)), `${fn.name} privkey`).toBe("invalid-public-key");
      expect(errorCode(() => fn(new Uint8Array(0), networks.mainnet)), `${fn.name} empty`).toBe(
        "invalid-public-key",
      );
      expect(errorCode(() => fn(offCurve, networks.mainnet)), `${fn.name} off-curve`).toBe(
        "invalid-public-key",
      );
    }

    // pubKeyAddress is compressed-only: its payload format is `sigType || X`,
    // which has no room for an uncompressed key.
    expect(errorCode(() => pubKeyAddress(hexToBytes(vectors.keys.pubkeyUncompressed), networks.mainnet))).toBe("invalid-public-key");
    const badPrefix = new Uint8Array(33);
    badPrefix[0] = 0x04;
    expect(errorCode(() => pubKeyAddress(badPrefix, networks.mainnet))).toBe("invalid-public-key");
  });

  test("addressFromPubKey accepts both serializations, which hash differently", () => {
    // Both are legitimate — dcrd hashes whichever form the caller holds — and they
    // produce different addresses. Refusing the uncompressed form would orphan the
    // only address a signatureScript(..., compressed = false) can ever satisfy.
    const compressed = hexToBytes(vectors.keys.pubkeyCompressed);
    const uncompressed = hexToBytes(vectors.keys.pubkeyUncompressed);
    expect(compressed.length).toBe(33);
    expect(uncompressed.length).toBe(65);
    expect(uncompressed[0]).toBe(0x04);

    const fromCompressed = addressFromPubKey(compressed, networks.mainnet);
    const fromUncompressed = addressFromPubKey(uncompressed, networks.mainnet);
    expect(fromCompressed).toBe(vectors.keys.addresses.mainnet!.p2pkh);
    expect(fromUncompressed).not.toBe(fromCompressed);
    // The uncompressed address is hash160 of the 65-byte serialization.
    expect(fromUncompressed).toBe(pubKeyHashAddress(hash160(uncompressed), networks.mainnet));
    // An uncompressed key that is not on the curve is still refused.
    const bad = Uint8Array.from(uncompressed);
    bad[1] = bad[1]! ^ 0xff;
    expect(errorCode(() => addressFromPubKey(bad, networks.mainnet))).toBe("invalid-public-key");
  });

  test("pubkey addresses encoding an invalid curve point are rejected", () => {
    // X = the field prime is never a valid coordinate (x must be < p).
    const fieldPrime = hexToBytes(
      "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
    );
    const badPubKey = new Uint8Array(33);
    badPubKey[0] = 0x02;
    badPubKey.set(fieldPrime, 1);
    expect(isValidPublicKey(badPubKey)).toBe(false);

    // Hand-build a pubkey address whose payload carries that X coordinate.
    const payload = new Uint8Array(35);
    payload[0] = networks.mainnet.pubKeyAddrId[0];
    payload[1] = networks.mainnet.pubKeyAddrId[1];
    payload[2] = 0x00; // ECDSA, even Y
    payload.set(fieldPrime, 3);
    const addr = checkEncode(payload);
    expect(errorCode(() => decodeAddress(addr))).toBe("invalid-public-key");
    expect(isValidAddress(addr)).toBe(false);
  });

  test("network mismatch and bad addresses are rejected", () => {
    const a = vectors.keys.addresses.mainnet!;
    expect(isValidAddress(a.p2pkh, networks.mainnet)).toBe(true);
    expect(isValidAddress(a.p2pkh, networks.testnet3)).toBe(false);
    expect(isValidAddress("not an address")).toBe(false);
    expect(() => decodeAddress(a.p2pkh, networks.testnet3)).toThrow();
  });
});

describe("WIF", () => {
  // dcrd's NewWIF refuses to build any of the strings the negative cases need, so
  // they are assembled here. Not trusted on its own: the round-trip test below
  // pins this constructor against wif_ed25519, a string dcrd itself produced.
  const makeWif = (suite: number, key: Uint8Array): string => {
    const payload = new Uint8Array(35);
    payload[0] = networks.mainnet.privateKeyId[0]!;
    payload[1] = networks.mainnet.privateKeyId[1]!;
    payload[2] = suite;
    payload.set(key, 3);
    const full = new Uint8Array(39);
    full.set(payload);
    full.set(blake256(payload).subarray(0, 4), 35);
    return base58Encode(full);
  };

  test("all three signature suites round-trip against dcrd", () => {
    // wif_ed25519 and wif_schnorr were generated and then never read by any test.
    const w = vectors.keys.wif.mainnet!;
    const edKey = hexToBytes(w.wif_ed25519_payload).slice(3, 35);
    const secpKey = hexToBytes(vectors.keys.privHex);

    expect(decodeWif(w.wif_ed25519).signatureType).toBe(SignatureType.Ed25519);
    expect(bytesToHex(decodeWif(w.wif_ed25519).privateKey)).toBe(bytesToHex(edKey));
    expect(encodeWif(edKey, networks.mainnet, SignatureType.Ed25519)).toBe(w.wif_ed25519);

    expect(decodeWif(w.wif_schnorr).signatureType).toBe(SignatureType.SchnorrSecp256k1);
    expect(encodeWif(secpKey, networks.mainnet, SignatureType.SchnorrSecp256k1)).toBe(w.wif_schnorr);

    // The in-test constructor agrees with dcrd byte for byte.
    expect(makeWif(SignatureType.Ed25519, edKey)).toBe(w.wif_ed25519);
    expect(makeWif(SignatureType.SchnorrSecp256k1, secpKey)).toBe(w.wif_schnorr);
  });

  test("a corrupted WIF fails its checksum instead of decoding to another key", () => {
    // Nothing exercised this loop: the only negative WIF in the suite is
    // "nonsense", which fails on length long before the checksum, so deleting
    // the comparison outright left every test green. It is the one thing
    // standing between a mistyped character and silently importing a different
    // private key, and Decred's WIF checksum is a *single* BLAKE-256 — a
    // different construction from the double-hashed base58check the address
    // tests cover, so it needs its own case.
    const w = vectors.keys.wif.mainnet!;
    const good = w.wif;
    expect(decodeWif(good).signatureType).toBe(SignatureType.Ecdsa);

    // Flip one character of the encoded checksum region (the tail), keeping the
    // length and the alphabet valid so the decode reaches the comparison.
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let flipped = 0;
    for (let i = good.length - 6; i < good.length; i++) {
      const c = good[i]!;
      const j = (alphabet.indexOf(c) + 1) % alphabet.length;
      const bad = good.slice(0, i) + alphabet[j]! + good.slice(i + 1);
      if (bad === good || bad.length !== good.length) continue;
      // Some flips change the decoded length instead; those fail earlier, which
      // is still a rejection. Only assert that nothing decodes successfully.
      const code = errorCode(() => decodeWif(bad));
      expect(["bad-checksum", "bad-length"], `flip at ${i}: ${code}`).toContain(code);
      if (code === "bad-checksum") flipped++;
    }
    // And at least one of them reached the checksum comparison specifically, so
    // this test cannot pass with that loop removed.
    expect(flipped).toBeGreaterThan(0);

    // The payload half matters just as much: corrupt the key itself and the
    // checksum must catch it rather than hand back the altered key.
    const key = hexToBytes(vectors.keys.privHex);
    const payload = new Uint8Array(35);
    payload[0] = networks.mainnet.privateKeyId[0]!;
    payload[1] = networks.mainnet.privateKeyId[1]!;
    payload[2] = SignatureType.Ecdsa;
    payload.set(key, 3);
    const full = new Uint8Array(39);
    full.set(payload);
    full.set(blake256(payload).subarray(0, 4), 35);
    full[10]! ^= 0x01; // one bit of the private key, checksum left stale
    expect(errorCode(() => decodeWif(base58Encode(full)))).toBe("bad-checksum");
  });

  test("an unknown suite byte is refused by both halves of the codec", () => {
    const key = hexToBytes(vectors.keys.privHex);
    // dcrd's DecodeWIF has no default arm here and returns a WIF holding a nil
    // private key, with the scheme defaulted to ECDSA. A deliberate divergence.
    for (const bad of [3, 5, 255]) {
      expect(errorCode(() => decodeWif(makeWif(bad, key))), `decode ${bad}`).toBe(
        "unsupported-signature-type",
      );
    }
    // Encode-side: the payload byte is a Uint8Array store, so these all used to
    // coerce into a valid WIF for a suite the caller never asked for.
    for (const bad of [3, 5, 255, 256, -1, 1.5, NaN, "Ed25519"]) {
      expect(
        errorCode(() => encodeWif(key, networks.mainnet, bad as unknown as SignatureType)),
        `encode ${String(bad)}`,
      ).toBe("unsupported-signature-type");
    }
  });

  test("the written-out Ed25519 group order is the one @noble derives", () => {
    // `keys.ts` writes the order out instead of reading `ed25519.Point.CURVE().n`,
    // so that an ECDSA-only consumer does not pull the whole curve into its
    // bundle. That trades a provenance property for bundle size, and this is
    // where it is bought back: the value still has to equal the audited source's,
    // but only the test imports it, so nothing follows the reference into a build.
    expect(ED25519_CURVE_ORDER).toBe(ed25519.Point.CURVE().n);
  });

  test("Ed25519 scalars follow dcrd's bounds, secp256k1 suites stay unchecked", () => {
    const order = 2n ** 252n + 27742317777372353535851937790883648493n;
    const zero = new Uint8Array(32);
    const allFf = new Uint8Array(32).fill(0xff);
    // edwards.PrivKeyFromScalar rejects zero and anything *above* the order, and
    // accepts exactly the order (D.Cmp(N) > 0). Every case checked against dcrd.
    for (const key of [zero, scalarToBytes(order + 1n), allFf]) {
      expect(errorCode(() => decodeWif(makeWif(SignatureType.Ed25519, key)))).toBe(
        "invalid-private-key",
      );
      expect(errorCode(() => encodeWif(key, networks.mainnet, SignatureType.Ed25519))).toBe(
        "invalid-private-key",
      );
    }
    for (const s of [1n, order - 1n, order]) {
      const key = scalarToBytes(s);
      expect(bytesToHex(decodeWif(makeWif(SignatureType.Ed25519, key)).privateKey), `scalar ${s}`)
        .toBe(bytesToHex(key));
      expect(
        decodeWif(encodeWif(key, networks.mainnet, SignatureType.Ed25519)).signatureType,
      ).toBe(SignatureType.Ed25519);
    }
    // dcrd's secp256k1 PrivKeyFromBytes cannot fail — it reduces mod n and drops
    // the overflow — so the same scalars must still encode and decode there.
    for (const suite of [SignatureType.Ecdsa, SignatureType.SchnorrSecp256k1]) {
      for (const key of [zero, allFf]) {
        expect(decodeWif(makeWif(suite, key)).signatureType, `suite ${suite}`).toBe(suite);
        expect(decodeWif(encodeWif(key, networks.mainnet, suite)).signatureType).toBe(suite);
      }
    }
  });

  test("encode/decode matches dcrd for all networks", () => {
    const priv = hexToBytes(vectors.keys.privHex);
    for (const [name, network] of Object.entries(networks)) {
      const w = vectors.keys.wif[name]!;
      expect(encodeWif(priv, network), `${name} wif`).toBe(w.wif);
      const d = decodeWif(w.wif);
      expect(bytesToHex(d.privateKey)).toBe(vectors.keys.privHex);
      expect(d.network.name).toBe(name);
      expect(d.signatureType).toBe(SignatureType.Ecdsa);
    }
  });
});

describe("addressFromPkScript", () => {
  // The shapes dcrd's ExtractAddrs returns one address for and addressFromPkScript
  // answers null for, deliberately: it is the inverse of addressToScript and
  // nothing wider. An uncompressed key in a bare pay-to-pubkey script (dcrd
  // reports the address of the compressed form, which encodes back to a
  // different script), a stake-tagged P2PKH, and a one-key multi-signature
  // script. dcrd's answers are in the fixture; see the README's divergences.
  const DCRD_ONLY = new Set(["pubkey_ecdsa_uncompressed", "stake_submission_p2pkh", "multisig_1of1"]);

  test("matches dcrd stdscript.ExtractAddrs across all networks, templates and script versions", () => {
    for (const [name, network] of Object.entries(networks)) {
      const cases = nonEmpty(vectors.pkScriptAddrs[name]!, `pkScriptAddrs.${name}`);
      // Not only version 0: the fixture must carry dcrd's answer for others too.
      expect(cases.some((c) => c.scriptVersion !== 0), `${name} has non-zero versions`).toBe(true);
      // Present in every network's cases, so none of the three can drop out of
      // the fixture unnoticed.
      for (const label of DCRD_ONLY) {
        expect(cases.some((c) => c.label === label), `${name} has ${label}`).toBe(true);
      }
      for (const c of cases) {
        const script = hexToBytes(c.script);
        const got = addressFromPkScript(script, network, c.scriptVersion);
        if (DCRD_ONLY.has(c.label)) {
          expect(c.address, `${name} ${c.label}: dcrd returns an address`).not.toBeNull();
          expect(got, `${name} ${c.label}: dcr-ts does not`).toBeNull();
          continue;
        }
        expect(got, `${name} ${c.label}`).toBe(c.address);
        // dcrd answers nothing for a script version other than 0, whatever
        // the bytes are.
        if (c.scriptVersion !== 0) expect(c.address, `${name} ${c.label} dcrd`).toBeNull();
        // Round-trip every recognised address back through addressToScript.
        if (c.address !== null) {
          expect(bytesToHex(addressToScript(c.address, network)), `${name} ${c.label} round-trip`).toBe(
            c.script,
          );
        }
      }
    }
  });

  test("a script version other than 0 is never an address", () => {
    // dcrd executes a script of any version but 0 as an unconditional success,
    // so such an output can be spent by anyone, whatever its bytes look like. A
    // P2PKH-shaped script under version 1 is not a payment to that hash, and a
    // watcher that credited it would be crediting coins the sender can take
    // straight back. The version is therefore a required argument, taken from
    // the output; dcrd's ExtractAddrs takes it the same way and answers nothing.
    const a = vectors.keys.addresses.mainnet!;
    const p2pkh = hexToBytes(a.p2pkh_script);
    expect(addressFromPkScript(p2pkh, networks.mainnet, 0)).toBe(a.p2pkh);
    for (const version of [1, 2, 0xffff]) {
      expect(addressFromPkScript(p2pkh, networks.mainnet, version), `version ${version}`).toBeNull();
    }
    // Every template, not only P2PKH: nothing is an address under version 1.
    for (const c of nonEmpty(vectors.pkScriptAddrs.mainnet!, "pkScriptAddrs.mainnet")) {
      expect(addressFromPkScript(hexToBytes(c.script), networks.mainnet, 1), `${c.label} under version 1`).toBeNull();
    }
    // Leaving it out is refused, not read as 0: the mistake this guards
    // against is exactly not having thought about it.
    const omitted = addressFromPkScript as unknown as (s: Uint8Array, n: typeof networks.mainnet) => unknown;
    expect(errorCode(() => omitted(p2pkh, networks.mainnet))).toBe("invalid-argument");
    for (const bad of [null, "0", 0n, true, {}]) {
      expect(
        errorCode(() => addressFromPkScript(p2pkh, networks.mainnet, bad as unknown as number)),
        `version ${String(bad)}`,
      ).toBe("invalid-argument");
    }
    for (const bad of [0.5, NaN, Infinity]) {
      expect(errorCode(() => addressFromPkScript(p2pkh, networks.mainnet, bad)), `version ${bad}`).toBe(
        "not-an-integer",
      );
    }
    for (const bad of [-1, 0x10000]) {
      expect(errorCode(() => addressFromPkScript(p2pkh, networks.mainnet, bad)), `version ${bad}`).toBe(
        "out-of-range",
      );
    }
  });

  test("returns null for bare P2PK scripts with off-curve keys across all suites", () => {
    // Off-curve compressed secp256k1 key (X = field prime p) for ECDSA and Schnorr.
    const badSecp = hexToBytes("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    const badEcdsaP2pk = new Uint8Array(35);
    badEcdsaP2pk[0] = 0x21;
    badEcdsaP2pk.set(badSecp, 1);
    badEcdsaP2pk[34] = 0xac;
    expect(addressFromPkScript(badEcdsaP2pk, networks.mainnet, 0)).toBeNull();

    const badSchnorrP2pk = new Uint8Array(36);
    badSchnorrP2pk[0] = 0x21;
    badSchnorrP2pk.set(badSecp, 1);
    badSchnorrP2pk[34] = 0x52;
    badSchnorrP2pk[35] = 0xbe;
    expect(addressFromPkScript(badSchnorrP2pk, networks.mainnet, 0)).toBeNull();

    // Off-curve Ed25519 key (Y = 2 has no matching X on Ed25519).
    const badEdP2pk = new Uint8Array(35);
    badEdP2pk[0] = 0x20;
    badEdP2pk[1] = 0x02;
    badEdP2pk[33] = 0x51;
    badEdP2pk[34] = 0xbe;
    expect(addressFromPkScript(badEdP2pk, networks.mainnet, 0)).toBeNull();

    // Odd-Y (0x03-prefixed) bare P2PK Schnorr round-trips cleanly too.
    const oddPub = hexToBytes(vectors.keys.addresses.mainnet!.pubkeyAddrOddY_script).subarray(1, 34);
    expect(oddPub[0]).toBe(0x03);
    const oddSchnorrAddr = pubKeySchnorrAddress(oddPub, networks.mainnet);
    expect(
      addressFromPkScript(addressToScript(oddSchnorrAddr, networks.mainnet), networks.mainnet, 0),
    ).toBe(oddSchnorrAddr);
  });

  test("differs from addressFromScript, which hashes a redeem script into P2SH", () => {
    const a = vectors.keys.addresses.mainnet!;
    const p2pkhScript = hexToBytes(a.p2pkh_script);
    expect(addressFromPkScript(p2pkhScript, networks.mainnet, 0)).toBe(a.p2pkh);
    expect(addressFromScript(p2pkhScript, networks.mainnet)).toBe(a.p2sh);
    expect(addressFromPkScript(p2pkhScript, networks.mainnet, 0)).not.toBe(
      addressFromScript(p2pkhScript, networks.mainnet),
    );
  });

  test("rejects non-byte scripts and invalid networks with typed errors", () => {
    const p2pkhScript = hexToBytes(vectors.keys.addresses.mainnet!.p2pkh_script);
    expect(errorCode(() => addressFromPkScript("76a9" as unknown as Uint8Array, networks.mainnet, 0))).toBe(
      "invalid-argument",
    );
    expect(errorCode(() => addressFromPkScript(null as unknown as Uint8Array, networks.mainnet, 0))).toBe(
      "invalid-argument",
    );
    expect(errorCode(() => addressFromPkScript(p2pkhScript, null as unknown as typeof networks.mainnet, 0))).toBe(
      "invalid-argument",
    );
  });
});
