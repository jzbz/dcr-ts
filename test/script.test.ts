import { describe, expect, test } from "vitest";
import {
  classifyScript,
  extractHash160,
  extractNullData,
  isNullDataScript,
  isPayToPubKeyHash,
  isPayToScriptHash,
  MAX_DATA_CARRIER_SIZE,
  MAX_SCRIPT_ELEMENT_SIZE,
  nullDataScript,
  OP,
  payToPubKeyAltScript,
  payToPubKeyHashAltScript,
  payToPubKeyHashScript,
  payToPubKeyScript,
  payToScriptHashScript,
  pushData,
} from "../src/script.js";
import { bytesToHex, hexToBytes, nonEmpty, vectors, errorCode } from "./helpers.js";

const pkh = hexToBytes(vectors.keys.pubkeyHash160);
const pub = hexToBytes(vectors.keys.pubkeyCompressed);

describe("pushData", () => {
  // dcrd applies checkMinimalDataPush to every executed push opcode with no
  // verification flag gating it (txscript/engine.go), so a non-minimal push is
  // a consensus failure, not a policy one. Mirrors scriptbuilder.go addData.
  test("uses the minimal opcode dcrd requires", () => {
    expect(bytesToHex(pushData(new Uint8Array(0)))).toBe("00"); // OP_0
    expect(bytesToHex(pushData(Uint8Array.of(0x00)))).toBe("00"); // OP_0, not 0100
    expect(bytesToHex(pushData(Uint8Array.of(0x01)))).toBe("51"); // OP_1
    expect(bytesToHex(pushData(Uint8Array.of(0x10)))).toBe("60"); // OP_16
    expect(bytesToHex(pushData(Uint8Array.of(0x81)))).toBe("4f"); // OP_1NEGATE
    // 0x11 is past OP_16, so a direct one-byte push is minimal again.
    expect(bytesToHex(pushData(Uint8Array.of(0x11)))).toBe("0111");
    expect(bytesToHex(pushData(Uint8Array.of(0x17, 0x2a)))).toBe("02172a");
  });

  test("picks the right length encoding at each boundary", () => {
    const at = (n: number) => bytesToHex(pushData(new Uint8Array(n))).slice(0, 6);
    expect(at(75)).toBe("4b0000"); // OP_DATA_75, direct
    expect(at(76)).toBe("4c4c00"); // OP_PUSHDATA1 76
    expect(at(255)).toBe("4cff00"); // OP_PUSHDATA1 255
    expect(at(256)).toBe("4d0001"); // OP_PUSHDATA2 256 (little-endian)
    expect(pushData(new Uint8Array(2048)).length).toBe(3 + 2048);
  });

  test("rejects a push larger than MaxScriptElementSize", () => {
    // dcrd rejects these both when building and at execution, so the script
    // could never run.
    expect(MAX_SCRIPT_ELEMENT_SIZE).toBe(2048);
    expect(errorCode(() => pushData(new Uint8Array(2049)))).toBe("element-too-large");
  });
});

describe("payment script builders", () => {
  test("match the dcrd payment scripts for every network", () => {
    for (const [name, a] of Object.entries(vectors.keys.addresses)) {
      expect(bytesToHex(payToPubKeyHashScript(pkh)), `${name} p2pkh`).toBe(a.p2pkh_script);
      expect(
        bytesToHex(payToScriptHashScript(hexToBytes(a.p2sh_scriptHash))),
        `${name} p2sh`,
      ).toBe(a.p2sh_script);
      expect(bytesToHex(payToPubKeyHashAltScript(pkh, 1)), `${name} ed25519`).toBe(
        a.p2pkh_ed25519_script,
      );
      expect(bytesToHex(payToPubKeyHashAltScript(pkh, 2)), `${name} schnorr`).toBe(
        a.p2pkh_schnorr_script,
      );
    }
  });

  test("bare P2PK matches dcrd, for both Y parities", () => {
    // The scripts are network-independent, so mainnet's vectors suffice; the
    // odd-Y one exists because the fixture's main key is even-Y.
    const a = vectors.keys.addresses.mainnet!;
    expect(bytesToHex(payToPubKeyScript(pub))).toBe(a.pubkeyAddr_script);
    const oddPub = hexToBytes(a.pubkeyAddrOddY_script).subarray(1, 34);
    expect(oddPub[0]).toBe(0x03);
    expect(bytesToHex(payToPubKeyScript(oddPub))).toBe(a.pubkeyAddrOddY_script);
  });

  test("rejects anything that is not a real public key", () => {
    // An output script built around non-key bytes is unspendable, so this must
    // not be buildable. The 32-byte case is the realistic slip: passing a
    // private key where the public key was meant type-checks silently.
    const priv = hexToBytes(vectors.keys.privHex);
    expect(errorCode(() => payToPubKeyScript(priv))).toBe("invalid-public-key");
    expect(errorCode(() => payToPubKeyScript(new Uint8Array(33)))).toBe("invalid-public-key");
    const offCurve = new Uint8Array(33);
    offCurve[0] = 0x02;
    offCurve.set(hexToBytes("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"), 1);
    expect(errorCode(() => payToPubKeyScript(offCurve))).toBe("invalid-public-key");
  });

  test("bare pay-to-alt agrees with dcrd on which Ed25519 keys are usable", () => {
    // The suite-2 arm goes through assertCompressedPubKey, so it has always
    // refused off-curve keys; the Ed25519 arm checked length only, and a script
    // built around 32 bytes that are not a curve point can never be spent.
    // These are dcrd's own accept/reject verdicts, the same vectors
    // pubKeyEd25519Address is held to.
    for (const v of vectors.ed25519Keys) {
      const key = hexToBytes(v.key);
      if (v.valid) {
        const script = payToPubKeyAltScript(key, 1);
        expect(script.length, v.label).toBe(35);
        expect(bytesToHex(script.subarray(1, 33)), v.label).toBe(v.key);
      } else {
        expect(errorCode(() => payToPubKeyAltScript(key, 1)), v.label).toBe("invalid-public-key");
      }
    }
    // Y = 2 has no matching X for either sign bit — the case encoding.test.ts
    // pins for addresses, restated here because this builder takes a raw key
    // rather than an address that was already validated on decode.
    const offCurve = new Uint8Array(32);
    offCurve[0] = 2;
    expect(errorCode(() => payToPubKeyAltScript(offCurve, 1))).toBe("invalid-public-key");
  });

  test("rejects a wrong-length hash", () => {
    for (const n of [0, 19, 21, 32]) {
      expect(errorCode(() => payToPubKeyHashScript(new Uint8Array(n))), `p2pkh ${n}`).toBe("bad-length");
      expect(errorCode(() => payToScriptHashScript(new Uint8Array(n))), `p2sh ${n}`).toBe("bad-length");
      expect(errorCode(() => payToPubKeyHashAltScript(new Uint8Array(n), 1)), `alt ${n}`).toBe("bad-length");
    }
    expect(errorCode(() => payToPubKeyHashAltScript(pkh, 3 as 1))).toBe("unsupported-signature-type");
  });
});

describe("script classifiers", () => {
  test("recognise the templates they build and reject near-misses", () => {
    expect(isPayToPubKeyHash(payToPubKeyHashScript(pkh))).toBe(true);
    expect(isPayToScriptHash(payToScriptHashScript(pkh))).toBe(true);
    // An alt-suite P2PKH is 26 bytes and ends in OP_CHECKSIGALT, so it must not
    // be mistaken for the plain 25-byte P2PKH template.
    expect(isPayToPubKeyHash(payToPubKeyHashAltScript(pkh, 1))).toBe(false);
    expect(isPayToScriptHash(payToPubKeyHashScript(pkh))).toBe(false);
    expect(isPayToPubKeyHash(new Uint8Array(25))).toBe(false);
    expect(isPayToPubKeyHash(payToPubKeyHashScript(pkh).subarray(0, 24))).toBe(false);
  });

  test("extractHash160 returns the hash for both hash templates", () => {
    expect(bytesToHex(extractHash160(payToPubKeyHashScript(pkh))!)).toBe(
      vectors.keys.pubkeyHash160,
    );
    expect(bytesToHex(extractHash160(payToScriptHashScript(pkh))!)).toBe(
      vectors.keys.pubkeyHash160,
    );
    expect(extractHash160(payToPubKeyScript(pub))).toBeNull();
    expect(extractHash160(new Uint8Array(0))).toBeNull();
  });

  test("extractHash160 does not alias the caller's script", () => {
    const script = Buffer.from(payToPubKeyHashScript(pkh));
    const got = extractHash160(script)!;
    script.fill(0);
    expect(bytesToHex(got)).toBe(vectors.keys.pubkeyHash160);
  });

  test("classifyScript keeps the kind, which extractHash160 discards", () => {
    // Encoding a P2SH hash as a P2PKH address yields a different, valid address
    // for the same script, so losing the kind is a real hazard.
    // The kind strings match AddressKind exactly, so a caller can hand one
    // straight to the matching encoder without translating.
    expect(classifyScript(payToPubKeyHashScript(pkh))).toEqual({
      kind: "pubkeyhash-ecdsa",
      hash: pkh,
    });
    expect(classifyScript(payToScriptHashScript(pkh))).toEqual({
      kind: "scripthash",
      hash: pkh,
    });
    expect(classifyScript(payToPubKeyHashAltScript(pkh, 1))).toEqual({
      kind: "pubkeyhash-ed25519",
      hash: pkh,
    });
    expect(classifyScript(payToPubKeyHashAltScript(pkh, 2))).toEqual({
      kind: "pubkeyhash-schnorr",
      hash: pkh,
    });
    expect(classifyScript(payToPubKeyScript(pub))).toBeNull();
    // Right shape, unknown suite opcode.
    const bogus = payToPubKeyHashAltScript(pkh, 1);
    bogus[24] = OP.OP_16;
    expect(classifyScript(bogus)).toBeNull();
  });
});

describe("OP_RETURN null-data scripts", () => {
  test("MAX_DATA_CARRIER_SIZE and OP.RETURN match dcrd", () => {
    expect(OP.RETURN).toBe(0x6a);
    expect(MAX_DATA_CARRIER_SIZE).toBe(vectors.nullData.maxDataCarrierSize);
    expect(MAX_DATA_CARRIER_SIZE).toBe(256);
  });

  test("nullDataScript matches dcrd ProvablyPruneableScriptV0 byte-for-byte", () => {
    for (const v of nonEmpty(vectors.nullData.build, "nullData.build")) {
      const payload = hexToBytes(v.data);
      const built = nullDataScript(payload);
      expect(bytesToHex(built), `payload len=${payload.length} hex=${v.data.slice(0, 16)}`).toBe(
        v.script,
      );
      expect(isNullDataScript(built), `isNullData len=${payload.length}`).toBe(true);
      const extracted = extractNullData(built);
      expect(extracted).not.toBeNull();
      // Both [] and [0x00] canonicalise to OP_RETURN OP_0, which decodes as empty.
      const expectedExtracted = v.data === "00" ? "" : v.data;
      expect(bytesToHex(extracted!), `round-trip ${v.data.slice(0, 16)}`).toBe(expectedExtracted);
    }
  });

  test("isNullDataScript and extractNullData match dcrd IsNullDataScriptV0", () => {
    // The one script on which the two are meant to disagree: dcrd accepts
    // OP_RETURN OP_RESERVED and this library does not. dcrd's verdict comes
    // from the fixture like every other, so the divergence is measured against
    // what dcrd says rather than against what a comment says it says.
    const diverges = new Set(["6a50"]);
    const cases = nonEmpty(vectors.nullData.classify, "nullData.classify");
    for (const script of diverges) {
      const v = cases.find((c) => c.script === script);
      expect(v, `${script} is in the fixture`).toBeDefined();
      expect(v!.isNullData, `dcrd accepts ${script}`).toBe(true);
      expect(isNullDataScript(hexToBytes(script)), `dcr-ts refuses ${script}`).toBe(false);
      expect(extractNullData(hexToBytes(script)), `dcr-ts refuses ${script}`).toBeNull();
    }
    for (const v of cases) {
      if (diverges.has(v.script)) continue;
      const script = hexToBytes(v.script);
      expect(isNullDataScript(script), `script=${v.script.slice(0, 24)}`).toBe(v.isNullData);
      const data = extractNullData(script);
      if (v.isNullData) {
        expect(data, `extract ${v.script.slice(0, 24)}`).not.toBeNull();
      } else {
        expect(data, `reject ${v.script.slice(0, 24)}`).toBeNull();
      }
    }
  });

  test("extractNullData decodes bare OP_RETURN, small ints, OP_1NEGATE, and canonical pushes", () => {
    expect(bytesToHex(extractNullData(hexToBytes("6a"))!)).toBe("");
    expect(bytesToHex(extractNullData(hexToBytes("6a00"))!)).toBe("");
    expect(bytesToHex(extractNullData(hexToBytes("6a4f"))!)).toBe("81");
    expect(bytesToHex(extractNullData(hexToBytes("6a0181"))!)).toBe("81");
    for (let n = 1; n <= 16; n++) {
      const op = (0x50 + n).toString(16);
      expect(bytesToHex(extractNullData(hexToBytes("6a" + op))!), `OP_${n}`).toBe(
        n.toString(16).padStart(2, "0"),
      );
    }
    // Deliberate fail-closed divergence from dcrd: OP_RESERVED carries no data.
    expect(isNullDataScript(hexToBytes("6a50"))).toBe(false);
    expect(extractNullData(hexToBytes("6a50"))).toBeNull();
    // Trailing opcodes after single-byte push opcodes are rejected.
    expect(extractNullData(hexToBytes("6a0000"))).toBeNull();
    expect(extractNullData(hexToBytes("6a4f00"))).toBeNull();
    expect(extractNullData(hexToBytes("6a5100"))).toBeNull();
    // Non-Uint8Array inputs return false / null.
    expect(isNullDataScript("6a00" as unknown as Uint8Array)).toBe(false);
    expect(extractNullData(null as unknown as Uint8Array)).toBeNull();
  });

  test("nullDataScript validates argument type and max length", () => {
    expect(errorCode(() => nullDataScript("deadbeef" as unknown as Uint8Array))).toBe(
      "invalid-argument",
    );
    expect(errorCode(() => nullDataScript(null as unknown as Uint8Array))).toBe("invalid-argument");
    expect(errorCode(() => nullDataScript(new Uint8Array(MAX_DATA_CARRIER_SIZE + 1)))).toBe(
      "element-too-large",
    );
  });

  test("extractNullData does not alias the caller's script", () => {
    const script = Buffer.from(nullDataScript(hexToBytes("deadbeef")));
    const got = extractNullData(script)!;
    script.fill(0);
    expect(bytesToHex(got)).toBe("deadbeef");
  });
});
