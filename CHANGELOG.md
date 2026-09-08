# Changelog

Notable changes per release. Dates are release dates.

This library has **not** been independently audited. See [SECURITY.md](SECURITY.md).

## 0.3.0 — 2026-09-08

A second automated review pass, and the first whose findings were reproduced by
running them rather than read from the source. Everything below was confirmed by
executing it against the published 0.2.1, and every guard but two was checked by
deleting it and watching a test fail — the two exceptions are defence in depth
behind `Writer.bytes` and `@scure`'s own catch, so deleting either leaves the
downstream guard to catch the same case.

Read the breaking section before upgrading: several arguments that 0.2.1 accepted
and answered now throw, and one predicate answers differently.

### Fixed — found by review

- **`ExtendedKey.fromSeed` accepted a *string* seed and derived a different,
  fully valid master key.** `@noble`'s `toBytes` UTF-8-encodes a string before its
  own byte check runs, so a seed handed over as hex text never failed — it became
  the seed material. A 64-character hex seed, the likeliest wrong value at that
  call site, sits inside the documented 16–64 window. The result signs, serializes
  and produces addresses that pass this library's own `isValidAddress`, for a
  wallet nobody meant to create. The worst shape of failure this package exists to
  prevent, and it was silent.
- **The four hash-address encoders checked length but not type.** A 20-character
  string, a 20-element `Array<number>`, an array-like or a `Float64Array` all
  satisfy `.length === 20`, and `Uint8Array.prototype.set` coerces element by
  element, so `pubKeyHashAddress`, `scriptHashAddress`, `pubKeyHashEd25519Address`
  and `pubKeyHashSchnorrAddress` returned well-formed, valid-checksum addresses for
  hashes nobody holds the preimage of. `assertHash160` records this reasoning and
  the pay-to-hash script builders were fixed with it in 0.2.0; their address-side
  siblings were missed, in the same file that pass edited. The realistic way in is
  not a bare string but a hash split into hex pairs and never parsed — `"0a"`
  coerces to 0 and `"10"` to decimal 10, so the address shares a prefix with the
  intended one and differs in the middle.
- **`calcSignatureHash` type-checks its cached prefix.** The length test stood
  alone, and `Writer.bytes` coerces, so a 32-character string committed the
  preimage to 32 zero bytes: the prefix half stopped distinguishing transactions
  entirely and `rawTxInSignature` returned a well-formed signature over a message
  the caller did not hold.
- **`addOutput` rejects a value that is not a `bigint`.** `Writer.i64`'s bounds
  test is a BigInt relational comparison, which coerces rather than refuses, so
  `""`, `" "` and `[]` all became a zero-atom output on a transaction that built,
  hashed and signed cleanly — sending the whole input value to the miner as fee.
  The plain `number` that looks like the likelier mistake was the one case that
  already threw. `addInput`'s `valueIn` and `signatureScript` reach the same
  writer and are checked too.
- **A BIP39 passphrase that is not a string meant `String(v)`.** `@scure`'s salt is
  the concatenation `"mnemonic" + passphrase`, which never rejects, so `null`
  silently meant the passphrase `"null"` — and through `mnemonicToMasterKey`, a
  different wallet with nothing raised. `passphrase ?? null` is ordinary
  JavaScript, and a database column that is NULL for "no passphrase" is the
  ordinary way to arrive at one. Only omitting the argument takes the default.
- **A network is matched by its version prefixes, not by object identity.**
  `decodeAddress` found its entry with `===`, the last place a `Network` turned on
  the object rather than its contents, while every encoder read the prefix fields
  off whatever it was handed. So one process holding two equal-but-not-identical
  `mainnet` objects could encode an address with one and have the other refuse to
  decode it — and this package invites exactly that, since its own `exports` map
  hands `import` the ESM bundle and `require` the CJS one. `structuredClone`, a
  worker boundary and a network read back from a JSON config do the same.
  `DcrError` has been branded with a registry symbol for this reason since 0.2.0;
  `Network` was not covered. The symptom was self-contradictory: a good address
  rejected as `wrong-network`, reported as *"for mainnet, not mainnet"*.
- **`signP2PKHInputs` no longer drops a signing it was asked to perform.** Two
  entries sharing an `idx` let the last win: the earlier signature was computed and
  discarded, and the input the caller meant to cover with the mistyped entry kept
  its empty signature script. N signings requested, N−1 delivered, and no way to
  notice, since the return value is the transaction rather than a per-input result.
  Both outcomes fail closed — the overwritten input is unspendable — so this
  reports the mistake rather than repairing it. Rejected before the prefix hash is
  taken, so a refused batch leaves the transaction untouched.
- **`isValidPublicKey` answered `true` for a hex string, and `verifyHash` took
  the same string.** `@noble` accepts hex wherever it accepts a key, so the
  predicate attested to a key the caller was not holding as bytes and the verifier
  agreed with it. Both now require bytes: the predicate answers `false`, and
  `verifyHash` throws `invalid-argument`, for the reason it already threw on a
  wrong-length hash — a wrong-typed key is a caller bug, not a failed
  verification. `isValidPublicKey`'s two siblings in that file already carried the
  check.
- **Nine more exported entries proved their argument's shape before reading it.**
  Four of them failed *silently* rather than loudly: `base58Encode` encoded a
  digit string into a plausible base58 string, and `Writer.u64`, `Writer.i64` and
  `Writer.bytes` each accepted a wrong-shaped operand and wrote bytes for it.
  `copyOf`, `dcrToAtoms`, `atomsToDcr`, `ExtendedKey.derivePath` and
  `ExtendedKey.fromSerialized` reported bare engine errors instead of a `DcrError`
  a caller can classify with `hasErrorCode`.
- **`encodeWif` names a rejected signature type without quoting it.** The one
  `${}` interpolation left in the library that a caller-chosen object could reach,
  so its `toString` decided what the error message said; an object returning 5,000
  characters of text with an embedded ANSI escape produced exactly that message.
  `shown` exists for this and is documented at length; this line predated it.

### Changed — breaking

Every change is fail-closed, and every guard in the section above rejects input
the *typed* API never accepted — but two of the three below can be reached by code
that typechecks, because neither index distinctness nor wordlist length is
expressible in the type system. A JavaScript caller can reach all of them.

- **A supplied `network` must be a `Network`.** `decodeAddress(address, null)` —
  and `0`, `""`, `false`, a partial object, anything that is not a network — now
  throws `invalid-argument` instead of falling back to network-agnostic decoding,
  which is what `addressToScript` already refused. `isValidAddress` with such a
  value goes from `true` to **`false`**, silently, which is the one change here
  that does not announce itself: a caller storing the selected network as `null`
  to mean "any" will find every address rejected. Omitting the argument still
  infers the network, as before.
- **A malformed wordlist throws where `validateMnemonic` used to answer.** The
  phrase is still answered `false` for a non-string, which is what a predicate is
  for and what `mnemonicToMasterKey` documents relying on — but now by decision
  rather than by `@scure` catching its own `TypeError`. The wordlist is the
  caller's configuration rather than the subject being predicated, so a list that
  is not 2048 words throws, as it already did at every other entry in that module.
- **`signP2PKHInputs` rejects a repeated `idx`.** It used to let the later entry
  overwrite the earlier one's signature script, dropping a signing the caller
  asked for with nothing to notice it by. `readonly P2PKHInputToSign[]` cannot
  express distinctness, so this is reachable from code that typechecks.
- **Wrong-shaped arguments throw where they were coerced.** Every guard in the
  section above is a behaviour change for a JavaScript caller, and one is worth
  naming on its own: `pubKeyHashAddress(Array.from(hash), network)` returned the
  correct address in 0.2.1 and now throws, because a plain `Array` is not bytes.
  `Array.from` is how a `Uint8Array` degrades through `JSON.stringify`, so a hash
  rebuilt from JSON is the ordinary way to arrive there. Convert with
  `Uint8Array.from` before calling.

### Fixed — regressions in the guards above, before release

Caught by reproducing the whole diff against the published 0.2.1 rather than by
the tests written alongside the guards, which is what that comparison is for.

- **Two guards broke the contract they exist to serve.** `validateMnemonic(phrase,
  null)` and `decodeAddress(address, partialNetwork)` each proved one field and
  then read others a partial value does not have, throwing a bare `TypeError`
  where 0.2.1 had answered `false` and thrown a typed `wrong-network`. Both are
  `DcrError`s again, so `hasErrorCode` classifies them and a catch that rethrows
  non-`DcrError`s no longer rethrows.
- **Two option guards disagreed with the defaults beside them.**
  `addInput(outPoint, { valueIn: null })` threw, where `opts.valueIn ??
  NULL_VALUE_IN` had always taken the documented default — so `valueIn` behaved
  differently from `sequence` and `blockHeight` next to it. JSON carries `null`
  and never `undefined`, so an input rebuilt from an RPC response is the ordinary
  way there. `signatureScript` is aligned the same way: `null` and `""` mean "no
  script" as they always did, and only a *truthy* non-`Uint8Array` is rejected.

### Fixed — CI

- **A registry outage no longer reds the build, or aborts a release.**
  `npm audit` exits 1 for three unrelated reasons — it found an advisory, the
  registry was unreachable, or the registry rejected the request — and reports
  all three as `audit endpoint returned an error`. Only the first should fail a
  build, and on 2026-09-04 a 503 failed CI after npm spent seven minutes on its
  own internal retries. The same step gates `release.yml`, where that would abort
  a publish and leave a signed tag with nothing shipped against it.
  `.github/audit-production-deps.sh` now tells them apart by HTTP status: an
  advisory and a rejected request each fail on the first attempt, since retrying
  fixes neither, while a 5xx, a 429 or a transport failure is retried with
  backoff and npm's own retrying is capped so each attempt fails in seconds
  rather than minutes. An audit that never ran still fails — passing a gate that
  did not execute is how a security check stops being one — but it says so in
  those words. Both workflows run the one script so they cannot drift.
- **CI audits through the endpoint the registry still supports.** The npm bundled
  with the Node runtime posts to `/-/npm/v1/security/audits/quick`, which the
  registry is retiring and which answered a 400 `Invalid package tree` here; a
  current npm uses `/-/npm/v1/security/advisories/bulk`. The `package` job now
  installs one, as `release.yml` already did for OIDC. The informational full
  audit, which gates nothing, is bounded by a timeout rather than left to hang.

### Documented — a dcrd-faithful non-canonical address

- **Ed25519 pay-to-pubkey addresses have one alias, and it matches dcrd.** The
  oddness bit means nothing for an Ed25519 key, so it is masked off rather than
  required to be clear: identifier bytes `0x01` and `0x81` name the same address,
  decoding to the same key and the same pkScript, and only the `0x01` form is what
  `pubKeyEd25519Address` emits. `encode(decode(x))` is therefore not always `x`
  for this one kind. dcrd's `stdaddr.DecodeAddressV0` masks identically and its
  `AddressPubKeyEd25519V0.String()` re-emits the `0x01` form too — verified
  directly against dcrd, address for address and script for script. A sweep of
  every identifier byte across all four networks, every WIF suite byte and every
  extended-key version found this to be the only such alias in the decoders. Now
  pinned by a test, so neither half of the parity can drift unnoticed.

## 0.2.1 — 2026-08-25

**No changes to the library.** `src/` is byte-identical to 0.2.0 and the built
bundle is unchanged; the package version is not embedded in it. Everything here
is release infrastructure, plus the one thing that could only be tested by
performing a release.

### Changed — releasing

- **Publishing moved to CI, authorised by a signed tag.** The workflow verifies
  the tag against an allowed-signers list before it does anything else, pins the
  checkout to the commit the tag points at, refuses a tag that disagrees with
  `package.json`, and re-runs the full gates — typecheck, tests, both-format
  entry-point resolution, a production-dependency audit, and a dcrd vector
  regeneration — before it can publish.
- **Authentication is OIDC, not a stored token.** Trusted publishing means no
  long-lived credential exists in the repository at all, and npm generates the
  provenance attestation automatically. 0.2.0 was published by hand before the
  package existed on the registry, so it carries no attestation; this is the
  first release that does.
- **The signer policy is read from the default branch, not from the tag.**
  Reading it from the tagged tree would have let a tag supply the policy
  authorising it — a tag carrying its own allowed-signers list, signed with the
  key it names, would have verified itself.
- **Canonical `repository.url`** (`git+https://…​.git`), matching what
  `hosted-git-info` normalises to. This was previously described as a provenance
  fix; it is not. `libnpmpublish` never reads the field when generating an
  attestation.
- **CI and npm badges in the README**, which is also the package page on npm.

### Why this version exists

The publish step had never executed. The republish guard correctly stops any
re-run against a version already on the registry, so no amount of re-running
0.2.0 could exercise the OIDC exchange — only a version that does not yet exist
can. Releasing 0.2.1 is how the path gets proven, and the cost is a version
number rather than an untested release pipeline discovered at the worst moment.

## 0.2.0 — 2026-08-25

### Fixed — consensus

- **HD derivation now matches dcrd and every real Decred wallet.** Hardened
  derivation followed strict BIP32, but Decred deliberately deviates: dcrd's
  `hdkeychain.Child` strips leading zero bytes from a derived private key and
  carries the shortened key into the next hardened HMAC, and dcrwallet uses that
  variant for the whole wallet path. For roughly **1 seed in 128** on a BIP44 path
  this library derived an entirely different wallet — a restored seed would show an
  empty wallet, and coins sent to a dcr-ts address would be invisible to any other
  wallet holding the same phrase. Verified against dcrd over 400 seeds.
  `deriveBip32Std` / `derivePathBip32Std` provide the strict form.
- **`NULL_BLOCK_HEIGHT` was `0xffffffff`; dcrd's `wire.NullBlockHeight` is `0`.**
  Only `NullBlockIndex` is `0xffffffff`. Every transaction built without an
  explicit `blockHeight` carried four wrong witness bytes and a wrong
  `TxHashWitness`/`TxHashFull`.
- **`pushData` emitted non-minimal pushes.** dcrd enforces minimal data pushes
  unconditionally in its script engine, with no verification flag gating it, so a
  single byte in `1..16` must use `OP_1..OP_16` and `0x81` must use `OP_1NEGATE`.
  Scripts built with the old output were unspendable. Pushes are also now capped at
  `MaxScriptElementSize` (2048).
- **`calcSignatureHash` accepted a `subScript` that does not parse.** dcrd's
  exported `CalcSignatureHash` gates on `checkScriptParses` first, so signing
  against a malformed script produced a signature over a message dcrd would refuse
  to compute.
- **`calcSignatureHash` accepted hash types wider than a byte.** The preimage
  commits to the hash type as a `uint32` while a signature script carries only its
  low byte, so `0x101` was committed in full and transmitted as `0x01` — the
  verifier recomputes a different hash and the signature can never verify. Signing
  is now restricted to the six values dcrd's `CheckHashTypeEncoding` accepts.

### Fixed — memory and validation

- **Parsed values no longer alias a caller's `Buffer`.** Node's `Buffer` overrides
  `slice()` to return a *view*, so `Reader.bytes`, `ExtendedKey.fromSerialized` and
  `extractHash160` aliased the caller's memory for the most common input type in
  Node. Reusing or zeroing that buffer rewrote an already-parsed transaction's txid
  and scripts, and destroyed a just-parsed extended key — so a caller correctly
  wiping a serialized key was the thing that broke it. `addInput`/`addOutput` now
  copy as well.
- **Public keys are validated before becoming addresses or output scripts.**
  `addressFromPubKey`, `pubKeyAddress` and `payToPubKeyScript` accepted any bytes,
  producing well-formed, valid-checksum, permanently unspendable results. The
  realistic way in: passing `privateKeyBytes()` where `publicKey()` was meant
  type-checks silently, because both are `Uint8Array`.
- **`verifyHash` is strictly DER and canonical.** `@noble`'s `verify` falls back to
  the 64-byte compact encoding, which dcrd's engine rejects — a co-signer emitting
  compact signatures passed local validation and then failed consensus.
- **`mnemonicToMasterKey` validates the mnemonic.** BIP39 seed derivation is
  defined for any string, so a typo'd phrase expanded into a different
  valid-looking wallet with every operation appearing to succeed.
  `mnemonicToSeed` remains the unchecked primitive.
- **`hardened()` no longer wraps.** For an argument at or above `2^31` it produced
  a *non*-hardened index, silently deriving from the wrong branch. `derive()` and
  `Writer.u8/u16/u32` likewise reject out-of-range values instead of coercing them,
  and `calcSignatureHash` rejects a non-integer input index (`NaN` slipped past both
  range checks and produced a hash committing the subScript to no input).

- **Ed25519 public keys decode the way dcrd decodes them.** `@noble` enforces the
  RFC 8032 range `Y < P`; dcrd's `edwards.ParsePubKey` goes through AGL's
  `edwards25519`, which masks off only the sign bit, so an encoding of `Y+P` names
  the same point and is accepted. 23 byte strings — every one of them, since `Y+P`
  must fit in 255 bits, bounding `Y` at 18 — decoded as a valid pay-to-pubkey
  address in dcrd and threw `invalid-public-key` here, on both the decoder and the
  encoder. Only acceptance widens; the one encoding dcrd does reject in that
  range, `X = 0` with the sign bit set, is still rejected. Every such key is the
  identity, an order-4 point, or a point of unknown discrete log, so no address
  built from one is spendable — this is a parity fix, not a security one.
  `@noble/curves` moves to `^1.9.2`, the first release whose types declare the
  ZIP-215 argument; nothing upgrades, since the installed 1.9.7 already satisfies
  the old range.

- **`encodeWif` validated nothing about the signature-suite argument.** It went
  straight into the payload byte, and a `Uint8Array` store coerces rather than
  rejects: `256` became suite 0, `-1` became suite 255, `1.5` became suite 1, and
  the enum *name* `"Ed25519"` became suite 0 — a well-formed WIF for a suite the
  caller never asked for, or one this library's own `decodeWif` refuses. dcrd's
  `NewWIF` errors on an unsupported scheme. `decodeWif` continues to reject
  unknown suite bytes, which is a **deliberate divergence**: dcrd's `DecodeWIF`
  has no default arm and accepts them as a WIF holding a nil private key, whose
  own `String()` is not a WIF.
- **`decodeWif` did not bound the Ed25519 scalar.** dcrd runs suite-1 keys through
  `edwards.PrivKeyFromScalar` in both `NewWIF` and `DecodeWIF`, which rejects zero
  and anything above the group order, so a zero-key or all-`ff` Ed25519 WIF
  decoded here and then failed to import anywhere else. Matched exactly, including
  dcrd's acceptance of a scalar equal to the order — the check there is
  `D.Cmp(N) > 0`. Both sides of the codec validate, because Ed25519 keys are 32
  uniform bytes against an order near 2^252: about 15 of every 16 random keys
  exceed it, so a decode-only check would have left `encodeWif` minting strings
  its own decoder rejects. The secp256k1 suites stay unchecked, as in dcrd, whose
  `PrivKeyFromBytes` cannot fail — it reduces mod n and discards the overflow.

- **A zero HMAC left half is an invalid child on both derivation paths.** dcrd's
  `hdkeychain` rejects `IL` when `overflow || ilModN.IsZero()`, before it splits
  on private-vs-public, so a zero `IL` invalidates the index for either. This
  library applied the zero check only on the public path; on the private path the
  derived child would have been byte-identical to its parent, silently diverging
  every descendant from what dcrd derives. A zero `IL` is a 2^-256 HMAC output, so
  nothing observable changes — it removes an asymmetry between two sibling
  functions in `keys.ts`. Note this is stricter than BIP32 itself, which permits
  `IL == 0` on the private path.

- **`Transaction.version` was masked to 16 bits instead of range-checked.**
  `serialize()` packed it as `(serType << 16) | (version & 0xffff)`, so 65537
  serialized as version 1, -1 as 65535 and `NaN` as 0 — and the txid and every
  signature committed to a version the caller never asked for, with nothing
  raising. The same mask sat in both signature-hash words, so `calcSignatureHash`
  could sign a silently-wrong version without `serialize()` ever being called.
  All three now go through one guard. `TxOutput.version`, the other 16-bit field
  in the same serializer, has always thrown on these inputs via `Writer.u16`.
  dcrd cannot express the case at all — `wire.MsgTx.Version` is a uint16 — so no
  byte changes for any legal version. Decoding stays permissive, matching dcrd's
  own `uint16(version & 0xffff)`.

### Fixed — the typed-error contract at foreign boundaries

The contract above held at every one of this library's own `throw` sites, but not
where a builtin or a dependency threw first. Four boundaries leaked, so a caller
branching on `hasErrorCode` could not classify the failure.

- **`Writer.varInt` threw a bare `RangeError`.** A non-integer `number` reached
  `BigInt(v)`, which the engine rejects itself. It is checked first now, with the
  same `not-an-integer` code `checkUint` already used one screen up.
- **`isValidPrivateKey` returned `true` for values that are not keys.** Its only
  shape test was `key.length !== 32`, and `length` is satisfied by a 32-*character*
  string, a 32-element `Array<number>`, an `Int8Array` and a `Float64Array` —
  `bytesToBigInt` then read each one into some unrelated number. So the predicate
  answered `true` for a hex string, which is a wrong answer rather than a failure,
  and a string of non-digits escaped as a bare `SyntaxError` out of `BigInt()`.
  The same hole sat behind `assertPrivateKey`, `encodeWif` and the new 32-byte
  hash check, where `@noble`'s own `Error` was doing the rejecting. All four now
  test the value really is a byte array and report `invalid-argument`. The test is
  tag-based rather than `instanceof`, for the same reason `DcrError` carries a
  registry-symbol brand: `instanceof Uint8Array` is false for a typed array from
  another realm. A Node `Buffer` — a `Uint8Array` subclass, and the likeliest
  input of all — keeps working.

- **`signHash` and `verifyHash` accepted a hash of any length, and scalar
  reduction is not injective.** A short hash signs identically to itself
  left-padded with zeros to 32 bytes — `signHash(h31)` and
  `signHash(0x00 ‖ h31)` are the same DER bytes — and a long hash is silently
  truncated to its first 32. A caller passing a mis-sliced buffer got a valid
  signature committing to a *different* message than the one they held, with
  nothing raising, and `verifyHash` returned `true` for the short form against a
  signature over the padded one. Both now require exactly 32 bytes. `@noble` and
  dcrd agree byte-for-byte on every one of these malformed cases, so this is not
  a behavioural divergence but a hazard both share; dcrd needs no guard because
  `chainhash.Hash` is `[32]byte` and the only thing reaching `ecdsa.Sign` is a
  BLAKE-256 output, whereas a `Uint8Array` carries no length in its type.

- **The signing paths let `@noble`'s own `Error` escape.** `signHash`,
  `publicKeyFromPrivate`, `rawTxInSignature`, `signatureScript`, `signP2PKHInput`
  and `signP2PKHInputs` passed a zeroed, over-order or wrong-length private key
  straight through. They throw `invalid-private-key` or `bad-length` via the new
  `assertPrivateKey(key, who)`, exported alongside `assertPubKey`. This is a
  deliberate divergence: dcrd's `secp256k1.PrivKeyFromBytes` cannot fail — it
  reduces mod n and left-pads a short slice — so a zero key there yields a real
  DER signature under an all-zero-X public key, and a 31-byte key is silently
  padded and signed. Rejecting is the safer contract for a signing API.
- **The mnemonic wrappers let `@scure`'s errors escape.** `generateMnemonic`,
  `entropyToMnemonic`, `mnemonicToEntropy` and `mnemonicToSeed` now report
  `out-of-range`/`not-an-integer` for a bad strength, `bad-length` for bad entropy
  size, `invalid-argument` for a wordlist that is not 2048 words, and
  `invalid-mnemonic` for the phrase itself. Wrapping also drops `@scure`'s message
  for an unknown word, which inlined the entire 2048-word list.
- **A non-string mnemonic is an argument fault, not a bad phrase.** `@scure`
  conflates the two — `mnemonicToEntropy` throws the same untyped error for a
  number as for a bad checksum, and `validateMnemonic` merely answers `false` —
  so `mnemonicToMasterKey` told a caller who passed a number that their checksum
  was wrong, or that one of their words was not in the wordlist. All three
  mnemonic entry points now report `invalid-argument` for a non-string and keep
  `invalid-mnemonic` for a phrase that is genuinely bad.

- **`mnemonicToSeed` decides for itself instead of catching.** Its wrapper caught
  everything and reported `invalid-mnemonic`, so a bug inside `@scure` — or a new
  failure in a future version — would have been reported to the caller as "your
  mnemonic is bad", the one direction that wastes the most debugging time. The
  two failures it can actually have are now checked directly, and the catch is
  gone. They are exhaustive: `mnemonicToSeedSync` touches the caller's input only
  through `nfkd`, which rejects a non-string, and `normalize`, which rejects a
  word count outside 12, 15, 18, 21 and 24; its salt is a string concatenation
  that cannot throw, and its PBKDF2 parameters are constants. A non-string is now
  `invalid-argument` rather than being conflated with a bad phrase, and the word
  count is named in the message. The checks are verified against `@scure` itself
  by a differential test — including the normalization subtlety that NFKD maps a
  no-break space to a plain one, *creating* a word boundary.

- **`mnemonicToSeed` was documented as unchecked and is not.** `@scure` enforces a
  word count of 12, 15, 18, 21 or 24 before the PBKDF2, so `mnemonicToSeed("hello")`
  always threw. Only the checksum and the wordlist go unchecked; the doc comment
  said "defined for any string" and now says what is actually true.

- **`isDcrError` and `hasErrorCode` no longer depend on class identity.** The dual
  ESM+CJS build can be loaded twice in one process — Node's exports map hands
  `import` the ESM bundle and `require` the CJS one, and bundlers land in the same
  place resolving `module` for application code and `main` for a CommonJS
  dependency — and `instanceof` is false across the two copies, so
  `hasErrorCode(e, "bad-checksum")` returned false for an error a CommonJS
  dependency threw. Both predicates now also accept a `Symbol.for("dcr-ts.DcrError")`
  brand, which is the same value in every copy and every realm.

### Fixed — found by review

An automated review pass over the tree at `4cce672`, plus verification of what it
reported. Two of its findings did not survive the check as written and are
recorded here as they actually stand.

- **`payToPubKeyAltScript` built Ed25519 outputs from keys that are not curve
  points.** Length was its only validation, so 32 arbitrary bytes produced a
  well-formed script that no key can ever satisfy — coins paid to it are gone.
  Every sibling already checked: the same function's Schnorr arm calls
  `assertCompressedPubKey`, and `pubKeyEd25519Address` calls
  `isValidEd25519PublicKey`. Now pinned against all 78 dcrd-generated Ed25519
  vectors, 30 of which are rejections. Neither review found this one; it sits at
  the seam between `script.ts` and `keys.ts`, and the function had no direct test
  of any kind.
- **`packVersion` range-checked the version and not the serialization type.** The
  half its own doc comment argues about was guarded; the other half took the
  treatment the comment warns against. `<<` coerces to int32, so a type of
  `0x10000` shifted off the top and silently became `0` (Full) and `-1` corrupted
  the version bits. Only internal callers passing literals could reach it, so no
  wire bytes were ever wrong — a trap for the next caller rather than a live
  fault.
- **`Writer.varInt` still leaked bare engine errors for non-numbers.** The guard
  added earlier in this section tests `typeof v === "number"` first, so `null`
  gave a bare `TypeError` and an object whose `valueOf` yields `NaN` a bare
  `RangeError` — exactly what the comment beside it says the guard prevents.
- **The remaining shape-validation gaps at foreign boundaries.** The section above
  fixed four; the siblings were missed. `assertPubKey`, `assertCompressedPubKey`,
  `pushData`, the three pay-to-hash builders, `Blake256.update` (and so
  `blake256`/`hash256`/`hash160`), `Transaction.addInput`/`addOutput`, and the
  string entry points `decodeAddress`/`decodeWif`/`ExtendedKey.fromString` all
  read `.length` or an inner field before establishing there was one. The
  predicates in the same set — `isValidEd25519PublicKey`, `isPayToPubKeyHash`,
  `isPayToScriptHash`, `scriptParses`, `classifyScript` — now answer instead of
  throwing, which is what a predicate is for.
- **Error messages no longer repeat back whatever the caller supplied.** `${v}`
  on a validation path calls the argument's own `toString`, so an object could
  write newlines, terminal escape sequences or unbounded text into a
  `DcrError.message`, and a string argument was echoed verbatim — including a
  control character pasted into an address. Fifteen sites, not the one the
  review named: `shown` renders primitives unchanged (so no message with a length
  or an index in it moves), escapes and clips strings, and names anything else by
  type without asking it. `dcrToAtoms`, `derivePath` and `tx.version` were the
  unbounded ones. The three raw interpolations left are provably safe — a
  `typeof`, a computed word count, and one inside a `typeof v === "number"`
  branch.
- **The exported base58 decoders are documented for what they are.** SECURITY.md
  said "the base58 decoders are separately bounded", which is true of
  `decodeAddress`, `decodeWif` and `ExtendedKey.fromString` and not of
  `base58Decode` and `checkDecode` — both exported, both quadratic, both
  deliberately uncapped, and a 128 KB argument still blocks the event loop for
  several seconds. The review reported this as two *unreferenced* helpers
  (`rawDecode`, `rawDecodeExtendedKey`) contradicting the sentence; those were
  dead code and are deleted, but they were never reachable and were tree-shaken
  out of the bundle anyway. The live counterexamples were the two exports beside
  them.

### Fixed — test coverage that was not there

Found by mutation rather than by reading the coverage report: each item below is
a guard that could be deleted from `src/` with the entire suite still green.
Coverage counted these lines as executed, because they run on the success path —
what nothing did was reach the branch where they refuse.

- **`Transaction.fromBytes` accepted three structurally wrong serializations.**
  Nothing exercised the rejection side at all: the only test feeding `fromBytes`
  gave it well-formed bytes. The non-Full serialization type, a witness input
  count disagreeing with the prefix's, and trailing bytes after the transaction
  were all silently parseable with their checks removed.
- **`copyOf`'s overrun check.** `subarray` clamps rather than throwing, so
  without it an over-long read returns a short buffer zero-padded to the
  requested length — a truncated key or hash that is the right size.
- **`ExtendedKey.fromSeed`'s 16..64 byte bound.** Outside it HMAC-SHA512 still
  yields a usable-looking master key, so a one-byte "seed" produced a real wallet
  with almost no entropy.
- **`decodeAddress`'s `unknown-prefix` code.** Changing it to any other code went
  unnoticed, though telling "not a Decred address" from "this is a testnet
  address" is exactly what a UI branches on.
- **`verifyHash`'s strict-DER and low-S contract** is now pinned as an outcome —
  compact encodings, trailing bytes, long-form lengths, high-S, wrong message and
  wrong key — rather than per-line.

Three guards are *deliberately* not covered, and are now commented as such so
they are not mistaken for dead code: `assertPubKey`'s prefix check is subsumed by
`isValidPublicKey`, and `verifyHash`'s canonical-DER re-encode and `hasHighS()`
are subsumed by `@noble`'s DER parser and its `lowS: true`. None can be
mutation-killed while the check that subsumes it stands. They are kept as
backstops against that dependency behaviour changing, since dcrd's
`IsStrictSignatureEncoding` is a consensus rule.

### Fixed — parity claims the generator now makes

Two assertions described themselves as dcrd ground truth without dcrd settling
them. `vectorgen` already imported `txscript`; it emits both now, so CI
regenerates them and fails on drift like every other vector.

- **The 32-case script-parse oracle was transcribed by hand.** It was the only
  dcrd-parity table in the repo CI could not regenerate, and so the only one that
  could drift silently. Now generated by running each script through dcrd's
  `CalcSignatureHash`, whose sole structural gate is `checkScriptParses` — the
  same call the comment always claimed. All 32 original verdicts were correct;
  nine boundary cases are added, for 41 total.
- **`sigHashPrefixAll is exactly the transaction prefix hash` asserted
  `f(x) === f(x)`.** The function's whole body is `return tx.hash()`, so the test
  could not fail under any mutation of anything, and the `sighashPrefixReuse`
  fixture that would have made it real was generated, declared in the fixture
  type, and read by no test — while emitting `tx3.TxHash()`, a value already
  pinned as `tx3.txid`. The fixture now carries the prefix serialization and
  dcrd's `SigHashAll` hashes computed with the cache *supplied*, so a cached path
  that diverged from the uncached one is caught rather than assumed.


- **`decodeWif`'s checksum was unverified by any test.** Deleting the comparison
  outright left all 138 tests green. The only negative WIF in the suite was
  `"nonsense"`, which fails on length long before the checksum is reached, and
  Decred's WIF checksum is a *single* BLAKE-256 — a different construction from
  the double-hashed base58check the address tests cover, so it needed its own
  case. Without it a one-character typo would silently import a different key.
- **`signP2PKHInputs` was only ever compared against the single-input path under
  the default hash type.** All six now, plus the uncompressed-key flag. The five
  non-`All` types are exactly the ones that *ignore* the cached prefix, so that
  half of the branch was the untested half.

### Changed — performance

- **`Writer.varInt` takes a number fast path.** It converted every argument
  through `BigInt(v)` before comparing, which is a heap allocation on the
  most-called method in the class — roughly two per input and per output of a
  prefix, one per input of every witness half, so signing N inputs walks it
  O(N²) times. Measured writing N counters: 34 ns -> 10 ns per call at N=250,
  43 ns -> 23 ns at N=1000. End to end the gain is much smaller and the exponent
  is unchanged; ECDSA still dominates signing. The bigint fallback is deliberately
  retained rather than replaced with a bare assignment: dropping it looks
  equivalent and is not, since relational comparison would then coerce `null` and
  `varInt(null)` would write a `0x00` length prefix instead of throwing.

### Changed — internal

- **`signP2PKHInputs` calls the signature-script builders instead of
  reimplementing them.** It carried its own copy of `rawTxInSignature` composed
  with `signatureScript`, differing only in passing the cached prefix, which is
  now an optional trailing parameter on both. Fourteen lines of consensus byte
  assembly existed twice in one file, and "batched is byte-identical to
  one-at-a-time" was a property a test had to keep checking rather than one the
  code could not break.

### Documented — deliberate divergences from dcrd

Byte formats are not the whole contract: two implementations can agree on every
byte they emit and still disagree on what they accept. Four such divergences were
undocumented, which is the dangerous shape for a parity-targeted library — a
consumer assuming "accepted by dcr-ts ⇔ accepted by dcrd" had no way to know
otherwise. They are now stated in a README section and pinned by tests, so they
stay deliberate rather than becoming accidents.

- **An extended key whose version and key type disagree is refused.** dcrd's
  `NewKeyFromString` decides private-vs-public from `keyData[0]` and treats the
  version bytes only as a network tag, so a `dpub`-prefixed string wrapping
  `0x00 ‖ privkey32` parses there as a *private* key and re-serializes as `dprv`.
  Aligning was considered and rejected: it would make a string a user reads as
  public decode to a live private key. Related, and also documented:
  `ExtendedKey.fromString` takes no network and recognises all four, where dcrd
  requires `NetworkParams` and answers `ErrWrongNetwork`.
- **`Transaction.fromBytes` applies no input/output count caps**, where dcrd
  rejects counts over 780336 / 3728271. dcrd's caps bound an allocation it makes
  from the count before reading; nothing here is sized from a count, so the caps
  would bound nothing. Only blobs of ~43 MiB or larger differ, which are neither
  relayable nor valid. The caller-side sizing advice that does matter is now in
  SECURITY.md and on `fromBytes` itself.
- The WIF unknown-suite and private-key-rejection divergences recorded above are
  covered in the same section.

### Fixed — availability

- **base58 decoding is bounded before it runs.** It is quadratic in input length,
  and `isValidAddress` is exactly where untrusted input arrives: a 128 KB string
  blocked the event loop for ~6 seconds. `decodeAddress`, `decodeWif` and
  `ExtendedKey.fromString` now apply dcrd's own bounds (54, 54 and 113 characters);
  the same string costs 0.002 ms.

### Fixed — regressions introduced while fixing the above

Found by re-auditing the cumulative diff against dcrd rather than trusting the
suite, which passed throughout.

- **`deriveBip32Std` read the parent scalar wrong.** dcrd's `strictBIP32` flag
  governs only whether the newly derived *child* is stripped; the parent is always
  read as stored. Letting the requested variant suppress that made
  `derive(a).deriveBip32Std(b)` disagree with dcrd's `Child(a).ChildBIP32Std(b)`.
  Caught by 903 dcrd-generated mixed-variant cases (3 diverged, all at a
  strict-hardened step following a legacy one); zero divergences after the fix.
  Pure-variant paths — including every real wallet path — were never affected.
  The round-trip test had been asserting an equality dcrd does not have, so it was
  pinning the bug rather than catching it; it is replaced with `hd.mixedVariant`
  vectors that check the key after every step.
- **`fingerprint()` handed out a live view of the memoized identifier**, which
  `derive` passes into each child as its public `parentFingerprint`. One write
  corrupted the parent's cache, its own fingerprint, every sibling and every later
  child. `chainCode` and `parentFingerprint` are now copying getters, so nothing
  the class exposes aliases its internals — mutating `chainCode` also used to
  change what the key derived.

### Added

- `deriveBip32Std` / `derivePathBip32Std` — strict BIP32 derivation, mirroring
  dcrd's `ChildBIP32Std`. Note that from a given parent both variants produce the
  same extended key; the flag changes only that child's *own* children.
- `signP2PKHInputs` — signs several inputs reusing one prefix hash instead of
  recomputing it per input. This lowers the constant, not the exponent: the
  witness half still walks every input per call, so signing stays O(N²).
  `calcSignatureHash` takes an optional `cachedPrefix` from the new
  `sigHashPrefixAll`.
- `classifyScript` — returns *which* template matched along with the hash, which
  `extractHash160` discards; also recognises the two `OP_CHECKSIGALT` templates.
- **Pay-to-pubkey addresses for the Ed25519 and Schnorr signature suites.** dcrd
  accepts all three suites under one address ID, distinguished by the payload's
  first byte, so decoding only ECDSA meant `isValidAddress` reported a legitimate
  mainnet address as invalid. Adds `pubKeyEd25519Address`, `pubKeySchnorrAddress`
  and `payToPubKeyAltScript`, all pinned against dcrd. Ed25519 keys are validated
  as real curve points too — `@noble/curves` shares its field arithmetic with
  secp256k1, so this costs 0.13 KB of bundle.
- `DecodedAddress` is now a **discriminated union** on `kind`, so `hash` and
  `pubKey` exist exactly where they are valid. This removes the non-null
  assertions it previously forced on the library and on every consumer; narrowing
  on `kind` replaces them.
- Optional `wordlist` on every BIP39 entry point, so a non-English mnemonic is
  validated against its own list rather than English.
- `scriptParses`, `isSignableSigHashType`, `assertSignableSigHashType`,
  `assertCompressedPubKey`, `assertPubKey`, `copyOf`, `maxBase58Length`, and the
  `MAX_ADDRESS_LENGTH` / `MAX_WIF_LENGTH` / `MAX_EXTENDED_KEY_LENGTH` /
  `MAX_SCRIPT_ELEMENT_SIZE` bounds.

### Changed — performance

Measured against the previous build on one machine; every vector still matches
dcrd byte for byte.

| | |
|---|---|
| BLAKE-256 (inlined `G`, no BigInt counter) | **2.44x** — 232 MiB/s, from 0.6x behind `@noble` to 4x ahead |
| script builders | **7.5x** |
| `Writer.i64` / `Reader.i64` (DataView) | **4.2x** / **5.0x** |
| transaction serialize (1000 in/out) | 1.5x |
| watch-only address scan (cached parent point) | 1.26x |
| signature hashing across N inputs | 12–26x for N=50–1000; 1.7x end to end at N=250, since ECDSA dominates |

### Changed — breaking

`0.x`, so these land without a major bump. Ordered by how likely they are to
affect you.

- **HD derivation produces different hardened children** for ~1 seed in 128. This
  is the fix described above, not a regression: the new output is what dcrd and
  dcrwallet produce. Anything that persisted addresses derived by an earlier build
  must re-derive and check both variants.
- `addressToScript(address, network)` — `network` is now **required**. A payment
  script commits only to the 20-byte hash, so the network-agnostic form returned
  bytes identical to the mainnet address for the same hash: a pasted testnet
  address would pay whoever controls that hash on mainnet.
- `NULL_BLOCK_HEIGHT` changed from `0xffffffff` to `0`.
- `pushData` output changed for single-byte data (see above).
- `verifyHash` no longer accepts 64-byte compact signatures.
- `mnemonicToMasterKey` throws on an invalid mnemonic.
- `hardened()`, `derive()`, `Writer.u8/u16/u32`, `Reader.bytes` and
  `calcSignatureHash` throw on input they previously coerced.
- The signing entry points and `publicKeyFromPrivate` require a 32-byte
  `Uint8Array`. A hex *string* used to reach `@noble` and sign successfully, off
  the typed API; it is rejected with `bad-length`.

### Added — typed errors

- **Every throw is now a `DcrError` carrying a stable `code`.** Previously all 88
  throw sites raised a bare `Error`, so the only way to tell a mistyped address
  from a right-address-wrong-network paste was to match on prose — which is not
  part of any API, breaks when a message is reworded, and cannot separate failures
  that happen to share wording. The tests had exactly that problem, and 44 of
  their assertions matched on message text.

  ```ts
  import { hasErrorCode } from "dcr-ts";

  try {
    addressToScript(pasted, mainnet);
  } catch (e) {
    if (hasErrorCode(e, "bad-checksum")) showTypoHelp();
    else if (hasErrorCode(e, "wrong-network")) showWrongNetworkHelp();
    else throw e;
  }
  ```

  `decodeAddress` now distinguishes `wrong-network` from `unknown-prefix`, which
  folding both into one prefix lookup had made impossible. Codes are the stable
  contract; messages remain human-readable and name the operation that failed.
  Exports `DcrError`, `DcrErrorCode`, `isDcrError` and `hasErrorCode`.

### Changed — packaging

- **The Ed25519 group order is written out instead of read from `ed25519.CURVE.n`.**
  Reading the curve object evaluated at module scope, so every bundle that reached
  `wif.ts` — which is every bundle that encodes a WIF — anchored `@noble/curves`'
  `ed25519` and `edwards` modules, about 27 KB, even for a consumer that only ever
  touches the secp256k1 suites. `assertWifScalar` returns early for those suites,
  but no bundler can prove that branch dead, and a lazy getter does not help either,
  since `assertWifScalar` is itself always reachable: measured through esbuild, the
  deferred form came out 73 bytes *larger* and still carried the curve. Removing the
  eager read drops an ECDSA-only bundle from 192,587 to 164,902 bytes (−14.4%).
  `isValidEd25519PublicKey` still uses the curve, so a consumer that decodes
  Ed25519 addresses pulls it in as before. A new test in `encoding.test.ts` asserts
  the constant equals `ed25519.CURVE.n`, keeping the value tied to the audited
  source while leaving the reference out of the module graph.
- `npm run coverage` works: `@vitest/coverage-v8` is now a devDependency, and
  thresholds live in `vitest.config.ts` (currently 97.6% statements, 90.4%
  branches) so a real regression fails CI.
- The tarball no longer ships `src/`, which was unreachable — `exports` declares
  no subpath, so nothing could import it. It now carries `dist`, the README,
  SECURITY.md, CHANGELOG.md and the licence: 11 files.
- Dropped the `lint` script, which was a byte-identical duplicate of `typecheck`
  that CI never ran. Added `npm run vectors` for regenerating the fixture.
- Upgraded vitest to 3.2.7 and pinned vite to 6.x, clearing the critical
  advisories the old 2.x tree carried. Deliberately *not* vitest 4: it requires
  Node `^20 || ^22 || >=24`, and vite 7 requires `>=20.19`, either of which would
  quietly drop the Node 18 this package's `engines` field promises. 3.2.7 is above
  the advisory range (`<=3.2.5`) and still supports `^18.0.0`, so the security fix
  costs no supported runtime.
- The blocking `npm audit` gate is scoped with `--omit=dev`. Production
  dependencies are what a consumer installs, and a CVE in the test runner never
  reaches them, so letting dev-tool advisories break a library's CI only trains
  people to ignore the signal. Production dependencies audit clean; the full
  audit still runs for visibility, without failing.
- CI gains three jobs: coverage with thresholds, a package check that both module
  formats load and export the same symbols plus `npm pack --dry-run` and
  `npm audit`, and the fixture-drift check. The test matrix now includes Node 24.

### Fixed — test infrastructure

- **The committed fixture was not reproducible from its generator.** It carried
  four alternative-signature-suite vectors and twelve BLAKE-256 padding-boundary
  vectors that `vectorgen` never emitted, so the documented regeneration command
  deleted them and broke the suite — and the README's claim that every vector comes
  from a Go program importing dcrd was not true for those values. CI now
  regenerates the fixture and fails on any diff.
- Added dcrd ground truth for surfaces that had none: `TxHashWitness`, the null
  witness sentinels, a 300-output transaction (multi-byte varints and writer
  growth), `SigHashSingle` at the last output index, twelve hash types including
  the undefined ones, pay-to-pubkey scripts with an odd-Y key, one WIF per
  signature suite, and a seed chosen to make the two HD variants disagree.
- Fixture-driven loops are guarded with `nonEmpty()`; they previously reported
  green with zero assertions if a section went missing.
- Tests: 41 → 103.

## 0.1.0

Never released: no tag, and nothing published to npm. Kept as the record of
what the codebase was before the fixes above, since several of those entries
describe correcting behaviour introduced here.
