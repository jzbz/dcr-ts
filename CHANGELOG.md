# Changelog

Notable changes per release. Dates are release dates.

This library has **not** been independently audited. See [SECURITY.md](SECURITY.md).

## 0.6.1 — 2026-12-16

Hardens byte-array boundary guards, fixes compact-size encoding above `2^32 - 1`
in the sighash encoder, eliminates redundant hot-path validation/decompression,
pins exact runtime dependency versions, and aligns README/JSDoc divergence
notes with `dcrd`.

### Fixed & Hardened

- **TypedArray guard hardening:** `isBytes`, `copyOf`, `Writer.bytes`, and
  `Reader` now reject shadowed own `TypedArray` properties and read intrinsic
  `buffer`/`byteOffset`/`byteLength` getters while preserving Node `Buffer`
  support.
- **Sighash compact-size u64 support:** `varIntLen` and `writeVarInt` now emit
  the 9-byte `0xff` + `u64` form above `0xffffffff`, matching `Writer.varInt`
  across all wire widths.
- **Documentation & test coverage:** Updated `README.md` and
  `Transaction.fromBytes` JSDoc to enumerate all accept/reject differences from
  `dcrd` (including the missing 32 MiB per-script cap), and added tests for
  unknown extended-key versions, off-curve xpub points, non-byte
  `Blake256.update` inputs, and 9-byte sighash compact-size encoding.

### Changed

- **Hot-path performance:** Avoid double secp256k1 point decompression in bare
  P2PK `addressFromPkScript`/`addressToScript`, avoid redundant `isBytes` and
  `assertNetwork` checks across `Reader`, `classifyScript`, and
  `addressFromPkScript`, use `TypedArray.set` for final partial blocks in
  one-shot `blake256`, and unpack base58 directly into `Uint8Array`.
- **Exact dependency pins:** Pinned `@noble/curves`, `@noble/hashes`, and
  `@scure/bip39` to exact `"2.4.0"` in `package.json`.

## 0.6.0 — 2026-12-13

Adds `OP_RETURN` data-carrier helpers, external compact-signature P2PKH witness
assembly (for threshold/MPC and hardware signers), and script-version-aware
`PkScript` address extraction, alongside fail-closed boundary hardening and
hot-path allocation reductions. Every new primitive is pinned against `dcrd`.

### Added

- **`OP_RETURN` (`STNullData`) helpers:** `OP.RETURN` (`0x6a`),
  `MAX_DATA_CARRIER_SIZE` (`256`), `nullDataScript(data)`,
  `isNullDataScript(script)`, and `extractNullData(script)`, matching `dcrd`'s
  `stdscript.ProvablyPruneableScriptV0` and `stdscript.IsNullDataScriptV0`
  (with one deliberate fail-closed divergence pinned in `dcrd-vectors.json`:
  `OP_RETURN OP_RESERVED` `0x6a 0x50` is rejected because `OP_RESERVED` carries
  no payload).
- **External compact-signature P2PKH helpers:**
  `compactSignatureToDer(compactSignature)` (validates 64-byte `r || s`,
  normalizes high-S to low-S, and encodes canonical BIP-66 DER) and
  `signatureScriptFromCompact(compactSignature, publicKey, hashType)` (assembles
  and validates the canonical P2PKH `SignatureScript` for externally produced
  secp256k1 signatures such as TSS/MPC).
- **`addressFromPkScript(pkScript, network, scriptVersion)`:** Decodes all seven
  single-address version-0 standard output script templates (`P2PKH`, `P2SH`,
  and bare `P2PK` across ECDSA, Ed25519, and Schnorr) and returns `null` for
  non-zero `scriptVersion` or non-standard scripts.

### Changed

- **Relaxed Node floor to `>=20.19.0`:** `package.json` and `package-lock.json`
  now declare `"engines": { "node": ">=20.19.0" }`, matching `@noble/curves` and
  `@noble/hashes` `2.4.0`. CI shares `.github/check-entry-points.sh` with the
  release workflow and runs a dedicated Node `20.19.0` build and entry-point
  check covering all 102 ESM and CJS exports.

### Fixed & Hardened

- **Input/output and sighash boundary guards:** Validate `Transaction` instances
  upfront at sighash and signing entry points, enforce 32-byte outpoint hashes
  in `calcSignatureHash` and serialization, reject non-object `addInput` options,
  non-string txids in `outPointFromTxid`, malformed input/output entries,
  sparse arrays in custom network prefixes, non-`Uint8Array` `derSignature`
  arguments in `verifyHash`, and detached or out-of-bounds `Uint8Array` views
  in `isBytes`.
- **Safe serialization & error formatting:** Validate `Uint8Array` upfront in
  `Writer.varBytes`, avoid writing `0xff` before rejecting out-of-range
  `Writer.varInt` values, build the script before indexing `tx.inputs[idx]` in
  `signP2PKHInput`, keep error messages well-formed on UTF-16 surrogates,
  bounded on `BigInt`s, and escaped for C1 controls, line separators, network
  names, and `Symbol.toStringTag`.
- **Performance & vectors:** Avoid per-call allocations in `blake256` and
  `Blake256.digest`, build sighash witness/final preimages directly without
  `Writer`, cache parsed secp256k1 points in `ExtendedKey.fromSerialized`, skip
  unused `sigHashPrefixAll` and derive each key's public key once per
  `signP2PKHInputs` call, speed up Base58 encoding/decoding with byte shifts and
  single-join assembly, and pin multi-byte sighash witness varints and
  classifier divergences against `dcrd`.

## 0.5.0 — 2026-11-10

A third automated review pass, by three reviewers working independently. Each
finding below was reproduced against 0.4.0 before it was fixed, and each new
guard was checked by deleting it and watching a test fail.

Read the breaking section before upgrading: arguments that are not what their
type says — a non-string to `base58Decode`, an object faking the `Uint8Array`
tag, a network prefix outside a byte, a `toSign` that is not an array — now
throw where 0.4.0 answered them. Nothing a well-typed call produces has changed,
and neither has the type surface: the published declarations differ from
0.4.0's only in doc comments.

### Breaking

Each of these took an argument that was not what its type says and answered
it; each now throws `invalid-argument` unless noted.

- **`base58Decode` and `checkDecode` refuse a non-string.** A number or a plain
  object has no `length`, so both of `base58Decode`'s loops were skipped and it
  returned the empty byte array, exactly as for `""`; `null` threw a bare
  `TypeError`.
- **`maxBase58Length` refuses anything but a non-negative integer**, with
  `not-an-integer`. Every bounded decoder computes its cap from it, and the
  `NaN` a non-number produced made `length > cap` false for every input, which
  switched the cap off. A negative or fractional length gave a number with no
  meaning.
- **An object faking the `Uint8Array` tag is no longer bytes.** The library's
  byte check read the tag through `Object.prototype.toString`, which consults
  `Symbol.toStringTag` as an ordinary property, so
  `{ [Symbol.toStringTag]: "Uint8Array", length: 20, … }` passed. Where it then
  reached `Uint8Array.prototype.set`, which copies an array-like element by
  element, it was coerced: `pubKeyHashAddress` returned a valid-checksum address
  for bytes nobody holds. The same object passed as bytes to any builder came
  out coerced the same way: in a pay-to-hash script, a push, `Writer` output,
  and as the subScript of `calcSignatureHash`, `rawTxInSignature` and the
  signing helpers, which hashed and signed over the coerced bytes. The tag is
  now read through the typed-array getter, which answers from the value's
  internal slot and cannot be shadowed. A `Buffer` and a `Uint8Array` from
  another realm still pass; a `Proxy` around one was already refused.
  `isValidPrivateKey` and `scriptParses` answer `false` for such an object, where
  the first threw a bare `TypeError` and the second answered `true`.
- **A network prefix outside 0..255 is refused.** Every encoder stores its
  prefix into a `Uint8Array`, which wraps rather than refuses, so a custom
  network with a pubkey-hash prefix of `[0x107, 0x13f]` produced mainnet's
  `[0x07, 0x3f]` and a valid mainnet address, with nothing raised. The address
  encoders, `encodeWif` and `ExtendedKey.fromSeed` now check the fields they
  write, and `decodeAddress` and `addressToScript`, which already checked the
  shape, check the range as well.
- **`ExtendedKey.fromSeed` checks its network.** A `null` network, or one
  without the two extended-key version fields, built a key that failed only on
  first use, with a bare `TypeError`. It is the one extended-key entry that
  takes a caller's network rather than inferring it from a known version.
- **The `Reader` constructor refuses what is not bytes.** An object carrying a
  real `buffer` but no `length` built a `DataView` while the bounds check
  compared against `undefined`, which is never exceeded, so reads ran unchecked
  and an absent element read as zero.
- **`signP2PKHInputs` refuses a `toSign` that is not an array of entries.** It
  walked any iterable, so `""` signed nothing and returned the transaction as
  though it were done; `null` or a plain object threw a bare `TypeError`, as did
  `null` in place of an entry.

### Fixed — the typed-error contract, at the boundaries 0.2.0 missed

These threw a bare engine or dependency error where everything else throws a
`DcrError`, so `hasErrorCode` could not classify them. They were refused before
and are refused now; only the class of the error changes.

- **`pubKeyEd25519Address` and the Ed25519 arm of `payToPubKeyAltScript`** read
  `.length` before anything else, where their secp256k1 siblings prove the shape
  first. They now share one check with the same three steps as
  `assertCompressedPubKey`.
- **`Transaction.fromBytes`** handed its argument to `Reader`, whose `DataView`
  threw on a string or `null`.
- **Every address encoder** read its prefix from a `null` or partial network,
  where `decodeAddress` and `addressToScript` had a typed check since 0.3.0.
- **Two of the gaps 0.4.0 left open:** non-`Uint8Array` entropy to
  `entropyToMnemonic`, which a 32-character hex string carried past the length
  window into `@scure`; and a non-boolean `compressed` flag on
  `publicKeyFromPrivate`, `signatureScript`, `signP2PKHInput` and
  `signP2PKHInputs`. The third, an object faking the `Uint8Array` tag passed to
  `ExtendedKey.fromSeed` or `signHash`, is closed by the byte check above.
- **Some inputs that were already refused now carry a different code**, nearly
  always `invalid-argument` for what was `bad-length` or `invalid-public-key`,
  because the shape is now checked before the length or the curve. That covers
  an object faking the `Uint8Array` tag wherever a length check used to refuse
  it first, a number passed to `checkDecode`, `entropyToMnemonic` or
  `payToPubKeyAltScript`, an `Int8Array` passed to `Transaction.fromBytes`
  (`trailing-bytes` before), and a network with an out-of-range prefix passed
  to `decodeAddress` or `addressToScript` (`wrong-network` before).

### Fixed — found by review

- **`signP2PKHInputs` could leave a transaction half-signed.** It assigned each
  input's signature script as soon as it was built, so an entry refused at
  position k — an unparseable subScript, an unusable key, an index past the end
  — threw with entries 0 to k−1 already signed and the rest not: a state no
  successful call produces, which a caller who caught the error and kept the
  transaction could not tell from a finished one. Only a repeated index was
  refused before anything was written. Every script is now built before any is
  assigned. The signatures are unchanged, since the witness half of the
  signature hash commits only to the signed input's own subScript, never to
  another input's signature script; the byte-identity tests against
  one-at-a-time signing still pass.

### Fixed — test coverage that was not there

- **No vector could tell a SigHashSingle stub's version from zero.** Under
  SigHashSingle, each output before the signed index is committed to as a
  cleared stub — value −1, empty script — which keeps the output's own
  version: dcrd writes it unconditionally, and so does this library. But every
  transaction carrying signature-hash vectors had all of its outputs at version
  0, so all 36 of `tx3`'s hashes passed whether the version was kept or zeroed,
  and regenerating the fixture in CI reproduced the same blind spot. vectorgen
  now gives `tx3`'s outputs versions 1 to 3, the fixture is regenerated from
  dcrd, and a test asserts the versions are there. Writing 0 for the stub's
  version now fails the SigHashSingle hashes at inputs 1 and 2. The library's
  output was right throughout; only the proof was missing.
- **Two aliasing tests passed against the views they exist to rule out.** The
  test titled "finish() is a snapshot, not a live view" compared lengths, which
  a `subarray` view shares with a copy; it now writes through each result and
  checks the writer and the other result did not see it. The test that
  `ExtendedKey` hands out no view scribbled on `publicKey()`,
  `privateKeyBytes()`, `chainCode` and `serialize()` but read back only values
  that go through the identifier memo, which deriving two children had already
  filled; it now reads each accessor again. Turning `Writer.finish`,
  `publicKey()` or `privateKeyBytes()` into a view left the old suite green and
  fails the new one.

### Changed

- **`ExtendedKey.address()` reads the identifier memo** instead of computing
  `hash160` a second time, so the hash that decides where funds go comes from
  one place. The address is the same.
- **Three source comments no longer quote the withdrawn batching figures.**
  `sigHashPrefixAll`, `signP2PKHInputs` and `Writer.varInt` still gave 12x at 50
  inputs, 26x at 500 and 1.7x end to end, after the README was corrected above;
  they now point at the README's figures rather than restating them.

### Changed — CI and releasing

- **Every action, npm and Go are pinned to exact versions.** The workflows named
  `actions/checkout@v7`, `actions/setup-node@v7` and `actions/setup-go@v7`, ran
  `npm install -g npm@latest` and set up Go `stable`, so what executed was
  whatever upstream pointed those names at when the job started — including in
  the release job, which holds the `id-token: write` permission npm's trusted
  publishing authenticates with, and whose npm runs `npm publish`. The rest of
  that job was already fixed by this repository — the signer policy read from
  `master`, the tag checked against it, the lockfile and `go.sum` — but not the
  tools. Each action is now pinned to a commit SHA, npm to 12.2.0 and Go to
  1.27.1: the versions the 0.4.0 release ran with, read from its log. Since then
  `setup-node`'s `v7` tag has moved 22 commits. The runner image and Node's
  26.x patch release still float. The cost is that updates no longer arrive on
  their own; a pin moves in a commit of its own, in both files.
- **CI runs with a read-only token.** `ci.yml` declared no `permissions`, so its
  jobs, including those on pull requests, took the repository's default scopes.
  It now declares `contents: read`, as `release.yml` already did; nothing in it
  writes.

### How this was verified

- 187 tests pass on Node 26.13.0: the 176 from 0.4.0, of which three changed —
  the two tightened aliasing tests, and the `tx3` signature-hash test, which
  now asserts its fixture's output versions — plus 11 new for the new guards.
  Typecheck, the coverage thresholds, the both-format entry-point check (95
  symbols each) and the production audit pass, and `npm pack` produces the same
  11 files as 0.4.0.
- **A differential run against the published 0.4.0.** 11,425 cases, each
  through the ESM and CJS builds of 0.4.0 from npm and of this release, with
  the two formats of each version agreeing on every one. 8,250 are valid input
  over base58, hashing, keys, addresses on all four networks, WIF, scripts, HD
  keys, BIP39, transactions, every signature-hash type and signing: all
  identical. The other 3,175 are a malformed-argument battery over 75
  functions and methods, of which 629 differ and every one is described above:
  469 bare errors became typed, 75 answers became typed refusals, 82 refusals
  changed code, and `isValidPrivateKey` and `scriptParses` answer `false` for a
  faked tag. None went the other way. The run caught one regression in this
  release before it shipped — `signP2PKHInputs` turning `""` into a bare
  `TypeError` — which is the `toSign` check under Breaking.
- **Mutation.** Each new guard was deleted in turn and fails at least one
  test; so does each copy in `Writer.finish`, `publicKey()` and
  `privateKeyBytes()` turned into a view, and zeroing the SigHashSingle stub's
  version.
- **The vectors** regenerate byte-identically from dcrd, locally and in CI.
  **Node 24 was not run locally**, only 26, so 24 rests on the CI matrix.

## 0.4.0 — 2026-10-01

The three runtime dependencies move a major version — `@noble/curves`,
`@noble/hashes` and `@scure/bip39` from 1.x to 2.4.0 — and the supported Node
floor moves from 18 to 24. The library's own code changed where the 2.x APIs
required it, and where 2.x would otherwise have thrown untyped errors. Outside a
few BIP39 edge cases, nothing it emits or accepts changed: a differential run of
501,918 cases against the published 0.3.0, through both module formats of each,
found every other output byte-identical and every other accept/reject decision
the same.

Read the breaking section before upgrading: Node 24 is the floor, ill-formed
Unicode in a BIP39 string now throws where 0.3.0 derived a seed from it, a
custom wordlist that repeats a word is now refused, and deriving keys and
signing now read the CSPRNG.

### Breaking

- **Node 24 or newer.** `engines.node` goes from `>=18` to `>=24`, and CI tests
  24 and 26 where it tested 18, 20, 22 and 24. Node 18 and 20 are end-of-life,
  and the new dependencies set a floor of their own: `@noble/curves` and
  `@noble/hashes` 2.x declare `>= 20.19.0`, and vitest 5 runs on `^22.12 || ^24
  || >=26`. Node 22 is still in maintenance until April 2027, but nothing here
  tests it, so `engines` no longer claims it.
- **The CommonJS build loads its dependencies through `require(esm)`.** All
  three 2.x packages are ESM-only — `"type": "module"`, with no `require`
  condition in their `exports` — so `dist/index.cjs` `require`s ES modules,
  which Node 24 does without a flag. The entry-point check CI runs, which loads
  both builds and compares what they export, passes on Node 26 with 95 symbols
  each.
- **A BIP39 string holding an unpaired surrogate is refused, not derived from.**
  A lone UTF-16 surrogate has no UTF-8 encoding. `@scure/bip39` 1.x encoded each
  one as U+FFFD and carried on, so `"\uD800"`, `"\uDBFF"` and `"\uFFFD"` keyed
  the same seed, and a passphrase damaged by a lossy decode or sliced through a
  surrogate pair opened a wallet nobody chose, with nothing raised. 2.x refuses
  such strings, but with a bare `TypeError`, which would break the contract that
  everything thrown here is a `DcrError`. So the check is made here first:
  `mnemonicToSeed` and `mnemonicToMasterKey` throw `invalid-argument` for an
  ill-formed passphrase, and `mnemonicToSeed` throws `invalid-mnemonic` for an
  ill-formed phrase — the code `validateMnemonic` and `mnemonicToEntropy`
  already gave that phrase. **A seed 0.3.0 derived from an ill-formed phrase or
  passphrase is the seed of the same strings after `toWellFormed()`**, which is
  the way back into a wallet created that way; the differential run asserts that
  equality on all 120 `mnemonicToSeed` cases it built with a lone surrogate in
  one or the other. A well-formed surrogate *pair*, such as an emoji, is
  unaffected.
- **A wordlist entry that is not a well-formed string is an argument fault.**
  `assertWordlist` checked for an array of 2048; it now checks every entry, and
  a non-string or an entry holding an unpaired surrogate throws
  `invalid-argument` naming its index, from all five entry points that take a
  wordlist. `@scure` 2.x checks entries too, but it threw a bare `TypeError` out
  of `entropyToMnemonic` and `generateMnemonic`, and inside `mnemonicToEntropy`
  and `validateMnemonic` a wordlist fault came out as `invalid-mnemonic` or
  `false` — blaming the phrase for the caller's configuration. So these calls
  now throw where 0.3.0 variously accepted such a list, threw a bare error or
  `invalid-mnemonic`, or had `validateMnemonic` answer `true` (a lone-surrogate
  entry) or `false` (a non-string one) — the treatment a list of the wrong
  length already had. A non-string entry escaping `entropyToMnemonic` and
  `generateMnemonic` as a bare error predates this upgrade and is fixed with it.
  The entry checks, with the repeated-word check below, cost about 24 µs per
  call on a list that is not frozen, against 76 µs for `@scure`'s own
  `validateMnemonic`. A list that cannot change — frozen, with every entry its
  own data property rather than a getter or a hole — is checked once and its
  verdict remembered; that covers the default and every list `@scure` 2.x ships.
  Frozen alone is not enough, since a getter can answer differently on each read
  and a hole reads through to `Array.prototype`.
- **A custom wordlist that repeats a word is refused.** `assertWordlist` now
  throws `invalid-argument` naming both positions, from all five entry points
  that take a wordlist, where 0.3.0 accepted the list. A repeated entry gives a
  phrase word two readings, and `@scure` checks for it in neither version:
  1.6.0 looked words up through a `Map` built from the list, so the word meant
  its *last* index, and 2.4.0 uses `indexOf`, which finds the *first*. Left to
  `@scure`, a phrase using the repeated word would pass the checksum under one
  version and fail it under the other — in `validateMnemonic`,
  `mnemonicToEntropy` and `mnemonicToMasterKey` — and a differential run with
  such lists passed through found 5,665 divergences, 62 of them cases where both
  versions accepted the phrase and `mnemonicToEntropy` returned different
  entropy: a silent wrong answer rather than a refusal. Refusing the list is the
  one answer that does not depend on which reading the version underneath
  takes. `entropyToMnemonic` and `generateMnemonic` refuse it as well, since a
  phrase made from such a list need not decode back to the entropy it was made
  from. Seeds never depended on the list — PBKDF2 runs over the phrase text —
  so a wallet made from such a phrase is still reached through `mnemonicToSeed`,
  or through `mnemonicToMasterKey` with the list corrected. None of the ten
  wordlists `@scure/bip39` ships repeats a word, including after NFKD, and all
  ten are identical between 1.6.0 and 2.4.0.
- **`englishWordlist` is frozen.** It is `@scure`'s own array, which 2.x freezes
  and 1.6.0 did not, so a write to it now throws in strict-mode code and is
  ignored elsewhere. `Wordlist` is `readonly string[]`, so only code that casts
  the type away could write to it — and in 0.3.0 such a write changed the
  default list every BIP39 entry point here checks against.
- **Deriving keys and signing now read the CSPRNG.** `@noble/curves` 2.x blinds
  every multiplication of the curve's base point, and every signature's nonce
  inversion, with fresh bytes from `crypto.getRandomValues`, and probes it on
  import; 1.x drew none. Outputs do not change — nonces are still RFC 6979,
  and signatures are byte-identical — but three things do. With no CSPRNG at
  import, `@noble` silently takes its unblinded constant-time path instead. If
  the CSPRNG throws after import, `publicKeyFromPrivate`, `signHash`, the
  signing helpers built on it, and every `ExtendedKey` operation that
  multiplies (`fromSeed`, parsing a private key, `derive`) throw `@noble`'s own
  untyped error rather than a `DcrError`; 0.3.0 kept working. And code that
  stubs `crypto.getRandomValues` with a fixed sequence, to make
  `generateMnemonic` reproducible, gets a different phrase when a key was
  derived or anything signed before it, because those calls used up part of the
  sequence; under 0.3.0 the phrase was the same either way.
  [SECURITY.md](SECURITY.md) describes this under Randomness.
- **`Object.hasOwn` must exist at load.** `@noble/curves` 2.x calls it while
  constructing secp256k1, on import; 0.3.0 loaded without it. It is ES2022 —
  Chrome and Edge 93, Firefox 92, Safari 15.4 — and a bundler's syntax target
  does not polyfill a missing built-in, so on an older browser the import now
  throws unless the page supplies it.
- **Errors that were already untyped changed class and wording.** A few inputs
  reach `@noble` or `@scure` unchecked and are refused there, in 0.3.0 and now
  alike, so they escape the `DcrError` contract in both; the upgrade turns their
  `Error` into a `TypeError` with different text. The differential run found 50:
  a non-boolean `compressed` flag on `publicKeyFromPrivate`, `signatureScript`,
  `signP2PKHInput` and `signP2PKHInputs`; non-`Uint8Array` entropy to
  `entropyToMnemonic`; and an object faking the `Uint8Array` tag, passed as the
  seed to `ExtendedKey.fromSeed` or as the hash to `signHash`. Nothing accepted
  became refused, or the reverse. These gaps are not closed here.

### Changed

- **`@noble/curves`, `@noble/hashes` and `@scure/bip39` move to 2.4.0.** From
  1.9.7, 1.8.0 and 1.6.0, each at `^2.4.0`. `@scure/base` leaves the tree, since
  `@scure/bip39` inlined it in 2.3.0, so a consumer installs three packages, one
  copy of each. Both `@noble/curves` and `@scure/bip39` pin `@noble/hashes` at
  exactly 2.4.0, though, so a later 2.4.x of `@noble/hashes` published before
  they move would add a second copy to a fresh install. Most of the source
  change is mechanical: 2.x exports only `.js` subpaths
  (`@noble/hashes/ripemd160` is now `legacy.js`, `hmac` and `sha512` are
  `hmac.js` and `sha2.js`), `ProjectivePoint` and `ExtendedPoint` became
  `Point`, bytes are decoded with `fromBytes` because `fromHex` now takes only
  hex strings, `Signature.fromDER`, `toDERRawBytes` and `toCompactRawBytes`
  became `fromBytes(…, "der")`, `toBytes("der")` and `toBytes("compact")`, and
  the curve orders come from `Point.Fn.ORDER` and `Point.CURVE().n`. A
  non-English wordlist imported from `@scure/bip39` 2.x needs the `.js` path as
  well: `@scure/bip39/wordlists/spanish.js`.
- **`@noble` 2.x signs the wrong message unless told not to.** `sign` and
  `verify` now run SHA-256 over the message by default, and `sign` returns the
  64-byte compact form. Left at the defaults, `signHash` would produce a
  well-formed signature over `sha256(sighash)`, which dcrd rejects, and
  `verifyHash` would answer `false` for every valid signature. `signHash` passes
  `prehash: false` and `format: "der"` and `verifyHash` passes `prehash: false`,
  and each option is pinned by the suite: deleting `prehash: false` from signing
  fails 9 tests, `format: "der"` 11, and `prehash: false` from verification 7.
  Ed25519 decoding keeps its ZIP-215 flag, whose removal fails 2.
- **`isValidPublicKey`'s byte check is now redundant, and stays.** `@noble` 2.x
  refuses a hex-string key itself, so deleting the check leaves the suite green;
  it is kept, and commented as a backstop against that changing, alongside
  `verifyHash`'s canonical-DER re-encode. `verifyHash`'s own byte check on the
  key still decides: 2.x refuses the string inside the `try`, where it would
  become a quiet `false` rather than `invalid-argument`, and deleting the check
  fails a test. `ExtendedKey.fromSeed`'s string-seed guard still decides too,
  now against a bare `TypeError` where 1.x UTF-8-encoded the string.
- **TypeScript 6.0.3, not 7.** vitest and `@vitest/coverage-v8` go from 3.2.7 to
  5.0.3, `@types/node` from 22 to 24 to match the floor, and `tsup` to `^8.5.1`,
  the version already installed and still the latest. TypeScript moves from
  5.9.3 to 6.0.3 and stops there: 7.0 ships no JavaScript compiler API, tsup
  8.5.1's declaration build calls it through `rollup-plugin-dts`, and with 7.0.2
  installed `npm run build` fails with `Cannot read properties of undefined
  (reading 'useCaseSensitiveFileNames')` and writes no complete `dist`. 6.0.3 is
  the newest TypeScript that has the API; the source does typecheck cleanly
  under 7.0.2. TypeScript 6 needed two configuration changes. `tsconfig.json`
  names `"types": ["node"]`, because 6 defaults `types` to `[]` and the Node
  globals and `node:*` modules otherwise fail to resolve (21 errors). And tsup's
  declaration build sets `ignoreDeprecations: "6.0"`, because tsup always
  injects `baseUrl: "."`, which TypeScript 6 fails as deprecated (TS5101); the
  setting lives in `tsup.config.ts` so that `npm run typecheck` still reports
  deprecations in the project's own configuration.
- **The vite override is gone.** It pinned vite to 6.x because vite 7 needs Node
  20.19, which would have dropped the Node 18 that `engines` promised. With the
  floor at 24 it has no reason to exist, and vite now resolves to 8.3.1 through
  vitest 5. One low-severity, dev-only advisory remains: esbuild 0.27.7
  (GHSA-g7r4-m6w7-qqqr, its Windows dev server), which tsup 8.5.1 pins at
  `^0.27.0`, so fixing it would take a new override. The production audit that
  gates CI and releases is clean.
- **Coverage figures moved; the thresholds did not.** Under vitest 5 the suite
  reports 97.78% statements, 95.76% branches, 99.39% functions and 99.57% lines,
  against 99.26%, 96.02%, 100% and 99.26% under vitest 3.2.7, with thresholds
  still at 95/88/95/95. The difference is the AST-aware remapping vitest uses
  from 4 on, counting differently rather than coverage being lost: vitest 3 with
  `experimentalAstAwareRemapping` reproduces the new counts. The one uncovered
  function, an error formatter in `hd.ts` for an unknown version, was not
  executed under 3.2.7 either.
- **Slower key derivation and signing, faster verification, larger bundles.**
  Measured on the underlying `@noble` calls on one machine: `getPublicKey` is
  1.58x slower, the BIP32 public tweak 1.54x and DER signing 1.22x, while
  verification is 1.24x faster. Minified bundles of this library come out 5–14
  KB larger, depending on what is imported. End to end, signing P2PKH inputs is
  about 1.3x slower one at a time and 1.4x through `signP2PKHInputs`, whose
  cached prefix leaves the curve work a larger share of the total.
- **The README's batching figures are corrected.** The 12–26x on the hashing
  and 1.7x end to end at 250 inputs came from comparing `signP2PKHInputs`
  against per-input signing on the commit before it, which also predates
  BLAKE-256 being made 2.4x faster, so they folded that speedup into the
  batching win. Comparing both on one build, the README now gives 4–18x on the
  hashing for 50–1000 inputs and 1.15x end to end at 250 (1.5x at 1000), for a
  transaction with two outputs, from two independent benchmarks. 0.3.0 measures
  much the same: the hashing is unchanged, and its end-to-end figure was 1.22x
  at 250.
- **The single-version CI jobs run on Node 26.** The coverage and package jobs
  and the release workflow move from 22 to 26, alongside the test matrix
  described under Breaking. Separately, the workflow actions moved from majors
  that declared the Node 20 runtime to `checkout`, `setup-node` and `setup-go`
  v7.
- **vectorgen's dcrd modules are current, and the vectors did not move.**
  `dcrd/wire` goes from v1.7.1 to v1.7.5 and `dcrec/secp256k1/v4` from v4.4.0 to
  v4.4.1, with the indirect `golang.org/x/crypto` v0.33.0 to v0.57.0, `x/sys`
  v0.30.0 to v0.48.0, `klauspost/cpuid/v2` v2.0.9 to v2.4.0 and
  `lukechampine.com/blake3` v1.3.0 to v1.4.1; every other dcrd module was
  already at its latest. The regenerated `test/fixtures/dcrd-vectors.json` is
  byte-identical to the committed one, over two runs and from a built binary
  confirmed to link the new versions. The `go` directive moves from 1.23 to
  1.26.0 because `x/crypto` v0.57.0 and `x/sys` v0.48.0 declare it, so building
  vectorgen now takes Go 1.26; CI's `go-version: stable` already satisfies it.
  `github.com/agl/ed25519` cannot move: its newest commit deletes the code, and
  dcrd's `edwards/v2` still imports it.

### How this was verified

- 176 tests pass on Node 26.10.0: the 172 from 0.3.0, with every assertion and
  expected value unchanged and only import paths, `@noble` API spellings and
  comments edited, except that the message-hygiene test gained a case for the
  repeated-word message; plus one test each for the surrogate, wordlist-entry
  and repeated-word guards, and one for public derivation when the CSPRNG fails
  after import. Typecheck, the coverage thresholds, the both-format entry-point
  check, `npm pack --dry-run` (the same 11 files) and the production audit pass.
- **A differential run against the published 0.3.0.** 501,918 cases over 13
  areas — addresses, hashing and base58, BIP39 and BIP39 seeds, the byte reader
  and writer, HD keys, keys, scripts, signature hashes, signing, transactions,
  WIF, and a malformed-argument battery over 88 entry points — each through the
  0.3.0 ESM and CJS builds and the new ESM and CJS builds, on two Node 26 builds
  with identical results. Exports are identical: 95 names, with the same types
  and shapes. Output is byte-identical everywhere but the 9,639 cases the new
  surrogate, wordlist-entry and repeated-word guards refuse, and in each of
  those the new build throws exactly the documented `DcrError` code.
  Every dcrd, BIP39 and Node-PBKDF2 anchor passes in both builds, every accepted
  seed was checked against Node's native PBKDF2, and ESM and CJS agree on a
  further 50,217 cases.
- **Mutation.** Each new guard and each load-bearing `@noble` option was deleted
  in a scratch copy and fails at least one test; `isValidPublicKey`'s byte check
  survives, as described above.
- **Node 24 was not run locally**, only 26, so 24 rests on the CI matrix.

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
