/**
 * BIP39 mnemonics.
 *
 * A thin, Decred-flavoured wrapper over the audited `@scure/bip39`. The mnemonic
 * standard is not Decred-specific; the Decred part is expanding the resulting
 * seed into a {@link ExtendedKey} with the right network version bytes.
 *
 * Every function takes an optional `wordlist` and defaults to English. BIP39
 * defines eight more, and a phrase in one of them is just as valid — the seed
 * derivation itself does not depend on the wordlist at all, only the checksum
 * check does. Import the list you need from
 * `@scure/bip39/wordlists/<language>.js` (2.x exports only the `.js` paths).
 */
import { err } from "./errors.js";
import { isBytes, shown, typeName } from "./bytes.js";
import {
  entropyToMnemonic as scureEntropyToMnemonic,
  generateMnemonic as scureGenerateMnemonic,
  mnemonicToEntropy as scureMnemonicToEntropy,
  mnemonicToSeedSync,
  validateMnemonic as scureValidateMnemonic,
} from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english.js";
import { assertExtendedKeyNetwork, ExtendedKey } from "./hd.js";
import type { Network } from "./networks.js";

/** A BIP39 wordlist: 2048 distinct words. Defaults to English throughout this module. */
export type Wordlist = readonly string[];

/** The English BIP39 wordlist, used wherever `wordlist` is omitted. */
export const englishWordlist: Wordlist = english;

/** The five word counts BIP39 defines. Anything else is not a mnemonic. */
const MNEMONIC_WORD_COUNTS: readonly number[] = [12, 15, 18, 21, 24];

/**
 * Matches a string holding an unpaired UTF-16 surrogate, which has no UTF-8
 * encoding. In a `u`-mode pattern a well-formed pair is one supplementary code
 * point, so only an unpaired half falls in the `Surrogate` category — the same
 * answer as `String.prototype.isWellFormed`, which the ES2022 lib does not type.
 *
 * `@scure/bip39` 1.x encoded each unpaired surrogate as U+FFFD, so `"\uD800"`,
 * `"\uDBFF"` and `"\uFFFD"` all keyed the same seed. 2.x refuses such a string
 * in the mnemonic, the passphrase and every wordlist entry, but as a bare
 * `TypeError`, which would escape the contract that everything thrown here is a
 * `DcrError`. A seed 0.3.0 or earlier derived from an ill-formed passphrase is
 * the seed of `passphrase.toWellFormed()`.
 */
const UNPAIRED_SURROGATE = /\p{Surrogate}/u;

/**
 * Throw unless `mnemonic` is a string.
 *
 * Separated from the phrase checks because it is a different fault with a
 * different remedy: `@scure` reports it as the same untyped throw as a bad
 * checksum, and folding the two together told a caller who passed a number that
 * their checksum was wrong.
 */
function assertMnemonicString(mnemonic: string, who: string): void {
  if (typeof mnemonic !== "string") {
    throw err("invalid-argument", who, `mnemonic must be a string, got ${typeof mnemonic}`);
  }
}

/**
 * Throw unless `passphrase` is a well-formed string.
 *
 * The BIP39 salt is a concatenation, so under `@scure` 1.x every non-string
 * reached the KDF as its `String(v)` form instead of failing. See
 * {@link mnemonicToSeed}, and {@link UNPAIRED_SURROGATE} for the second check.
 */
function assertPassphrase(passphrase: string, who: string): void {
  if (typeof passphrase !== "string") {
    throw err("invalid-argument", who, `passphrase must be a string, got ${typeName(passphrase)}`);
  }
  if (UNPAIRED_SURROGATE.test(passphrase)) {
    throw err(
      "invalid-argument",
      who,
      "passphrase holds an unpaired UTF-16 surrogate, which has no UTF-8 encoding",
    );
  }
}

/**
 * Wordlists {@link assertWordlist} has already passed and that cannot change
 * since. Frozen is not enough on its own: an entry can be an accessor whose
 * getter answers differently on each read, and a hole reads through to
 * `Array.prototype`, which stays writable. So a list is remembered only when it
 * is frozen and every entry is its own data property — then neither its entries
 * nor its length can change, and neither can its verdict. Every list
 * `@scure/bip39` 2.x ships qualifies, the default English one included, so the
 * per-entry checks run once per such list rather than once per call. Any other
 * list is checked on every call, since it can change between them.
 */
const CHECKED_WORDLISTS = new WeakSet<Wordlist>();

/**
 * Throw unless `wordlist` holds the 2048 distinct words BIP39 requires.
 *
 * `Wordlist` is `readonly string[]`, so a list of the wrong size type-checks
 * fine — and this module invites callers to bring their own. `@scure` rejects it
 * with an untyped error, which would escape the typed-error contract.
 */
function assertWordlist(wordlist: Wordlist, who: string): void {
  // Shape before length, for the reason every other entry in this library now
  // checks it: `wordlist.length` on a `null` is a bare TypeError, which escapes
  // the contract that everything thrown here is a `DcrError`. `null` is what a
  // caller writing `chosen ?? null`, or reading a list out of a config, arrives
  // with — and 0.2.x answered `false` for it rather than throwing at all.
  if (!Array.isArray(wordlist)) {
    throw err("invalid-argument", who, `wordlist must be an array of 2048 words, got ${typeName(wordlist)}`);
  }
  if (wordlist.length !== 2048) {
    throw err("invalid-argument", who, `wordlist must hold 2048 words, got ${wordlist.length}`);
  }
  if (CHECKED_WORDLISTS.has(wordlist)) return;
  // Every entry, because `@scure` 2.x checks every entry too, but as a bare
  // `TypeError` out of `entropyToMnemonic` and `generateMnemonic` — and caught
  // inside `validateMnemonic` and `mnemonicToEntropy`, where a wordlist fault
  // came out as `false` and `invalid-mnemonic`, blaming the phrase. A non-string
  // entry escaped from the first two as a bare error under 1.x as well.
  //
  // A repeated entry is checked for because `@scure` checks for it in neither
  // version, and it gives a phrase word two readings: 1.x decoded through a
  // `Map` built from the list, so the word meant its *last* index, and 2.x
  // decodes with `indexOf`, its *first*. Both accepted the list, so the same
  // phrase and list gave different entropy across the upgrade, or passed the
  // checksum under one and failed it under the other, with nothing raised.
  // Refusing the list is the one answer that does not depend on which reading
  // the version underneath happens to take.
  const seen = new Set<string>();
  let fixed = Object.isFrozen(wordlist);
  for (let i = 0; i < wordlist.length; i++) {
    if (fixed) {
      const slot = Object.getOwnPropertyDescriptor(wordlist, i);
      if (slot === undefined || !("value" in slot)) fixed = false;
    }
    const word: unknown = wordlist[i];
    if (typeof word !== "string") {
      throw err("invalid-argument", who, `wordlist entry ${i} must be a string, got ${typeName(word)}`);
    }
    if (UNPAIRED_SURROGATE.test(word)) {
      throw err(
        "invalid-argument",
        who,
        `wordlist entry ${i} holds an unpaired UTF-16 surrogate, which has no UTF-8 encoding`,
      );
    }
    if (seen.has(word)) {
      throw err(
        "invalid-argument",
        who,
        `wordlist entries ${wordlist.indexOf(word)} and ${i} are both ${shown(word)}`,
      );
    }
    seen.add(word);
  }
  if (fixed) CHECKED_WORDLISTS.add(wordlist);
}

/** Generate a new mnemonic. `strength` is entropy bits (128–256, default 128). */
export function generateMnemonic(strength = 128, wordlist: Wordlist = english): string {
  // `@scure` also rejects everything outside this set, but two layers down, as an
  // untyped error about a byte length the caller never named.
  if (!Number.isInteger(strength) || strength < 128 || strength > 256 || strength % 32 !== 0) {
    throw err(
      Number.isInteger(strength) ? "out-of-range" : "not-an-integer",
      "generateMnemonic",
      `strength must be 128, 160, 192, 224 or 256 bits, got ${shown(strength)}`,
    );
  }
  assertWordlist(wordlist, "generateMnemonic");
  return scureGenerateMnemonic(wordlist as string[], strength);
}

/**
 * Validate a mnemonic's checksum and wordlist membership.
 *
 * Answers `false` for a non-string rather than throwing, which is what a
 * predicate is for and what {@link mnemonicToMasterKey} already relies on. The
 * check is written out here so that answer is a decision rather than an
 * accident: `@scure` reaches the same `false` by catching its own `TypeError`
 * out of `nfkd`, which would stop being true if it ever reordered those checks.
 *
 * The wordlist is the exception, and throws as it does at every other entry in
 * this module. It is the caller's configuration rather than the subject being
 * predicated, so answering `false` for a malformed one would report a bad phrase
 * for what is a bad argument — the confusion `assertMnemonicString` exists to
 * avoid on the other parameter.
 */
export function validateMnemonic(mnemonic: string, wordlist: Wordlist = english): boolean {
  assertWordlist(wordlist, "validateMnemonic");
  if (typeof mnemonic !== "string") return false;
  return scureValidateMnemonic(mnemonic, wordlist as string[]);
}

/** Recover the raw entropy behind a mnemonic. */
export function mnemonicToEntropy(mnemonic: string, wordlist: Wordlist = english): Uint8Array {
  assertMnemonicString(mnemonic, "mnemonicToEntropy");
  assertWordlist(wordlist, "mnemonicToEntropy");
  // Every remaining failure — word count, unknown word, checksum — is one code to
  // the caller, so catching is enough and costs nothing; pre-validating would
  // decode twice. `@scure`'s own message is worth discarding: for an unknown word
  // 1.x inlined the whole 2048-word list, and 2.x echoes the caller's word as-is.
  try {
    return scureMnemonicToEntropy(mnemonic, wordlist as string[]);
  } catch {
    throw err(
      "invalid-mnemonic",
      "mnemonicToEntropy",
      "bad checksum, wrong word count, or a word not in the wordlist — pass the " +
        "matching wordlist for a non-English phrase",
    );
  }
}

/** Encode entropy (16–32 bytes, multiple of 4) as a mnemonic. */
export function entropyToMnemonic(entropy: Uint8Array, wordlist: Wordlist = english): string {
  // Proven before its length is read: a 16- or 32-character hex string clears
  // the window below and reached `@scure`, which refused it with a bare
  // TypeError, and `undefined` failed on `.length` itself.
  if (!isBytes(entropy)) {
    throw err("invalid-argument", "entropyToMnemonic", `entropy must be a Uint8Array, got ${typeName(entropy)}`);
  }
  if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4 !== 0) {
    throw err(
      "bad-length",
      "entropyToMnemonic",
      `entropy must be 16–32 bytes and a multiple of 4, got ${entropy.length}`,
    );
  }
  assertWordlist(wordlist, "entropyToMnemonic");
  return scureEntropyToMnemonic(entropy, wordlist as string[]);
}

/**
 * Expand a mnemonic (with optional passphrase) into the 64-byte BIP39 seed.
 *
 * Checksum-unchecked, by design: derivation does not consult a wordlist, so any
 * phrase of a legal length expands whether or not its words are in a list and
 * whether or not its checksum holds. Use {@link mnemonicToMasterKey} to get the
 * checksum verified first. The word count *is* enforced: BIP39 is defined only
 * for 12, 15, 18, 21 or 24 words.
 *
 * Every mnemonic failure is checked here rather than caught from `@scure`, and
 * the three checks are exhaustive for that argument: `mnemonicToSeedSync`
 * reaches it only through `nfkd`, which rejects a non-string and (from 2.x) an
 * unpaired surrogate, and `normalize`, which rejects a word count outside the
 * five. Its PBKDF2 parameters are constants, so nothing else in it can throw.
 * Catching instead would report `invalid-mnemonic` for a future `@scure` failure
 * that has nothing to do with the mnemonic, which is the one direction that
 * wastes the most debugging time.
 *
 * The passphrase is checked here because `@scure` 1.x never rejected it. Its
 * salt is `"mnemonic" + passphrase`, a concatenation that stringified whatever it
 * was given, so `null` silently meant the passphrase `"null"` — and through
 * {@link mnemonicToMasterKey}, a different wallet with nothing raised.
 * `passphrase ?? null` is ordinary JavaScript, and a database column that is
 * NULL for "no passphrase" is the ordinary way to arrive at it. Only literal
 * `undefined` reaches the default. 2.x rejects a non-string and an unpaired
 * surrogate itself, but as a bare `TypeError`, so the check still decides.
 */
export function mnemonicToSeed(mnemonic: string, passphrase = ""): Uint8Array {
  assertMnemonicString(mnemonic, "mnemonicToSeed");
  assertPassphrase(passphrase, "mnemonicToSeed");
  // `invalid-mnemonic`, the code the checksummed paths already give this phrase:
  // `validateMnemonic` answers `false` for it and `mnemonicToEntropy` catches it.
  if (UNPAIRED_SURROGATE.test(mnemonic)) {
    throw err(
      "invalid-mnemonic",
      "mnemonicToSeed",
      "mnemonic holds an unpaired UTF-16 surrogate, which has no UTF-8 encoding",
    );
  }
  // NFKD before counting, and split on a single space, because that is what
  // `@scure` does: normalization can *create* a word boundary, since it maps a
  // no-break space to a plain one.
  const words = mnemonic.normalize("NFKD").split(" ").length;
  if (!MNEMONIC_WORD_COUNTS.includes(words)) {
    throw err(
      "invalid-mnemonic",
      "mnemonicToSeed",
      `a mnemonic is 12, 15, 18, 21 or 24 words, got ${words}`,
    );
  }
  return mnemonicToSeedSync(mnemonic, passphrase);
}

/**
 * Expand a mnemonic straight into a Decred master {@link ExtendedKey}.
 *
 * The mnemonic's checksum is verified first, against `wordlist` (English by
 * default). Because seed derivation consults no wordlist, a typo'd or
 * mis-transcribed phrase of the right length would otherwise expand happily into
 * a different, valid-looking wallet — one of the classic ways to lose funds while
 * every operation appears to succeed.
 *
 * Pass the matching `wordlist` for a non-English phrase; validating a Spanish
 * mnemonic against the English list would reject a perfectly good one. Use
 * {@link mnemonicToSeed} directly if you specifically want the unchecked
 * primitive.
 */
export function mnemonicToMasterKey(
  mnemonic: string,
  network: Network,
  passphrase = "",
  wordlist: Wordlist = english,
): ExtendedKey {
  // `validateMnemonic` answers `false` for a non-string rather than throwing, so
  // without this the message below would blame the checksum for a type error.
  assertMnemonicString(mnemonic, "mnemonicToMasterKey");
  assertPassphrase(passphrase, "mnemonicToMasterKey");
  assertWordlist(wordlist, "mnemonicToMasterKey");
  // Call `@scure` directly now that `mnemonic` and `wordlist` are proven, so a
  // non-frozen custom wordlist is not scanned a second time via `validateMnemonic`.
  if (!scureValidateMnemonic(mnemonic, wordlist as string[])) {
    throw err(
      "invalid-mnemonic",
      "mnemonicToMasterKey",
      "bad checksum, or a word not in the wordlist — pass the matching wordlist " +
        "for a non-English phrase",
    );
  }
  // Prove `network` before running 2,048 PBKDF2-HMAC-SHA512 iterations in
  // `mnemonicToSeed`, while keeping `invalid-mnemonic` precedence unchanged.
  assertExtendedKeyNetwork(network, "ExtendedKey.fromSeed");
  return ExtendedKey.fromSeed(mnemonicToSeed(mnemonic, passphrase), network);
}
