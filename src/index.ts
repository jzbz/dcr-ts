/**
 * dcr-ts — Decred (DCR) primitives for TypeScript.
 *
 * BLAKE-256, addresses, WIF, BIP32 HD keys, BIP39 mnemonics, the transaction
 * wire format, the Decred signature hash, and low-S ECDSA signing — byte-exact
 * with dcrd. Consensus-critical byte formats are implemented here; elliptic-curve
 * math and standard KDFs come from audited `@noble`/`@scure` packages.
 */

// Errors
export {
  DcrError,
  type DcrErrorCode,
  isDcrError,
  hasErrorCode,
} from "./errors.js";

// Hashing
export {
  blake256,
  Blake256,
  hash256,
  hash160,
} from "./hash.js";
export {
  BLAKE256_BLOCK_LENGTH,
  BLAKE256_DIGEST_LENGTH,
} from "./blake256.js";

// Encoding
export {
  base58Encode,
  base58Decode,
  checkEncode,
  checkDecode,
  maxBase58Length,
} from "./base58.js";
export { copyOf, Reader, Writer } from "./bytes.js";

// Networks
export {
  mainnet,
  testnet3,
  simnet,
  regnet,
  networks,
  type Network,
  type NetworkName,
} from "./networks.js";

// Keys
export {
  assertCompressedPubKey,
  assertPrivateKey,
  assertPubKey,
  isValidEd25519PublicKey,
  CURVE_ORDER,
  isValidPrivateKey,
  isValidPublicKey,
  publicKeyFromPrivate,
} from "./keys.js";

// Addresses
export {
  type AddressKind,
  type HashAddressKind,
  type PubKeyAddressKind,
  type DecodedAddress,
  pubKeyHashAddress,
  pubKeyHashEd25519Address,
  pubKeyHashSchnorrAddress,
  scriptHashAddress,
  pubKeyAddress,
  pubKeyEd25519Address,
  pubKeySchnorrAddress,
  addressFromPubKey,
  addressFromScript,
  addressFromPkScript,
  decodeAddress,
  isValidAddress,
  addressToScript,
  MAX_ADDRESS_LENGTH,
} from "./address.js";

// WIF
export {
  SignatureType,
  type DecodedWif,
  encodeWif,
  decodeWif,
  MAX_WIF_LENGTH,
} from "./wif.js";

// Scripts
export {
  OP,
  MAX_SCRIPT_ELEMENT_SIZE,
  MAX_DATA_CARRIER_SIZE,
  pushData,
  payToPubKeyHashScript,
  payToPubKeyHashAltScript,
  payToScriptHashScript,
  payToPubKeyScript,
  payToPubKeyAltScript,
  nullDataScript,
  isPayToPubKeyHash,
  isPayToScriptHash,
  isNullDataScript,
  extractHash160,
  extractNullData,
  classifyScript,
  scriptParses,
  type ScriptKind,
} from "./script.js";

// HD keys
export {
  ExtendedKey,
  HARDENED_OFFSET,
  MAX_EXTENDED_KEY_LENGTH,
  hardened,
} from "./hd.js";

// Mnemonics
export {
  generateMnemonic,
  validateMnemonic,
  mnemonicToEntropy,
  entropyToMnemonic,
  mnemonicToSeed,
  mnemonicToMasterKey,
  englishWordlist,
  type Wordlist,
} from "./bip39.js";

// Transactions
export {
  Transaction,
  TxSerializeType,
  TxTree,
  DEFAULT_TX_VERSION,
  MAX_SEQUENCE,
  NULL_VALUE_IN,
  NULL_BLOCK_HEIGHT,
  NULL_BLOCK_INDEX,
  outPointFromTxid,
  type OutPoint,
  type TxInput,
  type TxOutput,
} from "./tx.js";

// Signature hash + signing
export {
  calcSignatureHash,
  sigHashPrefixAll,
  SigHashType,
  isSignableSigHashType,
  assertSignableSigHashType,
} from "./sighash.js";
export {
  signHash,
  verifyHash,
  compactSignatureToDer,
  rawTxInSignature,
  signatureScript,
  signatureScriptFromCompact,
  signP2PKHInput,
  signP2PKHInputs,
  type P2PKHInputToSign,
} from "./sign.js";

// Amounts
export {
  ATOMS_PER_COIN,
  COIN_DECIMALS,
  dcrToAtoms,
  atomsToDcr,
} from "./amount.js";
