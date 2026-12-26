/**
 * DCR amounts.
 *
 * Amounts are integer numbers of **atoms** (the smallest unit); 1 DCR =
 * 100,000,000 atoms. Values are `bigint` to avoid the precision loss that
 * floating point would introduce around 21 million coins.
 */
import { err } from "./errors.js";
import { shown, typeName } from "./bytes.js";

/** Atoms in one DCR. */
export const ATOMS_PER_COIN = 100_000_000n;

/** Decimal places in a DCR amount. */
export const COIN_DECIMALS = 8;

/**
 * Maximum trimmed length accepted by {@link dcrToAtoms}.
 *
 * A 64-character ceiling is far past any representable 64-bit atom amount
 * (`2^63 - 1` atoms is 11 integer digits plus 8 fractional digits) while
 * bounding untrusted input before the regex and `BigInt` decimal parse.
 */
const MAX_AMOUNT_LENGTH = 64;

/**
 * Parse a decimal DCR string (e.g. "1.5", "-0.00000001") into atoms.
 * Accepts up to 8 fractional digits and at most 64 characters after trimming;
 * more is an error.
 */
export function dcrToAtoms(dcr: string): bigint {
  // Proven before `.trim()` is reached, so a non-string reports the amount code
  // the caller can branch on rather than a bare TypeError from the engine.
  if (typeof dcr !== "string") {
    throw err("invalid-amount", "dcrToAtoms", `amount must be a string, got ${typeName(dcr)}`);
  }
  const s = dcr.trim();
  if (s.length > MAX_AMOUNT_LENGTH) {
    throw err(
      "invalid-amount",
      "dcrToAtoms",
      `${s.length} characters exceeds the ${MAX_AMOUNT_LENGTH}-character maximum`,
    );
  }
  if (!/^-?\d+(\.\d+)?$/.test(s)) throw err("invalid-amount", "dcrToAtoms", `cannot parse ${shown(dcr)}`);
  const negative = s.startsWith("-");
  const body = negative ? s.slice(1) : s;
  const [intPart = "0", fracPart = ""] = body.split(".");
  if (fracPart.length > COIN_DECIMALS) {
    throw err("invalid-amount", "dcrToAtoms", `more than ${COIN_DECIMALS} decimal places`);
  }
  const frac = (fracPart + "00000000").slice(0, COIN_DECIMALS);
  const atoms = BigInt(intPart) * ATOMS_PER_COIN + BigInt(frac);
  return negative ? -atoms : atoms;
}

/**
 * Format atoms as a fixed 8-decimal DCR string (e.g. 150000000n → "1.50000000").
 */
export function atomsToDcr(atoms: bigint): string {
  // A relational comparison against a BigInt coerces its other operand instead of
  // rejecting it, so without this a string or a boolean formats as some unrelated
  // amount and a plain number throws a bare TypeError out of the division below.
  if (typeof atoms !== "bigint") {
    throw err("invalid-amount", "atomsToDcr", `atoms must be a bigint, got ${typeName(atoms)}`);
  }
  const negative = atoms < 0n;
  const a = negative ? -atoms : atoms;
  const intPart = a / ATOMS_PER_COIN;
  const frac = (a % ATOMS_PER_COIN).toString().padStart(COIN_DECIMALS, "0");
  return `${negative ? "-" : ""}${intPart.toString()}.${frac}`;
}
