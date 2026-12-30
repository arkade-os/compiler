import type { StateField, Value } from "./schema.js";

export const scalarTypes = new Set(["int", "bool", "bytes", "bytes20", "bytes32", "pubkey"]);
export const typePattern = /^([A-Za-z][A-Za-z0-9_]*)((?:\[[1-9][0-9]*\])*)(?![\s\S])/;
const hex = /^(?:[A-Fa-f0-9]{2})*(?![\s\S])/;
export const maxInt = 9_223_372_036_854_775_807n;
const fieldPrime = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const maxStackItems = 1_000;

export function isXOnlyPublicKey(value: string): boolean {
  if (value.length !== 64 || !hex.test(value)) return false;

  const x = BigInt(`0x${value}`);
  if (x >= fieldPrime) return false;

  // Lift the x coordinate to y by taking a square root in the secp256k1 field.
  const square = (x ** 3n + 7n) % fieldPrime;
  let base = square;
  let root = 1n;
  for (let exponent = (fieldPrime + 1n) / 4n; exponent > 0n; exponent >>= 1n) {
    if (exponent & 1n) root = (root * base) % fieldPrime;
    base = (base * base) % fieldPrime;
  }
  return (root * root) % fieldPrime === square;
}

export function isType(
  type: string,
  structs: ReadonlyMap<string, readonly StateField[]>,
  allowSignature = false,
): boolean {
  if (type === "signature") return allowSignature;
  return typeWidth(type, structs, new Set()) <= maxStackItems;
}

function typeWidth(type: string, structs: ReadonlyMap<string, readonly StateField[]>, visiting: Set<string>): number {
  const match = typePattern.exec(type);
  if (!match) return Infinity;
  const [, name, dimensions] = match;
  let count = 1;
  for (const [, dimension] of dimensions.matchAll(/\[([0-9]+)\]/g)) {
    count *= Number(dimension);
    if (count > maxStackItems) return Infinity;
  }
  if (scalarTypes.has(name)) return count;
  const fields = structs.get(name);
  if (!fields || visiting.has(name)) return Infinity;
  visiting.add(name);
  let width = 0;
  for (const field of fields) {
    width += count * typeWidth(field.type, structs, visiting);
    if (width > maxStackItems) break;
  }
  visiting.delete(name);
  return width;
}

export function renderValue(
  value: Value,
  type: string,
  state: readonly StateField[],
  structs: ReadonlyMap<string, readonly StateField[]>,
): string {
  if (value.kind === "state") {
    const field = state.find((candidate) => candidate.name === value.field);
    if (!field) throw new Error(`Missing committed state field '${value.field}'`);
    if (field.type !== type) {
      throw new Error(`State field '${value.field}' has type '${field.type}', expected '${type}'`);
    }
    return field.name;
  }

  if (type.includes("[") || structs.has(type)) {
    throw new Error(`Constructor arguments of type '${type}' must reference a committed state field`);
  }

  const literal = value.value;
  if (type === "bool" && typeof literal === "boolean") return String(literal);
  if (type === "int" && typeof literal === "string" && /^(?:0|[1-9][0-9]{0,18})(?![\s\S])/.test(literal)) {
    if (BigInt(literal) <= maxInt) return literal;
  }
  if (type === "pubkey" && typeof literal === "string" && isXOnlyPublicKey(literal)) {
    return `0x${literal.toLowerCase()}`;
  }
  if (typeof literal === "string" && hex.test(literal)) {
    if (type === "bytes" || (type === "bytes20" && literal.length === 40) ||
        (type === "bytes32" && literal.length === 64)) {
      return literal.length > 0 ? `0x${literal.toLowerCase()}` : '""';
    }
  }

  throw new Error(`Invalid constructor literal for '${type}'`);
}
