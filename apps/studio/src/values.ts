import type { Parameter } from "@arkade-os/compiler";
import { maxInt, renderValue } from "@arkade-os/compiler-ir";
import { assetRef, type Value } from "./engine/instantiate.ts";

type Structs = ReadonlyMap<string, readonly Parameter[]>;
const noStructs: Structs = new Map();

export const isCompound = (type: string, structs: Structs) => type.includes("[") || structs.has(type);

function typed(raw: unknown, type: string, structs: Structs): Value {
  const array = /^([^\[]+)\[([1-9]\d*)\](.*)$/.exec(type);
  if (array) {
    const [, element, length, dimensions] = array;
    if (!Array.isArray(raw) || raw.length !== Number(length)) throw new Error(`Expected ${length} array elements for ${type}.`);
    return raw.map((item) => typed(item, element + dimensions, structs));
  }
  const fields = structs.get(type);
  if (fields) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw) ||
        Object.keys(raw).length !== fields.length || fields.some(({ name }) => !Object.hasOwn(raw, name))) {
      throw new Error(`Expected an object with fields ${fields.map(({ name }) => name).join(", ")}.`);
    }
    const values = Object.fromEntries(fields.map((field) =>
      [field.name, typed((raw as Record<string, unknown>)[field.name], field.type, structs)]));
    if (type === "AssetId" && (BigInt(String(values.gidx)) < 0n || BigInt(String(values.gidx)) > 65_535n)) {
      throw new Error("Asset group index must be from 0 to 65,535.");
    }
    return values;
  }
  let literal = typeof raw === "string" ? raw.trim() : raw;
  if (type === "int" && typeof literal === "number" && Number.isSafeInteger(literal)) literal = String(literal);
  if (type === "bool" && (literal === "true" || literal === "false")) literal = literal === "true";
  if ((type === "pubkey" || type.startsWith("bytes")) && typeof literal === "string") literal = literal.replace(/^0x/i, "").toLowerCase();
  if (typeof literal !== "string" && typeof literal !== "boolean") throw new Error(`Expected a ${type} value.`);
  if (type === "int" && typeof literal === "string" && /^-[1-9]\d{0,18}$/.test(literal) && BigInt(literal) >= -maxInt) return literal;
  renderValue({ kind: "literal", value: literal }, type, [], noStructs);
  return literal;
}

/** Parses what a user typed for a constructor field. Structs and arrays are entered as JSON. */
export function parseValue(text: string, type: string, structs: Structs): Value {
  if (!isCompound(type, structs)) return typed(text, type, structs);
  let json: unknown;
  try { json = JSON.parse(text); } catch { throw new Error(`Enter ${type} as JSON.`); }
  // An AssetId may name an asset of the plan instead of spelling out an ID.
  if (type === "AssetId" && assetRef(json as Value) !== undefined) return json as Value;
  return typed(json, type, structs);
}

export function showValue(value: Value | undefined): string {
  if (value === undefined) return "";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export const sats = (amount: string) => (/^\d+$/.test(amount) ? BigInt(amount).toLocaleString("en-US") : amount || "?");
