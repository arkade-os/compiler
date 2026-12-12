import { concat, decodeNum, encodeNum, hex, isMinimalNum, unhex, utf8, type Bytes } from "./bytes.ts";
import type { PlanIssue, PlanPacket } from "./plan.ts";

export const assetPacketType = 0;
export const emulatorPacketType = 1;
/** Largest packet a script can read with `tx.packet(type)`; a larger one fails the spend. */
export const maxReadable = 520;

type FieldKind = "scriptnum" | "u8" | "u32be" | "bytes";
export interface FieldSpec { name: string; kind: FieldKind; size?: number }
export interface PacketFormat { id: string; name: string; version?: number; fields: FieldSpec[] }

export const formats: PacketFormat[] = [
  { id: "raw", name: "Unknown format (raw bytes)", fields: [] },
  { id: "counter", name: "Counter state", fields: [{ name: "value", kind: "scriptnum" }] },
  // The endpoint state packet that examples/layerzero/endpoint.ark reads as packet 16.
  {
    id: "layerzero-endpoint-state", name: "LayerZero endpoint state", version: 1,
    fields: [
      { name: "version", kind: "u8" }, { name: "endpointID", kind: "bytes", size: 32 }, { name: "oappID", kind: "bytes", size: 32 },
      { name: "remoteEID", kind: "u32be" }, { name: "remoteOApp", kind: "bytes", size: 32 },
      { name: "dvnThreshold", kind: "u8" }, { name: "dvnCount", kind: "u8" },
      { name: "dvn0", kind: "bytes", size: 32 }, { name: "dvn1", kind: "bytes", size: 32 }, { name: "rest", kind: "bytes" },
    ],
  },
];

export const formatOf = (id: string) => formats.find((format) => format.id === id) ?? formats[0];

export interface DecodedField { name: string; kind: FieldKind; value: string; offset: number; size: number }

/** Typed fields of a packet, or the reason the bytes do not fit the format. */
export function decodePacket(format: PacketFormat, bytes: Bytes): DecodedField[] | string {
  const fields: DecodedField[] = [];
  let offset = 0;
  for (const spec of format.fields) {
    const size = spec.kind === "u8" ? 1 : spec.kind === "u32be" ? 4 : spec.size ?? bytes.length - offset;
    if (size < 0 || offset + size > bytes.length) return `${spec.name} needs ${size} byte(s) at offset ${offset}, but the packet has ${bytes.length}.`;
    const part = bytes.slice(offset, offset + size);
    if (spec.kind === "scriptnum" && !isMinimalNum(part)) return `${spec.name} is not a minimally encoded script number.`;
    const value = spec.kind === "scriptnum" ? String(decodeNum(part))
      : spec.kind === "bytes" ? hex(part) : String(part.reduce((total, byte) => total * 256 + byte, 0));
    fields.push({ name: spec.name, kind: spec.kind, value, offset, size });
    offset += size;
  }
  // A format without fields is opaque bytes of any length.
  return !format.fields.length || offset === bytes.length ? fields : `${bytes.length - offset} byte(s) follow the last field.`;
}

export function encodeFields(format: PacketFormat, values: Readonly<Record<string, string>>): Bytes {
  return concat(...format.fields.map((spec) => {
    const text = values[spec.name] ?? "";
    if (spec.kind === "scriptnum") return encodeNum(BigInt(text || "0"));
    if (spec.kind === "bytes") {
      const bytes = unhex(text);
      if (spec.size !== undefined && bytes.length !== spec.size) throw new Error(`${spec.name} takes ${spec.size} bytes.`);
      return bytes;
    }
    const size = spec.kind === "u8" ? 1 : 4;
    let rest = BigInt(text || "0");
    if (rest < 0n || rest >> BigInt(size * 8)) throw new Error(`${spec.name} is out of range.`);
    const out = new Uint8Array(size);
    for (let i = size - 1; i >= 0; i--) { out[i] = Number(rest & 0xffn); rest >>= 8n; }
    return out;
  }));
}

export function uvarint(value: bigint | number): Bytes {
  let rest = BigInt(value);
  const out: number[] = [];
  do {
    out.push(Number(rest & 0x7fn) | (rest > 0x7fn ? 0x80 : 0));
    rest >>= 7n;
  } while (rest > 0n);
  return Uint8Array.from(out);
}

/** The extension output's script: OP_RETURN, one push of "ARK" and each packet as type, length, data. */
export function extensionScript(packets: ReadonlyMap<number, Bytes>): Bytes {
  const body = concat(utf8("ARK"), ...[...packets].flatMap(([type, data]) => [Uint8Array.of(type), uvarint(data.length), data]));
  const size = body.length;
  const push = size <= 75 ? Uint8Array.of(size) : size <= 255 ? Uint8Array.of(0x4c, size)
    : size <= 65_535 ? Uint8Array.of(0x4d, size & 0xff, size >> 8) : Uint8Array.of(0x4e, size & 0xff, (size >> 8) & 0xff, (size >> 16) & 0xff, size >>> 24);
  return concat(Uint8Array.of(0x6a), push, body);
}

export function checkPackets(stepId: string, name: string, packets: readonly PlanPacket[]): PlanIssue[] {
  const issues: PlanIssue[] = [];
  const flag = (severity: PlanIssue["severity"], code: string, message: string) => issues.push({ severity, code, message: `${name}: ${message}`, ids: [stepId] });
  const seen = new Set<number>();
  for (const { type, format, hex: data } of packets) {
    if (seen.has(type)) flag("error", "duplicate-packet", `packet type ${type} appears twice. An extension holds one packet per type.`);
    seen.add(type);
    if (type === assetPacketType) flag("error", "reserved-packet", "type 0 is the asset packet. The transaction builder writes it from the asset operations.");
    if (type === emulatorPacketType) flag("error", "reserved-packet", "type 1 is reserved for the packet that carries the Arkade Scripts and witnesses.");
    const size = data.length / 2;
    if (size > maxReadable) flag("warning", "packet-size", `packet ${type} is ${size} bytes. A script cannot read a packet over ${maxReadable} bytes.`);
    const decoded = decodePacket(formatOf(format), unhex(data));
    if (typeof decoded === "string") flag("error", "packet-encoding", `packet ${type} does not match ${formatOf(format).name}. ${decoded}`);
  }
  return issues;
}
