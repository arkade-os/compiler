import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GraphIRSchema, lowerGraphToArk } from "../dist/src/index.js";

const example = new URL("escrow-orderbook.json", import.meta.url);
const graph = GraphIRSchema.parse(JSON.parse(readFileSync(example, "utf8")));
const { files, entries } = lowerGraphToArk(graph);
const directory = mkdtempSync(join(tmpdir(), "arkade-studio-"));
for (const [name, source] of Object.entries(files)) writeFileSync(join(directory, name), source);
console.log([directory, ...entries].join("\n"));
