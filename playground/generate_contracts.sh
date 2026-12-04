#!/bin/bash
# Generate contracts.js from examples/*.ark
# This creates an ES module exporting all example contracts as strings.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
EXAMPLES_DIR="$PROJECT_DIR/examples"
OUTPUT="$SCRIPT_DIR/contracts.js"

echo "Generating contracts.js from examples/*.ark..."

node -e "
const fs = require('fs');
const path = require('path');
const root = '$EXAMPLES_DIR';

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.isFile() && entry.name.endsWith('.ark')) out.push(full);
  }
  return out;
}

const files = walk(root).sort();
const rels = files.map((full) => path.relative(root, full));
const byBase = {};
for (const rel of rels) {
  const base = path.basename(rel, '.ark');
  (byBase[base] ||= []).push(rel);
}
let out = '// Auto-generated from examples/**/*.ark — do not edit\n// Regenerate: ./playground/generate_contracts.sh\n\n';
const used = new Set();
function unique(name) {
  let next = name;
  let n = 2;
  while (used.has(next)) next = name + '_' + n++;
  used.add(next);
  return next;
}
for (const rel of rels) {
  const base = path.basename(rel, '.ark');
  // Repeated basenames, such as claim_vault.ark, are exported from their path.
  // Path names share the export namespace with unique basenames, so a clash
  // gets a numeric suffix instead of a second export const.
  let name = base;
  if (byBase[base].length > 1) {
    name = rel.replace(/\.ark$/, '').replace(/[^A-Za-z0-9_]/g, '_');
    if (!/^[A-Za-z_]/.test(name)) name = '_' + name;
  }
  name = unique(name);
  const code = fs.readFileSync(path.join(root, rel), 'utf-8');
  out += 'export const ' + name + ' = ' + JSON.stringify(code) + ';\n\n';
}
fs.writeFileSync('$OUTPUT', out);
console.log('  Written ' + files.length + ' contracts to contracts.js');
"
