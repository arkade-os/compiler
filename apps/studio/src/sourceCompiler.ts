import type { SpendGroup } from "@arkade-os/compiler";
import type { SourceProjectInput, StudioCompilerSettings } from "./model";

export async function compileStudioSource(project: SourceProjectInput, entry: string, compiler: StudioCompilerSettings) {
  const engine: typeof import("@arkade-os/compiler") = await import(/* @vite-ignore */ compiler.url);
  return engine.compile({ entry, files: project.files }, { debug: false, optimize: compiler.optimize });
}

// Recognize output independence only for instructions with known semantics.
const outputIndependentOps = new Set([
  "OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKSIGADD", "OP_CHECKSIGFROMSTACK", "OP_CHECKSIGFROMSTACKVERIFY",
  "OP_CHECKLOCKTIMEVERIFY", "OP_CHECKSEQUENCEVERIFY", "OP_TRUE", "OP_FALSE", "OP_VERIFY",
  "OP_IF", "OP_NOTIF", "OP_ELSE", "OP_ENDIF", "OP_EQUAL", "OP_EQUALVERIFY", "OP_NUMEQUAL", "OP_NUMEQUALVERIFY",
  "OP_HASH160", "OP_HASH256", "OP_SHA256", "OP_SHA1", "OP_RIPEMD160", "OP_SIZE",
  "OP_DROP", "OP_NIP", "OP_SWAP", "OP_ROT", "OP_DUP", "OP_OVER", "OP_PICK", "OP_ROLL", "OP_TUCK",
  "OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_NOT", "OP_BOOLAND", "OP_BOOLOR", "OP_ADD", "OP_SUB",
  "OP_LESSTHAN", "OP_GREATERTHAN", "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL",
]);

export function permitsBuilderOutput(group: SpendGroup) {
  return Boolean(group.arkade && [group.arkade, ...group.leaves].every(({ asm }) => asm.every((token) =>
    outputIndependentOps.has(token) || /^(?:OP_(?:[0-9]|1[0-6]|1NEGATE)|0x(?:[0-9a-f]{2})+|<[A-Za-z][A-Za-z0-9_:.]*>)$/i.test(token),
  )));
}
