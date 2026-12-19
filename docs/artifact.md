# Artifact format

`arkadec` writes one JSON artifact per contract. Arkade libraries consume it directly. Typed client code follows the [Arkade Script stack ABI](#arkade-script-stack-abi).

This artifact is `examples/htlc` compiled, with `"..."` marking omitted values:

```json
{
  "formatVersion": 1,
  "contractName": "HTLC",
  "constructorInputs": [{ "name": "sender", "type": "pubkey" }, "..."],
  "functions": [
    {
      "name": "claim",
      "arkade": {
        "inputs": [],
        "asm": ["OP_PUSHCURRENTINPUTINDEX", "OP_INSPECTOUTPUTSCRIPTPUBKEY", "OP_SWAP", "<CONTRACT:SingleSig(<receiver>)>", "..."]
      },
      "leaves": [
        {
          "name": "claim",
          "witness": [
            { "name": "preimage", "type": "bytes", "encoding": "raw" },
            { "name": "operatorSig", "type": "signature", "encoding": "schnorr-64", "injected": true }
          ],
          "asm": ["OP_HASH160", "<preimageHash>", "OP_EQUAL", "OP_VERIFY", "<OPERATOR_KEY:claim>", "OP_CHECKSIG"]
        }
      ]
    },
    { "name": "refund", "arkade": { "inputs": [], "asm": ["..."] }, "leaves": ["..."] },
    { "name": "unilateral", "leaves": ["..."] }
  ],
  "contracts": { "SingleSig": "sha256:..." },
  "codeHash": "sha256:...",
  "source": {
    "entry": "htlc/htlc.ark",
    "files": { "htlc/htlc.ark": "...", "single_sig/single_sig.ark": "..." }
  },
  "compiler": { "name": "arkadec", "version": "0.1.0", "options": { "optimize": true } },
  "updatedAt": "2026-01-01T00:00:00Z",
  "fingerprint": "sha256:..."
}
```

## Fields

| Field | Meaning |
|---|---|
| `formatVersion` | Artifact schema version |
| `contractName` | The entry contract's name |
| `structs` | The layouts of the user structs that constructor inputs, Arkade Script inputs and witness elements use, each after the structs its fields use, in order of first use, so clients can flatten parameters the way the compiler does, each named as in [Names](#names); absent when there are none |
| `constructorInputs` | One entry per source parameter, declaration order; arrays keep their size in the type, structs keep their type name |
| `functions[]` | Spend groups: `{ name, arkade?, leaves[] }` |
| `arkade` | `{ inputs, asm }`; absent for groups made only of standalone leaves |
| `leaves[]` | `{ name, witness, asm }`; `witness` lists spend-time values in source order, `injected: true` marks operator signatures |
| `contracts` | The `codeHash` of each contract a `<CONTRACT:Name(...)>` placeholder names, keyed by that name (see [Names](#names)); absent when there is none |
| `codeHash` | SHA-256 of the compact JSON of a canonical copy of the fields before it, `formatVersion` through `contracts`, which determine the scripts; the copy renames every identifier by position (see [Verifying artifacts](#verifying-artifacts)), so names are not covered, and `source`, `compiler`, `updatedAt` and `fingerprint` are left out; `fingerprint` covers the names |
| `source` | `{ entry, files }`: original entry source and every recursively imported file, including comments |
| `compiler.options` | Effective compilation settings; `optimize` enables constant folding, static branch removal, and assembly optimization for Arkade Scripts |
| `updatedAt` | Changes on every compile; ignore it when diffing artifacts |
| `fingerprint` | SHA-256 of compact artifact JSON before `fingerprint` and `updatedAt` are added; includes source, ABI, compiler settings, unresolved script templates, `contracts`, and `codeHash` |

Witness `encoding` values are `schnorr-64`, `raw`, `raw-20`, `raw-32` and `scriptnum`.

## Names

The artifact names each struct and instantiated contract the way the entry contract's file does: by the alias that file imports it under, otherwise by its declared name. This holds for the keys of `structs` and `contracts`, every type naming a struct in `structs`, `constructorInputs`, `arkade.inputs` and `witness`, and the name in each `<CONTRACT:Name(...)>` placeholder, so a placeholder and its `contracts` entry agree. A struct or contract the entry file does not name, such as a struct that only another struct's field uses or a contract that only a library helper instantiates, keeps its declared name.

Two files may declare the same name (see [Aliases](language/modules.md#aliases)), but no two structs and no two contracts share a name in one artifact: compilation fails instead, at the import that reaches one of them, and importing one under an alias in the entry file fixes it. Names stay identifiers. `contractName` is the entry contract's declared name, and since `codeHash` covers no names, an alias never changes it.

## Verifying artifacts

`codeHash` and `fingerprint` identify artifact content, but do not authenticate its origin. An artifact's own `codeHash` and `fingerprint` fields are claims: anyone supplying an artifact can copy them while changing its scripts.

> [!IMPORTANT]
> Never trust a received artifact's `codeHash` or `fingerprint` field as given. Recompute it, or recompile the bundled source with a trusted compiler.

A contract compiled on its own has the `codeHash` that an artifact instantiating it records in `contracts`, given the same compiler and options. So a client resolving `<CONTRACT:Name(...)>` from a separately supplied artifact can pin it to `contracts.Name`, in either of two ways:

- **Recompute its `codeHash`:** copy the artifact and rename every identifier in the copy to `$` and its zero-based position:
  - `contractName` becomes `""`.
  - Struct `k` in `structs` becomes `$k`, and its field `j` becomes `$j`. Every type naming a struct, in `structs`, `constructorInputs`, `arkade.inputs` and `witness`, uses the new name and keeps its array sizes, so `Policy[2]` becomes `$0[2]`.
  - Constructor input `i` becomes `$i`.
  - Spend group `g` becomes `$g`, leaf `l` within its group becomes `$l`, and Arkade Script input `i` and witness element `i` become `$i`.
  - In every `asm`, Arkade Script and leaves alike, a constructor placeholder takes its renamed path: the parameter and the struct fields along it are renamed, and array indexes and builtin struct fields stay, so with `pubkey user`, `Policy p` and `pubkey[2] keys` as the constructor inputs and `maximum` as `Policy`'s first field, `<user>`, `<p.maximum>` and `<keys.1>` become `<$0>`, `<$1.$0>` and `<$2.1>`. `<OPERATOR_KEY:f>` and `<TWEAK:base:f>` take the renamed group and path, and `<CONTRACT:Name(args)>` becomes `<CONTRACT:hash(args)>`, where `hash` is `contracts.Name` and every placeholder in `args` is renamed. `<OPERATOR_KEY>`, `<OPERATOR_EXIT_DELAY>` and every other token stay as they are.
  - `contracts` is left out, since each `<CONTRACT:...>` token now carries its contract's `codeHash`.

  Reject the artifact instead when this renaming is not one-to-one, since an artifact that names two constructor inputs alike could otherwise share the `codeHash` of one that binds its arguments differently. The names of constructor inputs, structs, struct fields and spend groups must be identifiers (a letter, then letters, digits or underscores), no two alike among the constructor inputs, the structs, one struct's fields or the spend groups, no constructor input may be named `OPERATOR_KEY` or `OPERATOR_EXIT_DELAY`, and no struct may be named like a builtin type. Every name a placeholder uses, other than in `<OPERATOR_KEY>` and `<OPERATOR_EXIT_DELAY>`, must resolve to a constructor input path, a spend group or a `contracts` entry.

  Then take the SHA-256 of the compact JSON, without whitespace, of the copy's fields from `formatVersion` through `contracts` in serialized order, prefixed with `sha256:`, and compare that with `contracts.Name`. For `contract SingleSig(pubkey user) { function spend(signature userSig) { require(checkSig(userSig, user)); } }`, the hashed JSON is the following, and its `codeHash` is `sha256:b7c92bb98913e4a6fb8a57a76cfca211bd23581b383fa0b175b22bd8d4b9b485`:

  ```json
  {"formatVersion":1,"contractName":"","constructorInputs":[{"name":"$0","type":"pubkey"}],"functions":[{"name":"$0","arkade":{"inputs":[{"name":"$0","type":"signature"}],"asm":["<$0>","OP_CHECKSIG"]},"leaves":[{"name":"$0","witness":[{"name":"$0","type":"signature","encoding":"schnorr-64","injected":true}],"asm":["<OPERATOR_KEY:$0>","OP_CHECKSIG"]}]}]}
  ```

- **Recompile its `source`** with a trusted compiler and the artifact's `compiler.options`, compare the recompiled `codeHash` with `contracts.Name`, and use the recompiled artifact.

The copy renames placeholders and never substitutes values for them, so a contract reading a parameter and one with the same value as a literal have different `codeHash` values.

Names are not covered, so an artifact that matches `contracts.Name`, recomputed or recompiled, can still name its spend groups, inputs and witness elements differently from the contract the parent instantiates. Rely on their positions, not their names.

What changes the `codeHash`:

- These edits keep the `codeHash`: comments, formatting, renaming the contract, a function, a constructor or function parameter, a witness, a struct, a struct field or an instantiated contract, importing a declaration under an alias, reordering struct declarations or imports, and declaring or importing a struct that `structs` leaves out.
- Reordering parameters, functions or leaves changes it, since positions bind arguments and order leaves, and so does any change to the scripts, the parameter, input or witness types, the struct layouts, the witness encodings or `injected`.
- An instantiated contract's `codeHash` is part of the instantiating contract's `codeHash`, so the pin covers indirect instantiations too.

## Spend group order

Clients use this order to build the Taproot tree:

1. Groups of Arkade Script functions and of private functions that a tapscript tweaks a key to, in function declaration order.
2. Standalone tapscript groups, in tapscript declaration order.

This holds regardless of how the declarations are interleaved. Within a function's group, author-written leaves keep their declaration order, and a synthesized default leaf, when kept, comes first.

A contract that extends [abstract contracts](language/modules.md#abstract-contracts) counts the functions and tapscripts it inherits as declared before its own, in the order that section gives: every abstract contract before the contracts extending it, left to right through each `is` clause.

Reordering leaves can change the output key and address. Retain the original artifact to spend existing outputs.

A leaf's `witness` is not its stack order. The leaf script consumes the preimage first, if the tapscript has a condition, then a signature for each key in the order the keys are written in `checkSig` or `checkMultisig`, so a client builds the stack from the closure: the signatures by key, the last key's at the bottom, and the preimage on top.

## Source bundle

The `source` bundle contains the entry file and every loaded dependency, preserving their text verbatim, including comments.

- Paths are normalized and relative; native compilation strips the common directory prefix, except that a file found under an include path, and each file it imports relatively, keeps its path from that folder (see [Lookup](language/modules.md#lookup)).
- Standalone compilation produces a one-file bundle with entry `main.ark`.
- Recompile a bundle with the same compiler version using `compile_sources_with_options(&source.entry, &source.files, options)`, with `options` from `compiler.options`. `compile_sources` always optimizes, so it reproduces only an optimized artifact.

Warnings are not serialized into artifacts. They remain available on the Rust compilation result, are printed by the CLI, and appear in the playground's Diagnostics tab. They identify their source file relative to the bundle root, including warnings from dependencies.

## Debug file

`--debug` also writes a debug file next to the artifact, with the artifact's extension replaced: `-o out/htlc.json` writes `out/htlc.debug.json`.

- It is not part of the artifact, so the fingerprint does not cover it.
- No consumer needs it to instantiate or spend a contract.
- The playground receives the same JSON, compact rather than pretty-printed, as `debug` from `compile_sources_with_diagnostics`.
- The Rust API keeps it on `ArkadeScript::source_map`, and `ContractJson::debug_info` builds the file.

```json
{
  "artifactFingerprint": "sha256:...",
  "formatVersion": 1,
  "functions": {
    "claim": { "sourceMap": [{ "asm": [0, 5], "start": [11, 5], "end": [11, 56] }] }
  }
}
```

- `artifactFingerprint` links the file to its artifact.
- `functions` is keyed by spend group name and lists only groups with an Arkade Script.
- Each `sourceMap` entry gives a run of `arkade.asm` tokens and the entry-file statement it comes from, as `{ asm: [from, to), start: [line, column], end: [line, column], message? }`. Positions are 1-based with columns in UTF-16 code units, and `message` is a `require`'s message.
- Code inlined from an imported or inherited helper maps to its call. A function or tapscript a contract inherits from an abstract contract is in another file and is not mapped. The prologue's input checks and the final stack cleanup are not mapped.
- Positions point into the artifact's `source` bundle; the debug file holds no copy of the source.

## Arkade Script stack ABI

`constructorInputs`, `arkade.inputs`, and `witness` describe the source ABI, not the physical stack. Clients expand composite entries into scalar leaves:

- an array entry `oracles` of type `pubkey[3]` becomes `oracles.0`, `oracles.1`, `oracles.2`;
- a nested array entry `grid` of type `int[2][3]`, two rows of three, becomes `grid.0.0`, `grid.0.1`, `grid.0.2`, `grid.1.0`, `grid.1.1`, `grid.1.2`;
- a struct entry becomes its scalar leaves in field order, recursively, using dotted paths such as `policy.primary.key`.

Clients expand every `arkade.inputs` entry to its scalar leaves in that order, then push the whole list in reverse, so the first scalar ends up on top of the stack.

Every expanded constructor input the Arkade Script reads appears as a `<name>` placeholder, which instantiation replaces with a data push before the Arkade Script hash is computed. An optimized script pushes each placeholder once, where the compiler chooses, and `--no-optimize` can push one at each read, so instantiation replaces every occurrence with the same push. An input never read from the stack, for example only through `new Child(...)` or an array's `.length`, does not appear.

Instantiation pushes each value canonically: an `int` as its minimal script number, a `bool` as the empty push or `0x01`, a `bytes20` or `bytes32` of exactly that width. The script does not check constructor values, so a non-canonical one changes what the contract does. An `int` pushed as `0x0500` reads as 5 to a lenient decoder, yet the VM rejects every numeric use of it, and a `bool` pushed as `0x02` passes `require(flag)` but fails `require(flag == true)`. A party relying on a contract someone else deployed verifies it by instantiating the artifact with the agreed values and comparing the output key, never by decoding values out of the deployed script.

The VM installs the function witness first, so the constructor values the script pushes sit above function inputs. The body reaches everything through `OP_PICK` and friends and never emits function inputs as placeholders.

After instantiation the only remaining placeholders are `<CONTRACT:Contract(<a>,<b>)>` tokens, which the runtime resolves to the child contract's 32-byte Taproot output key (witness program).

## Test artifact

`arkadec --tests` writes a test artifact instead of the contract artifact: each of the entry file's [unit tests](language/testing.md), compiled to an Arkade Script a test runner executes. For the `VaultTest` contract that page declares, with `"..."` marking omitted values:

```json
{
  "formatVersion": 1,
  "contractName": "VaultTest",
  "constructorInputs": [],
  "tests": [
    { "name": "bump_adds_offset", "arkade": { "inputs": [], "asm": ["..."] }, "checks": [], "sourceMap": ["..."] },
    {
      "name": "vault_rejects_negative_rate",
      "fails": "negative rate",
      "arkade": {
        "inputs": [],
        "asm": ["OP_1NEGATE", "OP_0", "OP_GREATERTHANOREQUAL", "OP_VERIFY", "OP_1NEGATE", "10000", "OP_LESSTHANOREQUAL", "OP_VERIFY", "OP_1"]
      },
      "checks": [{ "at": 3, "message": "negative rate" }, { "at": 7, "message": "rate above basis" }],
      "sourceMap": [
        { "asm": [0, 4], "file": "fees.ark", "start": [11, 9], "end": [11, 44], "message": "negative rate" },
        { "asm": [4, 8], "file": "fees.ark", "start": [12, 9], "end": [12, 51], "message": "rate above basis" }
      ]
    },
    { "name": "bump_is_monotonic", "arkade": { "inputs": [{ "name": "a", "type": "int" }, { "name": "b", "type": "int" }], "asm": ["..."] }, "checks": [], "sourceMap": ["..."] }
  ],
  "source": { "entry": "vault.t.ark", "files": { "vault.t.ark": "...", "vault.ark": "...", "fees.ark": "..." } },
  "compiler": { "name": "arkadec", "version": "...", "options": { "optimize": false } },
  "updatedAt": "2026-12-16T00:00:00Z"
}
```

For a concrete contract such as `Vault`, the test artifact contains both `functions` and `tests`. A runner can exercise the same spend paths a normal compile produces and run the inline tests from one file. Identify a test artifact by the presence of `tests`, even when empty. It has no `codeHash` or `fingerprint`.

| Field | Meaning |
|---|---|
| `structs`, `contracts` | Struct definitions and child contract hashes used by the constructor, spend groups and tests. Absent when empty |
| `constructorInputs` | The parameters of the test contract, or of the contract whose inline tests these are |
| `functions[]` | The concrete contract's spend groups, including tapscript leaves, as in a normal compile. Omitted for libraries, abstract contracts and test contracts |
| `functions[].sourceMap` | For each group with an Arkade Script, the same entry-file ranges as in the [debug file](#debug-file). Standalone tapscript groups omit this field |
| `tests[]` | The entry file's own tests, in declaration order, not those of the files it imports: `{ name, fails?, cases?, arkade, checks, assumes?, sourceMap }` |
| `fails` | The message of the `require` an [`@fails`](language/testing.md#expected-failures) test expects to fail |
| `cases[]` | One entry for each [`@case`](language/testing.md#cases), in source order: the value of every input in the order of `arkade.inputs`, an array or struct expanded into its leaves as the [stack ABI](#arkade-script-stack-abi) names them, each as an `asm` push token, a decimal number or `0x` bytes. A `bool` is `1` or `0`, and `0x` alone is the empty push. Absent without cases |
| `arkade` | `{ inputs, asm }`, as a spend group's, following the [Arkade Script stack ABI](#arkade-script-stack-abi) |
| `checks[]` | `{ at, message }` for each `OP_VERIFY` of a `require` with a message, in assembly order; `at` is its zero-based index in `asm`. Other `OP_VERIFY`s, such as an index's bounds check, are not listed |
| `assumes[]` | The zero-based index in `asm` of the `OP_VERIFY` of each [`assume`](language/testing.md#assumptions), in assembly order. Absent without one |
| `tests[].sourceMap` | Each range also carries `file`, the path of the statement in `source`. Code inlined from another file maps to its own statement there |
| `compiler.options` | The options used for the concrete contract's spend groups. For entries without spend groups, `optimize` is false. Test scripts always compile unoptimized |

- A runner instantiates a test as a spend group's Arkade Script: it replaces the constructor placeholders, resolves each `<CONTRACT:...>` token with the child artifact whose `codeHash` `contracts` pins, and pushes `inputs` as the witness. Each child is compiled with the options requested for the test compile, which its own artifact's `compiler.options` records.
- A test with `cases` runs once for each, with the case's values as the witness, and passes when every run does.
- A run in which the VM fails with its verify error at an index in `assumes` is discarded, whatever `fails` says: it counts neither as a pass nor as a failure of generated inputs.
- An `@fails` test passes when the VM fails with its verify error, `ErrVerify` on the Arkade VM, at an `OP_VERIFY` whose `checks` entry has the `fails` message. The VM reports a byte offset: decode the instantiated script up to it and count instructions, each push once whatever its length, to get the index `at` compares with. Use `checks` to match and `sourceMap` to report where a test failed.
- A contract, library or test contract file with no tests, or an abstract contract, gives an empty `tests`, so tooling can compile each of them alike. A file that declares only structs has no contract to name the artifact after and is an error.
