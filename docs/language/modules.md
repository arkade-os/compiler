# Imports and libraries

## Imports

Imports name an `.ark` file by a path that uses `/` and contains no `\` or `:`. A path that starts with `./` or `../` is relative to the importing file; any other path is looked up next to the importing file first and then from the source root, as [Lookup](#lookup) describes.

- Each file may declare top-level structs and at most one contract or library.
- An import exposes those structs, the declaration's constants and exported helpers, and a contract's constructor through `new Contract(...)`.
- The entry contract defines the artifact's spend groups; imported files supply reusable definitions.

```solidity
// types.ark
struct Policy { int maximum; }
```

```solidity
// fees.ark
library Fees {
    const int MINIMUM = 10;
    function calculate(int amount) int { return amount / 100; }
}
```

```solidity
// vault.ark
import "./types.ark";
import "./fees.ark";

contract Vault(Policy policy) {
    function spend(int amount) {
        require(amount >= Fees.MINIMUM);
        require(Fees.calculate(amount) <= policy.maximum);
    }
}
```

### Lookup

```solidity
import "./types.ark";                          // next to this file only
import "fees.ark";                             // next to this file, else from the source root
import "@arkade-os/spellbook/lib/outputs.ark"; // the same: a package's file, from any folder
```

1. An import that starts with `./` or `../` names the file at that path from the importing file's folder, and nothing else.
2. Any other import names the file at that path from the importing file's folder when that file exists.
3. Otherwise it names the file at that path from the source root:
   - with in-memory sources, as in `compile_sources`, the WASM bindings and the npm package, the key of `files` with that path, so a package's files are keys such as `@arkade-os/spellbook/lib/outputs.ark`;
   - on disk, the file at that path under each folder given with [`--include-path`](../cli.md#packages), or to Rust's `analyze_file_with_include_paths`, in order. Without one, an import not found next to its importer is missing.

A lookup from the source root stays in it: an absolute import is rejected, and a `..` never climbs above the root of `files` or an include path. With in-memory sources, relative imports cannot leave the root of `files` either, and a file found under an include path imports relatively only within that folder. These rules check paths: on disk, a symbolic link is followed wherever it points, as for every import, so a workspace package linked into `node_modules` resolves.

A file next to the importing file hides the root file at the same path: with `contracts/fees.ark` present, `import "fees.ark";` in `contracts/vault.ark` loads it, not the root's `fees.ark`.

Import a package's files by the package path, not by a relative path such as `../node_modules/@arkade-os/spellbook/lib/outputs.ark`. A file reached both ways is two files in memory, whose declarations clash, and on disk compilation rejects it.

A file found under an include path is in the artifact's `source` bundle under its path from that folder, as are the files it imports relatively, so recompiling the bundle in memory resolves every import the same way and gives the same `codeHash`. Compilation fails when the bundle would not, as when a project file and a file under an include path would share a bundle path.

### Scope

- Structs use their declared names; constants and exported helpers use `Name.member`.
- Each file sees its own declarations and its direct imports.
- Dependencies load recursively, and imported code keeps its defining scope.
- Helpers inline into Arkade Script functions. Constants fold into literals, including in tapscript timelocks.

### Loading

- Struct, contract, and library names must be unique across loaded files.
- The compiler loads each normalized path once.
- Missing files, unknown members, namespace collisions, and circular imports are errors.
- Import chains have a maximum depth of 128 files, including the entry file.

### Instantiating an imported contract

`new Contract(args...)` refers to a directly imported contract, which must compile as an entry file would, its own lint attributes included. The compiler checks constructor argument counts and types and emits a contract placeholder for the runtime to resolve. See [Instantiation](builtins.md#instantiation).

## Libraries

A `library Name { ... }` groups reusable constants and functions without constructor parameters or spend entrypoints. Import its `.ark` file and call exported functions as `Name.function(...)`.

A library cannot be instantiated with `new`, declare tapscripts, or serve as the compilation entry file.

```solidity
library Fees {
    const int BASIS = 10000;

    function calculate(int amount, int bps) int {
        checkRate(bps);
        return amount * bps / BASIS;
    }

    private function checkRate(int bps) {
        require(bps >= 0);
        require(bps <= BASIS);
    }
}
```

### Library functions

- A plain `function` is exported; a `private function` is callable only within its defining library.
- Local helper calls can be unqualified or use the library's own name, including calls to private helpers.
- Library functions take no `static` modifier, since all of them are stateless. They see their parameters, locals, and constants, and can inspect the transaction and enforce `require` checks.
- They cannot capture a calling contract's constructor state. Pass any required contract state as arguments.
- Calls inline using the [helper return and recursion rules](functions.md#helpers). Library functions never create ABI entrypoints or witness inputs of their own.
- Library constants can also be used in tapscripts, but helper calls remain limited to Arkade Script functions.

Libraries can import other libraries, contracts, and struct files using the same direct-import scope rules.
