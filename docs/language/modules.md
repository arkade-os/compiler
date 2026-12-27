# Imports, libraries and abstract contracts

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

Import a package's files by the package path, not by a relative path such as `../node_modules/@arkade-os/spellbook/lib/outputs.ark`. A file reached both ways is two files in memory, so each of its declarations is two different ones, which clash where one file sees both under one name; on disk compilation rejects it.

A file found under an include path is in the artifact's `source` bundle under its path from that folder, as are the files it imports relatively, so recompiling the bundle in memory resolves every import the same way and gives the same `codeHash`. Compilation fails when the bundle would not, as when a project file and a file under an include path would share a bundle path.

### Selecting names

`import { A, B } from "path";` imports only the names it lists, so the line shows what the file uses. `import "path";` imports every name.

```solidity
// vault.ark
import { Policy } from "./types.ark";
import { Fees } from "./fees.ark";
```

- A listed name is one of the file's top-level structs, or its contract or library. Listing a library brings its constants and exported helpers, still used as `Fees.member`.
- A name the file does not declare is an error at the import, which suggests a declared name when one is close. Names the file imports from others are not among them: import those from the file that declares them.
- Using a name the file declares but the list leaves out is an error at the use, which says the name is not in the list of names imported from that file, or which alias it is imported under.
- The file still loads whole: a listed struct may have a field whose struct is not listed, and a listed contract compiles as it would on its own. A selection changes only which names the importing file can use, so the artifact is the one `import "path";` produces, apart from its `source` and the `fingerprint` that covers it.
- Importing the same file again adds the names that import lists, and `import "path";` alongside adds them all.
- A name appears once in a list, which may end with a comma.

### Aliases

`import { A as B } from "path";` imports `A` under the name `B`. The importing file uses `B`, and does not see `A` under its declared name, so it can declare or import another `A`.

```solidity
// spell.ark
struct Policy { int cap; }
library Spell {
    function check(Policy policy, int amount) { require(amount <= policy.cap); }
}
```

```solidity
// vault.ark
import { Policy as SpellPolicy, Spell } from "./spell.ark";

struct Policy { int maximum; }

contract Vault(Policy policy, SpellPolicy spell) {
    function spend(int amount) {
        Spell.check(spell, amount);
        require(amount <= policy.maximum);
    }
}
```

- A struct, a contract or a library can be aliased. An aliased contract is instantiated as `new B(...)`, and an aliased library's members are used as `B.member`.
- Names are unique per file: among its own declarations and the names its imports make visible. Two loaded files may declare the same name as long as no file sees both under it. A name that would stand for two declarations is an error at the second import or the file's own declaration, which says to import one of them under another name.
- A file sees each declaration under one name: importing it again under another is an error. An alias cannot be a keyword, a builtin type, a builtin struct or a placeholder such as `OPERATOR_KEY`.
- Imported code keeps its defining file's names, so `Spell.check` takes the struct `vault.ark` calls `SpellPolicy`.
- The artifact names each struct and instantiated contract as the entry contract's file does: by its alias there, otherwise by its declared name, also when the entry file does not name it at all, such as a struct that only another struct's field uses or a contract that only a library helper instantiates. So a struct the entry file reaches only through an import keeps its declared name in the artifact even when the entry file uses that name for its own declaration, as long as that one is not in the artifact too. When two declarations would share a name in the artifact, compilation fails at the import that reaches one of them; importing one under an alias in the entry file fixes it. See [Names](../artifact.md#names).
- Aliases never change a `codeHash`, which covers no names.

### Scope

- Structs, contracts and libraries use their declared names, or the aliases their imports give them; constants and exported helpers use `Name.member`.
- Each file sees its own declarations and the names its direct imports bring in.
- Dependencies load recursively, and imported code keeps its defining scope.
- Helpers inline into Arkade Script functions. Constants fold into literals, including in tapscript timelocks.

### Loading

- Struct, contract and library names must be unique among the names each file sees (see [Aliases](#aliases)).
- The compiler loads each normalized path once.
- Missing files, unknown members, namespace collisions, and circular imports are errors.
- Import chains have a maximum depth of 128 files, including the entry file.

### Instantiating an imported contract

`new Contract(args...)` refers to a directly imported contract, which must compile as an entry file would, its own lint attributes included. The compiler checks constructor argument counts and types and emits a contract placeholder for the runtime to resolve. See [Instantiation](builtins.md#instantiation).

## Libraries

A `library Name { ... }` groups reusable constants and functions without constructor parameters or spend entrypoints. Import its `.ark` file and call exported functions as `Name.function(...)`.

A library cannot be instantiated with `new`, declare tapscripts, or serve as the compilation entry file, except to compile its [tests](testing.md) with `arkadec --tests`.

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

- A plain `function` is exported; a `private function` is callable only within its defining library and, qualified, from a [test contract](testing.md#visibility).
- Local helper calls can be unqualified or use the library's own name, including calls to private helpers.
- Library functions take no `static` modifier, since all of them are stateless. They see their parameters, locals, and constants, and can inspect the transaction and enforce `require` checks.
- They cannot capture a calling contract's constructor state. Pass any required contract state as arguments.
- Calls inline using the [helper return and recursion rules](functions.md#helpers). Library functions never create ABI entrypoints or witness inputs of their own.
- Library constants can also be used in tapscripts, but helper calls remain limited to Arkade Script functions.

Libraries can import other libraries, contracts, and struct files using the same direct-import scope rules.

## Abstract contracts

An `abstract contract` holds spend paths for other contracts to reuse. A contract extends abstract contracts with an `is` clause, and its artifact holds the spend groups it inherits beside its own. An abstract contract can extend others too.

```solidity
// mutual_exit.ark
abstract contract MutualExit(pubkey keyA, pubkey keyB) {
  virtual function settle(signature aSig, signature bSig) {
    require(checkSig(aSig, keyA));
    require(checkSig(bSig, keyB));
  }
  function unilateral(signature aSig, signature bSig) tapscript {
    require(older(operatorExitDelay));
    require(checkMultisig([keyA, keyB], [aSig, bSig]));
  }
}

// timeout_refund.ark
abstract contract TimeoutRefund(ScriptPubKey refundScript, int timeoutAt) {
  virtual function complete(bytes32 oracleMsg, signature oracleSig);
  function cancel() { ... }
}

// escrow.ark
import "mutual_exit.ark";
import "timeout_refund.ark";
contract Escrow(pubkey partyAPk, pubkey partyBPk, ..., ScriptPubKey partyAScript, int timeoutAt)
    is MutualExit(partyAPk, partyBPk), TimeoutRefund(partyAScript, timeoutAt) {
  override function complete(bytes32 oracleMsg, signature oracleSig) { ... }
  override function settle(signature aSig, signature bSig) { ... }
}
```

`Escrow`'s spend groups are `cancel`, `complete`, `settle` and `unilateral`, and its `constructorInputs` are its own parameters. The inherited `unilateral` leaf reads `<partyAPk>` and `<partyBPk>`.

### Extending

- Only an abstract contract can follow `is`, and the file must import it directly. Extending a contract that is not abstract, a library, or an unknown name is an error. A [test contract](testing.md#test-contracts) may also extend a contract that is not abstract, and calls the helpers of the contracts it extends, `private` included, unqualified, as `bump(1)`, along with every function of a library it imports, qualified.
- An abstract contract cannot be the compilation entry or be instantiated with `new`. Checked directly or loaded as an import, it is checked on its own, as a library is. With `arkadec --tests` it compiles to a test artifact with no tests, since it cannot hold any.
- `Base(args)` binds the base's parameters to the arguments, by position, with counts and types checked as for `new`. Each argument is a constructor parameter of the contract whose `is` clause names the base, a constant, or a literal, an array or struct literal included, as in `is Base([1, 2], Policy { cap: 5, fee: 1 })`. Each element and field of an array or struct literal, nested ones included, is a constant or a literal, so `[a, 2]` with `a` a constructor parameter is an error: forward the whole array as one parameter instead. A struct literal sets each field of its struct once, and may leave the struct unnamed, as `{ cap: 5, fee: 1 }`, since the parameter gives its type. An error in one names the part that is wrong by its path, as `limits[1]` or `policy.cap`.
- `Base` without arguments leaves it unbound, for a contract that extends this one to bind. A base with parameters is bound exactly once across the hierarchy; a contract that is not abstract fails when one is never bound.
- Every inherited body, tapscripts included, reads its base's parameters as the arguments bound to them, struct field paths too. An element or field of an array or struct literal reads as that element or field, as if the literal were written in place, and an index known only when spending still has its bounds checked. The artifact lists only the compiled contract's own parameters.
- A constant or literal argument, and each element and field of an array or struct literal, meets the checks of every operand it reaches, as if it were written there, such as `requireRenewal`'s window and a tapscript key's width; an `AssetId` literal's `gidx` must be 0 to 65535. The key a tapscript tweaks, as `k` in `tweak(k, fn)`, must be bound to a constructor parameter.

### Declaring and overriding

A function is identified by its name and kind: an Arkade Script function, a tapscript function, or a helper. An Arkade Script function and a tapscript function of the same name in one contract are two members of one spend group, not an override.

```solidity
virtual function name(<params>);                    // declaration: no body, abstract contracts only
virtual function name(<params>) tapscript;          // tapscript declaration
virtual private function name(<params>) bool;       // helper declaration, return type optional
virtual function name(<params>) { ... }             // a body a contract extending this one may replace
override function name(<params>) { ... }            // implements a declaration or replaces a virtual body, and is final
virtual override function name(<params>) { ... }    // implements or replaces one, and may be replaced in turn
override(A, B) function name(<params>) { ... }      // overrides one inherited along `is` paths from bases A and B
```

- A body that implements an inherited declaration or replaces an inherited body is marked `override`. `override` with neither to implement or replace is an error, as is a body that implements or replaces one without `override`, or a declaration of a member its contract already inherits, as a body or a declaration. [`batchable`](functions.md#proofs-and-batchable) comes first, then `virtual`, then `override`, then `private` or `static`.
- Only a `virtual` body can be replaced, so the spend paths a base does not mark `virtual` stay as it wrote them. An `override` is an error when any body it replaces is not virtual, or when the only bodies of its name are helpers that [stay in their files](#order-and-scope), and the error names the contract that wrote that body. A declaration must be marked `virtual`. An override, the body that implements a declaration included, is final unless it is marked `virtual` too.
- A spend group counts as one member. Where a contract does not implement or override an inherited function itself, its tapscript named after that function replaces the function's default leaf, and its function named after an inherited tapscript takes that leaf into its group: each overrides the member whose group it joins and is marked `override`. Its tapscript that tweaks a key to an inherited function, as `tweak(k, fn)`, adds a leaf to that function's group and needs no keyword. Either way the inherited member must be virtual or a declaration, and the error names the contract that wrote it. A tapscript that replaces or implements an inherited one may stay in the group that one was in.
- Only an abstract contract can mark a function `virtual`, since only an abstract contract can be extended by a contract that replaces bodies; a test contract also extends one that is not abstract, but replaces none of its bodies; `virtual` in a contract that is not abstract or in a library is an error. Within its own contract, a virtual static helper is called unqualified, as `s(x)`: `A.s(x)` there is an error, since a contract extending `A` may replace the body.
- Signatures must match: the parameter types in order, whether the function is `batchable`, and a helper's return type and staticness. Parameter names may differ; the artifact uses the names of the body that is kept.
- A body replaces only the bodies and declarations of contracts its contract extends, directly or through others. A contract inherits a function from each contract that defines it, as a body or a declaration, and that it reaches along some path of `is` clauses passing no other contract that defines it. Where there is more than one, it overrides the function itself, also when it is abstract, with `override(A, B)` naming exactly those contracts, in any order and as an `is` clause names them. So in `D is B, C`, with `B is A` and `C is A`, where `A` and `B` define `f` and `C` does not, `D` overrides `f` with `override(A, B)`, while in a chain where `D is B` and `B is A` it overrides `f` with `override`. Bare `override` is then an error, as is a list where there is only one such contract, or one that names another contract, names one twice or leaves one out, and each body it replaces must still be virtual. Since a declaration cannot repeat an inherited member, an abstract contract that inherits declarations of one function from two such contracts implements it. Helpers that stay in their files never conflict. An Arkade Script function and a tapscript of one name from contracts where neither extends the other are an error, since they would form a spend group neither wrote. A body does not implement a declaration of a contract its own contract does not extend.
- A contract that is not abstract must implement every declaration it inherits; the error names the function and the contract that declared it. Static helpers cannot be declared.
- A body may call a helper that is only declared. Checked on its own, the abstract contract counts such a call as one that may `require` anything, a signature included; a contract that is not abstract checks each body it inherits with the helper bodies it keeps.
- Inside an `override` function (including `virtual override`), `super.name(args...)` calls the parent body it overrides directly, bypassing virtual dispatch; `name` must be the enclosing function's own name. `super` is an error outside an `override` function, when the overridden base provides no body (such as a bodyless `virtual` declaration), or when `override(A, B)` overrides bodies from more than one base.

### Order and scope

A contract inherits in a depth-first walk over `is` clauses, left to right, each abstract contract once, with every contract after the contracts it extends and the compiled contract last. Each contract contributes the bodies that win, in its declaration order. The [spend group order](../artifact.md#spend-group-order) then applies to the functions and tapscripts gathered this way.

- An inherited body keeps its own file's scope: its constants, helpers and structs, and the libraries and contracts that file imports, including contracts it instantiates with `new`. Other files' constants do not reach it, and its locals and helper parameters never capture the compiled contract's constructor parameters, even where they share a name.
- A constructor parameter cannot share a name with an input of a function or tapscript the contract inherits, since the artifact lists both, as within one file.
- A contract uses the constants and helpers it inherits unqualified, but a file importing it does not see them as its members. They share one namespace with its own names, so a duplicate is an error unless it implements or overrides a function. A helper that stays in its file is not inherited.
- A helper of an abstract contract, `private` or `static`, stays in its file when it has a body that is not `virtual`, implements or overrides no helper its contract inherits, and is no key a tapscript of its contract tweaks. Only bodies in that file, and those of a test contract extending its contract, name it unqualified, and a call to it always runs it, also in a contract that declares a helper of the same name. No contract extending its contract inherits it, so none but a test contract can call it, and none can implement, override or tweak a key to it, and an extender, or a base unrelated to its contract, may declare a member of the same name without a clash. A static helper stays callable as `A.s(x)` from any file that imports `A`. A private function that a tapscript of its contract tweaks a key to can become a spend group the artifact lists, so it is inherited as a function is even when it is not `virtual`, and it is final unless it is.
- A base's parameters are not visible to the contract extending it.
- A diagnostic in an inherited body names the file that wrote it, also when only a binding causes it, and [lint attributes](../lints.md#inherited-bodies) travel with the body. The [debug file](../artifact.md#debug-file) does not map inherited code.
