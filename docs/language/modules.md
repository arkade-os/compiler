# Imports, libraries and abstract contracts

## Imports

Imports use explicit `.ark` paths relative to the importing file. Paths use `/` and contain no `\` or `:`. With in-memory sources, as in the WASM and Rust `compile_sources` APIs, they cannot leave the source root.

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

## Abstract contracts

An `abstract contract` holds spend paths for other contracts to reuse. A contract extends abstract contracts with an `is` clause, and compiles to one flat contract with their members merged into its own. An abstract contract can extend others too.

```solidity
// mutual_exit.ark
abstract contract MutualExit(pubkey keyA, pubkey keyB) {
  function settle(signature aSig, signature bSig) {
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
  function complete(bytes32 oracleMsg, signature oracleSig);
  function cancel() { ... }
}

// escrow.ark
import "mutual_exit.ark";
import "timeout_refund.ark";
contract Escrow(pubkey partyAPk, pubkey partyBPk, ..., ScriptPubKey partyAScript, int timeoutAt)
    is MutualExit(partyAPk, partyBPk), TimeoutRefund(partyAScript, timeoutAt) {
  function complete(bytes32 oracleMsg, signature oracleSig) { ... }
  override function settle(signature aSig, signature bSig) { ... }
}
```

`Escrow`'s spend groups are `cancel`, `complete`, `settle` and `unilateral`, and its `constructorInputs` are its own parameters. The inherited `unilateral` leaf reads `<partyAPk>` and `<partyBPk>`.

### Extending

- Only an abstract contract can follow `is`, and the file must import it directly. Extending a contract that is not abstract, a library, or an unknown name is an error.
- An abstract contract cannot be the compilation entry or be instantiated with `new`. Checked directly or loaded as an import, it is checked on its own, as a library is.
- `Base(args)` binds the base's parameters to the arguments, by position, with counts and types checked as for `new`. Each argument is a constructor parameter of the contract whose `is` clause names the base, a constant, or a literal.
- `Base` without arguments leaves it unbound, for a contract that extends this one to bind. A base with parameters is bound exactly once across the hierarchy; a contract that is not abstract fails when one is never bound.
- Every inherited body, tapscripts included, reads its base's parameters as the arguments bound to them, struct field paths too. The artifact lists only the compiled contract's own parameters.

### Declaring and overriding

A function is identified by its name and kind: an Arkade Script function, a tapscript, or a helper. An Arkade Script function and a tapscript of the same name are two members of one spend group, not an override.

```solidity
function name(<params>);                    // declaration: no body, abstract contracts only
function name(<params>) tapscript;          // tapscript declaration
private function name(<params>) bool;       // helper declaration, return type optional
override function name(<params>) { ... }    // replaces an inherited body
```

- A body implements a declaration without `override`, and replaces an inherited body only with it. `override` without an inherited body to replace is an error, as is a body that replaces one without `override`.
- Signatures must match: the parameter types in order, and a helper's return type and staticness. Parameter names may differ; the artifact uses the names of the body that is kept.
- A body replaces only the bodies and declarations of contracts its contract extends, directly or through others. Bodies of one function from two contracts where neither extends the other are an error, unless a contract extending both overrides it; an abstract contract may leave that to a contract extending it. A body does not implement a declaration of a contract its own contract does not extend.
- A contract that is not abstract must implement every declaration it inherits; the error names the function and the contract that declared it. Static helpers cannot be declared.

### Order and scope

The members merge in a depth-first walk over `is` clauses, left to right, each abstract contract once, with every contract after the contracts it extends and the compiled contract last. Each contract contributes the bodies that win, in its declaration order. The [spend group order](../artifact.md#spend-group-order) then applies to the merged functions and tapscripts.

- An inherited body keeps its own file's scope: its constants, helpers and structs, and the libraries and contracts that file imports, including contracts it instantiates with `new`. Other files' constants do not reach it, and its locals and helper parameters never capture the compiled contract's constructor parameters, even where they share a name.
- A constructor parameter cannot share a name with an input of a function or tapscript the contract inherits, since the artifact lists both, as within one file.
- A contract uses the constants and helpers it inherits unqualified. They share one namespace with its own names, so a duplicate is an error unless it implements or overrides a function.
- A base's parameters are not visible to the contract extending it.
- Diagnostics from an inherited body name the file that wrote it, and [lint attributes](../lints.md#inherited-bodies) travel with it.
