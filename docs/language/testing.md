# Unit tests

A `test function` is a unit test written in Arkade Language. `arkadec --tests` compiles a file's tests to a [test artifact](../artifact.md#test-artifact), and a test runner executes each test's Arkade Script on the Arkade VM.

## Declaring tests

A test sits beside the code it tests, in a contract or a library:

```solidity
// fees.ark
library Fees {
    const int BASIS = 10000;

    function calculate(int amount, int bps) int {
        checkRate(bps);
        return amount * bps / BASIS;
    }

    private function checkRate(int bps) {
        require(bps >= 0, "negative rate");
        require(bps <= BASIS, "rate above basis");
    }

    test function calculates_half() {
        require(calculate(100, 5000) == 50);
    }

    @fails("rate above basis")
    test function rejects_rate_above_basis() {
        checkRate(BASIS + 1);
    }
}
```

Or in a `test contract`, in a file of its own:

```solidity
// vault.t.ark, for
// contract Vault(int minimum, int offset) { private function bump(int value) int { return value + offset; } ... }
import "./vault.ark";
import "./fees.ark";

test contract VaultTest() is Vault(5, 3) {
    test function bump_adds_offset() {
        require(bump(1) == 4);
    }

    @fails("negative rate")
    test function vault_rejects_negative_rate() {
        Fees.checkRate(-1);
    }

    // The runner supplies fixed or fuzzed inputs in either order.
    test function bump_is_monotonic(int a, int b) {
        require(a < b || bump(a) >= bump(b));
    }
}
```

- `test function name(<params>) { ... }` declares a test. It has no return type, is not `tapscript`, `private`, `static`, `virtual` or `override`, and cannot be called. A tapscript cannot tweak a key to it, and it cannot take the name of a member its contract inherits, which it would replace.
- A contract that is not abstract, a library and a test contract may hold tests. A test in an abstract contract is an error: test it from a test contract that extends it.
- A test follows the rules of an Arkade Script function: types, a `require` on every path, no `return`, the 10,000-iteration unroll limit, and the [lints](../lints.md).
- `test` is a keyword only before `function` or `contract` at the start of a declaration, so an existing name such as `function test()` stays valid.
- By convention, a test contract's file is named `<name>.t.ark`.

A test is not part of its contract: the contract's spend groups, leaves and `codeHash` are the same with or without it. Its text is still in the artifact's `source`, so `fingerprint` changes as for any edit to the file. `arkadec --check` and a normal compile still check tests as source: their types, `require` paths, calls and lints, so an error there fails the build. Only `--tests` compiles their scripts, and so reports what code generation finds, such as a constant index out of range in a helper a test calls.

## Test contracts

`test contract Name(<params>) is Base(args), ... { ... }` declares a test contract. It holds tests, private and static helpers and constants, and no Arkade Script function or tapscript.

- It may extend any contract that is not a library or a test contract, abstract or not; only a test contract may extend a contract that is not abstract. The other [`is` rules](modules.md#extending) apply: the file imports each base directly, and each base's parameters are bound exactly once.
- It inherits its bases' constants and helpers as a contract inherits an abstract contract's, and no spend group: its test artifact lists only its tests.
- A base's array and struct parameters bind to array and struct literals as its scalars bind to literals, as in `is Limits([1, 2], Policy { cap: 5, fee: 1 })`, so a test contract can give a base's whole state in source.
- A base argument may be one of the test contract's own parameters, as in `test contract VaultTest(int offset) is Vault(5, offset)`. Those parameters are the test artifact's `constructorInputs`, which the runner fills.
- It cannot be the entry of a normal compile, which fails with an error that names `--tests`, and it cannot be instantiated with `new`. Only a test contract may import a file that declares one.

## Visibility

A test in a contract or library sees what an Arkade Script function there sees: its helpers unqualified, private ones included, and its constructor state. A contract's tests compile with its constructor parameters as placeholders, which the runner fills.

A test contract calls the helpers of the contracts it extends, directly or through other bases, unqualified, `private` and `static` ones included, as `bump(1)`. It calls any function of a library it imports, `private` included, qualified by the library: `Fees.checkRate(-1)`.

- An unqualified name is the test contract's own member, else one it inherits, else the helper of that name of the base that comes last in its [inheritance order](modules.md#order-and-scope). A call qualified by the contract that declares a helper, as `Vault.bump(1)`, runs the body it names, so it reaches another base's helper of the same name.
- A helper reads its contract's constructor state through the base's binding: in `VaultTest() is Vault(5, 3)`, `bump` reads `offset` as `3`.
- Outside a test contract, private visibility is unchanged.

## Expected failures

`@fails("message")` on a test expects it to fail at the `require` with that message:

- It takes exactly one string and appears at most once, on a test function only.
- The message must name exactly one `require` statement that the test runs, in its body or in a function it calls, directly or through others. A message no such statement has is an error that `--check` reports. Two statements with that message in the test's script, also in different files, are an error when the test compiles; give the one the test expects to fail a message of its own. A statement compilation leaves out, such as one after a `return`, does not count.
- The statement may run more than once, through repeated calls or unrolled loops; a failure at any of its runs satisfies `@fails`. It must be in the test's script: one compilation leaves out, such as one after a `return`, is an error when the test compiles. One the script holds but never reaches, as in `if (false) { ... }`, compiles, and the test fails when it runs.
- A builtin that verifies inside, such as `checkSigFromStackVerify` or `tweakVerify`, fails at its own `OP_VERIFY`, which is no `require`'s check, so its failure never satisfies `@fails`. The `require` around it can still fail on the rest of its condition, as `require(checkSigFromStackVerify(sig, key, msg) && flag, "m")` does when `flag` is false.

The test then passes only when the VM fails with a verify error at that statement's `OP_VERIFY`. It fails when the script succeeds, when another `require` fails first, when the VM fails with another error there, or when evaluating the condition fails, as an out-of-range index does.

## Cases

`@case(value, ...)` on a test gives its parameters one set of values, and a test takes any number of them:

```arkade
@case(100, 5000, 50)
@case(0, 5000, 0)
@case(-100, 5000, -50)
test function calculates(int amount, int bps, int want) {
    require(Fees.calculate(amount, bps) == want);
}
```

- A case has one value for each parameter, in order, written as a base's argument is: a literal, a constant, or operators on them, and for an array or struct parameter a literal of them, as `@case([1, 2], Policy { cap: 5, fee: BASIS / 2 })`. It reads no parameter and nothing of the transaction.
- Each value has the parameter's type, with a `bytes20` or `bytes32` of exactly that width. One that does not is reported at the part that is wrong, by its path, as `xs[1]` or `policy.cap`.
- With `@fails`, every case must fail at the named `require`.
- The cases are data for the runner: the script is compiled once and each case is its witness. A runner runs every case and may still supply values of its own.

## Assumptions

`assume(condition);` in a test states what its inputs must satisfy for the test to mean anything:

```arkade
test function division_round_trips(int x, int y) {
    assume(y != 0);
    require(x / y * y + x % y == x);
}
```

- A run whose inputs break an `assume` is discarded: it neither passes nor fails. A runner that generates inputs draws another set, and a `@case` that breaks one is an error in the case, reported as a failure.
- It takes one `bool` and no message, and is a statement only in a `test function`. A helper states its preconditions with `require`.
- It compiles as a `require` does, to the condition and an `OP_VERIFY`, which the artifact lists in `tests[].assumes`.
- An `assume` that rejects most inputs makes generated runs slow or impossible, so prefer a property over all inputs, or shape the inputs in the test, as `int d = y * y + 1;`.

## How a test compiles

A test compiles to an Arkade Script with the usual lowering, inlining and [stack ABI](../artifact.md#arkade-script-stack-abi), its parameters as its inputs. Test scripts are never optimized, so the arithmetic, comparisons and checks a test and its helpers compute run on the VM: `calculate(100, 5000)` executes its `OP_MUL` and `OP_DIV`. Lowering still resolves what it needs at compile time, such as a constant array index, so `values[1 + 1]` reads the element without an `OP_ADD`. Each `require` keeps its own `OP_VERIFY`, the last one included, in source order across helper calls, and the script ends with `OP_1`. Constant declarations, loop bounds, literal-only builtin arguments and known out-of-range indexes are still checked when the test compiles, and so are the VM's element and stack limits. The script size check counts each constructor placeholder at its shortest push, so a runner checks the instantiated script against the VM's size limit.

## What the runner supplies

A test passes when its Arkade Script, run as an input's Arkade Script, succeeds within the default compute limits with a clean stack and a true result, or, with `@fails`, fails as above. The runner supplies:

- the test's inputs as the witness: each of its [cases](#cases), and values of its own, fixed or fuzzed. A failed `require` never discards a fuzzed input: state a property's precondition with [`assume`](#assumptions), or write it as an implication, as `bump_is_monotonic` does;
- the test contract's constructor values, or the contract's for an inline test, in place of its placeholders, and the output key of each contract a `<CONTRACT:...>` placeholder names, from the child artifact whose `codeHash` `contracts` pins;
- the transaction the script runs in, which `tx` and `this` read.
