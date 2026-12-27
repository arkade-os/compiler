# Functions and statements

## Kinds of function

```solidity
function name(<params>) { ... }                // Arkade Script function: an Arkade transaction entrypoint
batchable function name(<params>) { ... }      // Arkade Script function that also runs in a proof
private function name(<params>) { ... }        // Void helper
private function name(<params>) bool { ... }   // Helper with a typed result
static function name(<params>) int { ... }     // Helper without access to constructor state
function name(<params>) tapscript { ... }      // L1 tapleaf, plain Bitcoin Script
virtual function name(<params>);               // Declaration without a body, in an abstract contract
virtual function name(<params>) { ... }        // A body a contract extending this abstract one may replace
override function name(<params>) { ... }       // Implements a declaration or replaces an inherited virtual body
override(A, B) function name(<params>) { ... } // Overrides one inherited along `is` paths from bases A and B
test function name(<params>) { ... }           // Unit test, compiled only with `arkadec --tests`
```

[Abstract contracts](modules.md#abstract-contracts) covers declarations, `virtual`, `override` and how a contract inherits functions. [Unit tests](testing.md) covers `test` functions, which are neither entrypoints nor helpers and cannot be called.

Public functions define entrypoints:

- **Arkade Script functions** have no modifier, or only `batchable`, `virtual` or `override`, and define transaction entrypoints.
- **Tapscript functions** define L1 leaves; see [Tapscript functions](tapscript.md).

Private and static functions are [helpers](#helpers); a private function is also spent through any [tapscript that tweaks a key to it](#private-functions-with-a-spend-group). Functions can be declared in any order; call graphs must be acyclic.

- An Arkade Script function cannot declare a return type or be called.
- Every parameter of an Arkade Script function or helper, and every tapscript input, must be read; an unread one is an error (see the `unused-variable` [lint](../lints.md)).

## Spend groups

An Arkade Script function and its tapscript functions form one spend group. Its tapscript functions are:

- a tapscript function whose name matches it;
- a tapscript function that tweaks a key to it.

The group keeps a synthesized `checkSig(operatorSig, tweak(operator, name))` leaf unless one of those tapscripts has no CSV delay. An offchain spend sets nSequence final, so a CSV leaf is never an offchain path. It sits beside the synthesized leaf, which keeps the Arkade Script reachable offchain.

A tapscript that tweaks nothing is a standalone leaf, which is how unilateral exits are written.

### Private functions with a spend group

A `private function` that a tapscript tweaks a key to gets a spend group too, with its own Arkade Script and its parameters as witness inputs. It never gets a synthesized leaf, so only the tapscripts that tweak to it spend it. Use one for an Arkade Script that is safe only behind its leaf's hashlock, timelock or signatures:

```solidity
private function payReceiver() { ... }

function claim(bytes32 preimage, signature operatorSig) tapscript {
    require(sha256(preimage) == hash);
    require(checkSig(operatorSig, tweak(operator, payReceiver)));
}
```

- It cannot declare a return type or use `return`.
- It can still be called, and the calls inline as usual.
- Static functions cannot be tweaked to.

## Proofs and `batchable`

The operator runs an Arkade Script to cosign an Arkade transaction, and also to check a proof: a signed message about virtual outputs, such as one that registers them for a batch. A script written for a transaction can be unsafe in a proof, so by default every Arkade Script rejects one. The compiler starts the script of each spend group with the check that this statement makes, so do not write it yourself:

```solidity
require(!tx.proof.has("type"));
```

Mark a function `batchable` to leave the check out. It then runs in a proof as well as for a transaction:

```solidity
batchable function spend(signature userSig) {
    require(checkSig(userSig, user));
}
```

- **When to mark one.** Mark a function that is safe in a proof: one that checks a transaction signature of whoever may move the output, or one that checks the proof itself, as [`requireRenewal()`](builtins.md#renewal) does. A contract with offchain paths, none of which accepts a proof, gets the `no-batchable-path` [lint](../lints.md), since its output cannot be renewed before it expires.
- **Every proof type.** A `batchable` function accepts every type of proof, not only `register`. One that checks no signature must require `tx.proof.field("type") == "register"`, as `requireRenewal()` does.
- **Reading the proof.** A function with its own Arkade Script that reads `tx.proof` or calls `requireRenewal()`, itself or in a helper, library function or `super` call it reaches, must be `batchable`. The helper needs no marker.
- **Private functions.** A private function that a tapscript tweaks a key to has the check too, unless it is `batchable`. Calls inline a body without it.
- **Syntax.** `batchable` comes first in a declaration, as in `batchable virtual private function f()`. It is an error where it can have no effect: on a tapscript, library, static or `test` function, on a function that returns a value, and on a private function that no tapscript of its contract tweaks a key to, unless that function is `virtual` or an `override`.

The check takes 9 bytes and does not count as the `require` every path needs. It comes first under `--no-optimize`; the optimizer may move it among the function's own checks. It relies on every proof message having a `type`, which the operator's parser ensures, because a script sees a field missing from a proof the same way as no proof at all.

## Every path must `require`

Every spend path, including those of a private function with a spend group, must contain at least one `require`, directly or through a helper that enforces a requirement on every path. A path through an `if` without `else`, or through an `else` with no `require`, is rejected as a bare path unless a `require` before or after the `if` covers it.

## Helpers

Private functions are helpers called from Arkade Script functions and other private helpers in the same contract. Calls inline into the caller's script.

| Helper | Sees |
|---|---|
| `private function` | Its own parameters and locals, plus immutable constructor state |
| `static function` | Only its own parameters, locals, and compile-time constants |

- Static helpers can call other static helpers and are accessible through imports.
- Both kinds use the same inlining and return rules.
- Arguments are evaluated once, left to right, and passed by value. Modifying a parameter changes the helper's local copy.

### Return values

- A helper's return type follows its parameter list and can be a scalar, fixed-size array, or struct.
- Every path through a value-returning helper must return a compatible value, and each call's result must be used.
- Void helpers use `return;` or fall through. `return` is allowed only in helpers without a spend group.
- Early returns exit the helper and resume the caller.
- To enforce a boolean result, use `require(predicate(...));`.

```solidity
contract Minimum(int minimum) {
    private function sufficient(int amount) bool {
        return amount >= minimum;
    }

    function spend(int amount) {
        require(sufficient(amount));
    }
}
```

## Statements

Arkade Script function bodies accept these statements. Tapscript bodies are more restricted; see [Tapscript functions](tapscript.md).

```solidity
require(<expr>);
require(<expr>, "message");
let x = <expr>;                    // inferred type
int fee = amount / 100;            // declared type
int result;                       // no value or stack slot until assignment
Policy p = { primary: {...}, limits: [1, 2], exitDelay: 10 };
let q = Point { x: 1, y: 2 };      // named struct literal
int[3] scale = [1, 2, 3];
x = <expr>;                        // reassignment keeps the declared type
scale[x + 1] = 10;                 // runtime index with bounds checking
p.primary.weight = 5;
if (<expr>) { ... } else if (<expr>) { ... } else { ... }
for (i, item) in arr { ... }       // unrolled at compile time
for (COUNT) { ... }                // COUNT is a positive compile-time int expression
for (i) in START..END { ... }      // i is START, START + 1, ..., END - 1
check(amount);                     // void helper call
Fees.check(amount);                // void library function call
```

- Each live binding has a unique name.
- Constructor parameters are immutable.
- `if` conditions must be `bool`.
- A `require` message emits nothing into the script; it appears only in the [debug file](../artifact.md#debug-file). Tapscript functions drop it.
- `for (i, item) in arr` evaluates a helper result or literal `arr` once, and checks a runtime index when the loop starts. Each use of `item` reads `arr[i]` as it currently is, so writes to `arr` in the body are seen.
- `for (i) in START..END` binds only the read-only `int` index, a literal in each unrolled copy. `START` and `END` are non-negative compile-time int expressions with `START < END`; `END` is exclusive. A range is valid only there, and `for (i) in arr` or `for (i, item) in START..END` is an error.
- A loop that runs zero times, such as `for (0)` or `for (i) in N..N`, is a compile error, because its body and every check in it would be silently dropped.
- A loop may unroll at most 10,000 iterations, counting the loops nested in it and in the helpers it calls, so `for (101) { for (100) { ... } }` is a compile error.

### Declaring without a value

Typed locals may omit the initializer: `int result;`, `Policy policy;`, or `int[3] values;`. Inferred `let` bindings still require an initializer.

- A declaration emits no assembly. The first assignment binds the computed value directly, without zero filling or replacing a placeholder.
- Every read must follow initialization on all paths that reach it.
- Both continuing branches of an `if` must initialize the binding.
- Separate conditions are checked independently, even if their predicates match.
- Arrays and structs must first receive a whole value before their fields or elements can be read or reassigned. Their static `.length` is available before initialization.
