# Superopt

`superopt` learns peephole rewrites for Arkade Script by exhaustive search. It is an offline
tool in `tools/superopt`: the compiler never runs it, and a rewrite it finds reaches the
compiler only when someone adds it to a rule table in `src/back/arkade_script/rules/`.

It is a Cargo workspace of its own, so the compiler's builds, tests and CI leave it out.
`tools/superopt/check.sh` says whether it still agrees with the compiler and the VM: it runs
the tool's tests, which prove every rule of the compiler's tables in its domain, and replays the
interpreter's results on the Arkade VM. Run it after changing a rule table or an opcode
the tool models. It needs Z3 and Go.

```bash
cargo run --release --manifest-path tools/superopt/Cargo.toml -- learn --max-len 3
cargo run --release --manifest-path tools/superopt/Cargo.toml -- check "OP_0 OP_ADD" ""
cargo run --release --manifest-path tools/superopt/Cargo.toml -- optimize "OP_2 OP_PICK OP_2 OP_PICK"
cargo run --release --manifest-path tools/superopt/Cargo.toml -- harvest examples/*/*.ark tests/e2e/contracts/*.ark
cargo run --release --manifest-path tools/superopt/Cargo.toml -- gap examples/*/*.ark tests/e2e/contracts/*.ark
```

- `learn` lists every rewrite from a script of at most `--max-len` bytes to a shorter one, and
  the shortest scripts that always fail. `--consts` names the constants the scripts may push.
  `--rust` prints the rewrites made of opcodes alone as `rules!` entries.
- `check` reports the weakest domain in which the second script can replace the first, and a
  stack that tells them apart in each domain where it cannot.
- `optimize` searches for the shortest replacement of one script in each domain.
- `harvest` compiles contracts and counts where the learned rewrites match the Arkade Script of
  their functions, so the rewrites worth adding to the compiler come first. A file ending in
  `.asm` is read as assembly instead, which is how to measure a script the compiler did not
  build. A rewrite never spans a token `superopt` does not model, such as `OP_IF`. Each
  domain ends with the bytes its rewrites leave, and the bytes the proven ones among the listed
  rewrites leave. It learns scripts one byte shorter than `--max-len` and judges only the
  windows of `--max-len` bytes that the scripts hold or that rewriting them passes through, so
  it reaches a byte further than `learn` in the same time and rewrites the scripts as the full
  table would. A rewrite listed `0x` matches only once another has been applied.

- `gap` measures how far each straight-line block of the Arkade Script, split at `OP_IF`,
  `OP_ELSE` and `OP_ENDIF`, is from the fewest bytes that leave the same stack and apply the
  same opcodes to the same items, in any order. Every opcode but the stack moves is an unknown
  function, commutative where the compiler says so, so the optimum uses no algebra. An A*
  search over moves, pushes and those applications finds it, and checks the program it reports
  by running it symbolically. A block whose search stores `--budget` states reports the best
  program found and a lower bound instead, which caps the memory a block takes. A placeholder counts as one byte and is pushed no more
  often than the block pushes it. Blocks over 40 steps, or holding an opcode of no fixed stack
  effect such as `OP_TUNNEL` or a computed `OP_PICK` depth, are skipped and counted.

`learn`, `harvest` and `gap` take `--jobs` for the number of threads to search and prove on. The
output is the same for any number.

They also take `--record FILE`, which appends the proven rewrites of the run to the file, one
a line, and leaves out a rewrite whose left side the file already holds. `learn` only proves
with `--prove`, and `harvest` only proves the rewrites it matched. `tools/superopt/rewrites.txt`
is such a file, kept from runs over the example contracts.

`emit FILE` proves each rewrite of such a file again and prints it as a whole `rules!` table.
A rewrite the peephole cannot apply anywhere is commented with why, and one whose left side the
compiler's tables hold is left out, so a reviewed rule moves to those tables by hand.

A script is opcodes and pushes, spelled as the compiler's assembly spells them: a number in
decimal, other bytes as `0x` and hex digits. A push of an item that an opcode pushes is that
opcode, as the VM requires. A rewrite saves bytes, so a push costs its length and the one to
three bytes that announce it.

A placeholder such as `<pk>` is a push of an item nobody knows yet: any item of up to 520 bytes,
the same wherever the name repeats. Its size is unknown too, so it counts as one byte and a
rewrite never pushes a placeholder more often than the script it replaces. Learned rewrites
number their placeholders in the order they appear, `<0> <1> OP_SWAP` to `<1> <0>`, and match
any names. The test stacks give each placeholder twelve kinds of item; the VM replay does not
cover placeholders.

## What it models

Pushes, stack shuffles, BigNum arithmetic, comparisons, `OP_CAT`, `OP_SIZE`, verification, slices
(`OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`), `OP_REVERSEBYTES`, the bitwise opcodes, `OP_BIN2NUM`,
`OP_NUM2BIN`, the five hashes, and the reads of the transaction's version, locktime, id, weight,
inputs, outputs, extension packets and asset groups: the opcodes in `tools/superopt/src/vm.rs`
and `tools/superopt/src/assets.rs`. It does not model `OP_IF`, the alt stack, signatures or
`OP_DEPTH`, and it only considers scripts that read at most six stack items at depths that do not
depend on the items. A script that pushes an `OP_PICK`, `OP_ROLL` or `OP_PUT` depth of up to 64
gets test stacks deep enough for it, which slows the search down; the stacks leave room for
three more items, so a script that drops more before such a read is reported as too deep.

Scripts run in sixteen transactions built from edge values. Most carry an extension output with
asset groups and other packets, serialized as the operator parses them, and some of their inputs
come from an Arkade transaction with packets of its own. Test stacks also hold items of the
transaction, the assets it moves under the indexes that hold them, small indexes and hashes of
their own items, since chance rarely or never produces any of these.

The interpreter is checked against the Arkade VM: `tools/superopt/check.sh` replays every modelled
opcode and random scripts on boundary stacks and requires the same result.

## When two scripts are equivalent

A script can replace another when, on every stack that holds the items the original reads:

- both fail or both succeed;
- when they succeed, they leave the same stack;
- the replacement reads no deeper than the original.

Every failure counts as the same result, so a rewrite may change which opcode fails. A rewrite
assumes the original does not underflow: on a shallower stack the original fails and the
replacement may not. The number of items a replacement adds to the stack peak is reported, since
the VM limits the stack to 1000 items.

## Domains

A rewrite is listed under the weakest assumption about the items it reads:

| Domain | The items are | Example |
| --- | --- | --- |
| `bytes` | anything | `OP_SWAP OP_SWAP` is nothing |
| `num` | minimally encoded numbers | `OP_0 OP_ADD` is nothing; an addition rejects other items |
| `int` | numbers whose results stay under 520 bytes | `OP_1ADD OP_1SUB` is nothing |
| `bool` | 0 or 1 | `OP_0NOTEQUAL` is nothing |

Only `bytes` rewrites are safe wherever the window appears. The others need the compiler to know
what the items are.

## Proven and tested

Each rewrite has one of three statuses:

- **Proven by moves.** Both sides only move items. Such scripts never inspect an item, so
  agreement on one stack of different items holds for all stacks.
- **Proven by z3.** `tools/superopt/src/prove.rs` runs both sides on symbolic items and asks the
  Z3 solver for items on which one side fails and the other does not, or the stacks differ. No
  such items means the rewrite holds for every stack. `check`, `optimize` and `harvest` always
  ask; `learn` asks with `--prove`. Z3 must be on the path (`brew install z3`); without it the
  rewrite stays tested.
- **Tested.** The sides agree on 2048 stacks per domain, including the largest numbers,
  non-minimal encodings and equal operands. A tested rewrite is a candidate; do not add it to
  the compiler. One that reads the transaction is weaker still: it only has to agree on sixteen
  transactions, so `OP_INSPECTNUMINPUTS OP_1 OP_GREATERTHAN` passes for `OP_INSPECTNUMINPUTS
  OP_2DIV` because none has four inputs, and `OP_REVERSEBYTES OP_INSPECTASSETGROUPASSETID`
  passes for `OP_INSPECTASSETGROUPASSETID` because none has the 129 groups it takes for a
  two-byte index to be valid.

A proof by z3 reports the least it had to assume: which items must be numbers or 0 and 1, and
whether results are taken to fit in an item. The compiler knows the types of the items it
emits, so a rewrite that needs one item to be a number can be applied where that item is an
`int`.

The solver sees items as opaque values with a numeric reading, a size and a truth value, and
only the facts about them that `prove.rs` asserts. Every such fact must hold in the VM. Hashes
and reads of the transaction, its packets and its assets are unknown functions with known sizes
and ranges. The tests also prove every rule of the compiler's own tables, and the laws
the IR translation validator in `src/back/stack_machine/validation.rs` normalizes terms by, each with a
side condition shown necessary by a stack the interpreter tells apart.

`OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGFROMSTACK` exist only in the solver's model,
as unknown functions of the items they pop and of the transaction. The interpreter does not run
them, so `learn` never proposes a rewrite over them and nothing checks their model against the
VM. The model does not count the signature budget, so a proof may remove a signature check but
says nothing about adding one.

The model covers `OP_INSPECTASSETGROUPNUM`, `OP_INSPECTASSETGROUPSUM` and `OP_INSPECTASSETGROUP`
only when the source they pop is a constant, and `OP_INSPECTASSETGROUP` only for outputs, since
an input pushes one item more when an intent spends it. It does not model `OP_IFDUP` or a
computed `OP_PICK`, `OP_ROLL` or `OP_PUT` depth, and it may give up on products and quotients of
two unknowns.

Two tests keep the model honest. No candidate that the test stacks refute may be proven. And
the facts must admit what the VM does: for the vectors that `tools/superopt/check.sh` replays on the VM,
with every item pinned to its real value, the solver must find the VM's result possible.
`SUPEROPT_AUDIT_EVERY=1` checks every vector instead of one in a hundred, and
`SUPEROPT_AUDIT_LEN=3` refutes candidates up to three bytes.

A third test drops and negates each fact in turn and requires some other test to fail. The
mutants no test catches are listed in `UNDETECTED` in `tools/superopt/src/prove.rs`: a fact
there is unused or untested.
