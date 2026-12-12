//! Limits the language sets on one function, apart from the VM's own.

/// Iterations a loop and the loops nested in it may unroll, checked before unrolling. An
/// iteration can emit no bytes, so `MAX_SCRIPT_SIZE` alone does not bound the work.
pub(crate) const MAX_LOOP_ITERATIONS: usize = 10_000;
/// Bounds the work and memory of compiling one function: ten expressions per iteration at the
/// loop limit, and about nine times the largest function in the corpus.
pub(crate) const MAX_EXPANDED_EXPRESSIONS: usize = 100_000;
/// Helpers a call may nest, as rustc's `recursion_limit` bounds the compiler's own recursion. A
/// release build compiles this depth within a thread's default 2 MiB and overflows it near 1000.
pub(crate) const MAX_CALL_DEPTH: usize = 256;
/// How deep a function may nest once its helpers are inlined, as building the AST and every
/// later pass recurse once per level. A bracket or block costs `BRACKET_COST` and each operator of a
/// chain one, the cost on the stack of a level of each: either at the limit takes under 1.5 MiB
/// in a release build, within a thread's default 2 MiB.
pub(crate) const MAX_NESTING_COST: usize = 1200;
pub(crate) const BRACKET_COST: usize = 6;
