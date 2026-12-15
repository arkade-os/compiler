//! The Arkade VM's limits on a script and its stacks.

/// Data and alt stack items the VM allows at once (`txscript.MaxStackSize`).
pub(crate) const MAX_STACK_ITEMS: usize = 1000;
/// Bytes the VM allows in a script (`txscript.MaxScriptSize`).
pub(crate) const MAX_SCRIPT_SIZE: usize = 10_000;
/// Bytes the VM allows in one stack element (`txscript.MaxScriptElementSize`).
pub(crate) const MAX_ELEMENT_SIZE: usize = 520;
/// Times the emulator's default compute limits let one input's script execute `OP_CHECKSIG`, and
/// separately `OP_CHECKSIGVERIFY` (`arkade.DefaultComputeLimits`). Operators configure their own
/// budgets and the compiler enforces none; it only spreads signature checks to fit this one.
pub(crate) const DEFAULT_SIGNATURE_CHECKS: usize = 50;
