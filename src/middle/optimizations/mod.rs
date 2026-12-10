//! Rewrites of IR into IR that keep what each function accepts, applied in the order below.

mod dce;
pub(crate) mod eval;
mod fold;
mod gvn;
mod split_checks;

use crate::middle::ir::Module;
use crate::CompileOptions;

impl Module {
    /// The entry functions, each with every call inlined and the passes `options` asks for.
    #[cfg(test)]
    pub(crate) fn passes(&self, options: CompileOptions) -> Module {
        self.inline().optimize(options)
    }

    /// The passes after inlining that `options` asks for.
    pub(crate) fn optimize(&self, options: CompileOptions) -> Module {
        match options.optimize {
            true => self.fold().dce().gvn().split_checks(),
            false => self.split_checks(),
        }
    }
}
