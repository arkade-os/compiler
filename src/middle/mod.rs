//! The middle end: the IR, lowering the program into it, the analyses of it and the
//! optimizations over it.

pub(crate) mod analysis;
pub(crate) mod ir;
pub(crate) mod lowering;
pub(crate) mod optimizations;
