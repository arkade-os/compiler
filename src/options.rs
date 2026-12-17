//! The settings a caller passes to one compiler run.

/// Per-call compiler settings. Optimizations are enabled by default. Outside this crate, start
/// from `CompileOptions::default()` and set the fields to change. A field missing from
/// deserialized options takes its default.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct CompileOptions {
    /// Fold constant expressions, remove static branches, and optimize Arkade assembly.
    pub optimize: bool,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self { optimize: true }
    }
}
