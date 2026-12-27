//! The compiler's driver: loads a program, checks it, and runs code generation on the entry
//! contract and the contracts it instantiates.

use std::collections::BTreeMap;
use std::path::Path;

use crate::diagnostics::Diagnostic;
use crate::products::artifact::ContractJson;

pub(crate) mod analysis;
pub(crate) mod codegen;
mod link;

pub use analysis::Analysis;
pub(crate) use analysis::{analyze, analyze_file};

pub fn compile(source_code: &str) -> Result<ContractJson, String> {
    compile_sources(
        "main.ark",
        &BTreeMap::from([("main.ark".to_string(), source_code.to_string())]),
        crate::CompileOptions::default(),
    )
}

pub(crate) fn check_sources(entry: &str, files: &BTreeMap<String, String>) -> Vec<Diagnostic> {
    analyze(entry, files, false).check(Default::default())
}

pub(crate) fn compile_sources(
    entry: &str,
    files: &BTreeMap<String, String>,
    options: crate::CompileOptions,
) -> Result<ContractJson, String> {
    analyze(entry, files, false).compile_message(options)
}

pub(crate) fn compile_file(
    path: &Path,
    options: crate::CompileOptions,
) -> Result<ContractJson, String> {
    analyze_file(path, &[], false).compile_message(options)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::diagnostics::{Diagnostic, Severity};

    fn check_one(source: &str) -> Vec<Diagnostic> {
        let files: BTreeMap<_, _> = [("main.ark".to_string(), source.to_string())].into();
        super::check_sources("main.ark", &files)
    }

    #[test]
    fn valid_contract_has_no_diagnostics() {
        let source = "contract Vault(pubkey owner) {\n  batchable function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        assert_eq!(check_one(source), vec![]);
    }

    #[test]
    fn three_independent_errors_yield_three_diagnostics() {
        let source = "contract Bad(pubkey owner, pubkey owner) {\n  function spend(signature sig, signature sig) { require(checkSig(sig, owner)); }\n  function spend(signature s) { require(checkSig(s, owner)); }\n}\n";
        let diagnostics = check_one(source);
        assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
        assert!(diagnostics.iter().all(|d| d.severity == Severity::Error));
        assert!(diagnostics.iter().any(|d| d
            .message
            .contains("duplicate constructor parameter 'owner'")));
        assert!(diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate function name 'spend'")));
        assert!(diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate parameter 'sig'")));
    }

    #[test]
    fn semantic_diagnostics_carry_a_precise_byte_span() {
        let source = "contract V(pubkey owner) {\n  function spend(signature sig) { require(checkSig(sig, owner)); }\n  function spend(signature s) { require(checkSig(s, owner)); }\n}\n";
        let diagnostics = check_one(source);
        let duplicate = diagnostics
            .iter()
            .find(|d| d.message.contains("duplicate function name"))
            .expect("duplicate function name diagnostic");
        let span = duplicate.span.expect("semantic diagnostics carry a span");
        assert!(
            span.start < span.end,
            "span must be a real range, not a point"
        );
        assert_eq!(&source[span.start..span.end], "spend");
    }

    #[test]
    fn syntax_error_has_a_span_and_a_plain_message() {
        let source = "contract Vault(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner))\n  }\n}\n";
        let [diagnostic]: [_; 1] = check_one(source).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.message, "expected ';'");
        let span = diagnostic.span.expect("syntax errors carry a span");
        assert!(span.start < span.end, "span must cover at least one byte");
        assert!(span.end <= source.len());
    }

    #[test]
    fn syntax_error_spans_cover_a_whole_character_even_at_end_of_input() {
        for (source, expected) in [
            ("contract V(pubkey o) {\n  function f(signature s) {\n    require(checkSig(s, o)) é\n  }\n}\n", "é"),
            ("contract A(pubkey o) {\n", "{"),
        ] {
            let [diagnostic]: [_; 1] = check_one(source).try_into().unwrap();
            let span = diagnostic.span.expect("syntax errors carry a span");
            assert_eq!(source.get(span.start..span.end), Some(expected), "{source:?}");
        }
    }

    #[test]
    fn a_library_is_checked_directly_without_a_wrapper() {
        let library = "library Rules {\n  function preservesValue() {\n    require(tx.outputs[0].value >= tx.inputs[0].value);\n  }\n}\n";
        let files: BTreeMap<_, _> = [("lib/rules.ark".to_string(), library.to_string())].into();
        assert_eq!(super::check_sources("lib/rules.ark", &files), vec![]);

        let broken = library.replace("tx.inputs[0].value", "missing");
        let files: BTreeMap<_, _> = [("lib/rules.ark".to_string(), broken)].into();
        let [diagnostic]: [_; 1] = super::check_sources("lib/rules.ark", &files)
            .try_into()
            .unwrap();
        assert_eq!(diagnostic.file, "lib/rules.ark");
        assert!(
            !diagnostic.message.contains("__arkade_lsp_check__"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn check_reports_an_entry_not_present_in_files_instead_of_going_silent() {
        let files: BTreeMap<_, _> = [("main.ark".to_string(), "irrelevant".to_string())].into();
        let [diagnostic]: [_; 1] = super::check_sources("missing.ark", &files)
            .try_into()
            .unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(
            diagnostic.message.contains("missing.ark"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn dependency_warnings_are_reported_in_the_dependency() {
        let main = "import \"other.ark\";\ncontract V(pubkey owner) {\n  batchable function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let other = "contract Other(pubkey owner, int unused) {\n  batchable function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let files: BTreeMap<_, _> = [
            ("main.ark".to_string(), main.to_string()),
            ("other.ark".to_string(), other.to_string()),
        ]
        .into();
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(diagnostic.file, "other.ark");
        assert!(
            diagnostic.message.contains("'unused'"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn a_dependency_failure_is_located_in_the_dependency() {
        let main = "import \"lib.ark\";\ncontract V(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let broken_lib = "library L {\n  function helper() {\n    require(missing);\n  }\n}\n";
        let files: BTreeMap<_, _> = [
            ("main.ark".to_string(), main.to_string()),
            ("lib.ark".to_string(), broken_lib.to_string()),
        ]
        .into();
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.file, "lib.ark");
        let span = diagnostic
            .span
            .expect("dependency diagnostics carry a span");
        assert_eq!(&broken_lib[span.start..span.end], "missing");

        let error = super::compile_sources("main.ark", &files, Default::default()).unwrap_err();
        assert!(
            error.starts_with("lib.ark: validation error: line 3, column 13: "),
            "{error}"
        );
    }

    #[test]
    fn a_dependency_syntax_failure_keeps_its_file_and_span() {
        let files = BTreeMap::from([
            (
                "main.ark".into(),
                "import \"lib.ark\"; contract C() { function spend() { require(true); } }".into(),
            ),
            ("lib.ark".into(), "// é 🐴\nlibrary Broken(".into()),
        ]);
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.file, "lib.ark");
        assert_eq!(diagnostic.severity, Severity::Error);
        let span = diagnostic.span.unwrap();
        assert_eq!(&files["lib.ark"][span.start..span.end], "(");
        let error = super::compile_sources("main.ark", &files, Default::default()).unwrap_err();
        assert!(error.starts_with("lib.ark: Parse error:"), "{error}");
    }

    #[test]
    fn a_dependency_loader_failure_keeps_its_file() {
        let files = BTreeMap::from([
            (
                "main.ark".into(),
                "import \"lib.ark\"; contract C() { function spend() { require(true); } }".into(),
            ),
            (
                "lib.ark".into(),
                "library AssetId { function value() int { return 1; } }".into(),
            ),
        ]);
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.file, "lib.ark");
        assert_eq!(diagnostic.message, "contract name 'AssetId' is reserved");
        let span = diagnostic.span.unwrap();
        assert_eq!(&files["lib.ark"][span.start..span.end], "AssetId");
    }
}
