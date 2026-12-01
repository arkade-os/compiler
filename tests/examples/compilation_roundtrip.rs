//! Generalized compilation roundtrip tests.
//!
//! Each test in this file compiles one of the canonical `.ark` example files and
//! asserts output invariants that must hold for every well-formed contract:
//!
//! - `contractName` is non-empty.
//! - `functions` (spend groups) array is non-empty.
//! - Every leaf has non-empty `asm` and non-empty `witness`.
//! - Every present `arkade` script has non-empty `asm` and a source map of
//!   increasing runs inside it, and the debug file lists exactly those groups.
//! - Every group has at least one leaf.
//!
//! These tests catch regressions where the compiler silently emits structurally
//! broken output without failing.

use arkade_compiler::{analyze_file, compile_file};
use std::fs;
use std::path::PathBuf;

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn compile_example(filename: &str) -> arkade_compiler::models::ContractJson {
    let path = examples_dir().join(filename);
    compile_file(path).unwrap_or_else(|e| panic!("failed to compile {filename}: {e}"))
}

/// Assert every structural invariant on a compiled `ContractJson`.
fn assert_output_invariants(output: &arkade_compiler::models::ContractJson, filename: &str) {
    assert!(
        !output.name.is_empty(),
        "{filename}: contractName must not be empty"
    );

    assert!(
        !output.functions.is_empty(),
        "{filename}: functions (spend groups) array must not be empty"
    );

    let debug = output.debug_info();
    for group in &output.functions {
        assert!(
            !group.leaves.is_empty(),
            "{}: group '{}' must have at least one leaf",
            filename,
            group.name
        );
        if let Some(arkade) = &group.arkade {
            assert!(
                !arkade.asm.is_empty(),
                "{}: group '{}' Arkade Script must have non-empty ASM",
                filename,
                group.name
            );
            assert!(
                !arkade.source_map.is_empty(),
                "{}: group '{}' Arkade Script must have a source map",
                filename,
                group.name
            );
            let mut previous_end = 0;
            for range in &arkade.source_map {
                assert!(
                    previous_end <= range.asm[0]
                        && range.asm[0] < range.asm[1]
                        && range.asm[1] <= arkade.asm.len()
                        && range.start <= range.end,
                    "{}: group '{}' has a malformed source map range {:?}",
                    filename,
                    group.name,
                    range
                );
                previous_end = range.asm[1];
            }
        }
        assert_eq!(
            debug["functions"].get(&group.name).is_some(),
            group.arkade.is_some(),
            "{}: group '{}' must be in the debug file exactly when it has an Arkade Script",
            filename,
            group.name
        );
        for leaf in &group.leaves {
            assert!(
                !leaf.asm.is_empty(),
                "{}: group '{}' leaf '{}' must have non-empty ASM",
                filename,
                group.name,
                leaf.name
            );
            assert!(
                !leaf.witness.is_empty(),
                "{}: group '{}' leaf '{}' must have non-empty witness",
                filename,
                group.name,
                leaf.name
            );
        }
    }

    // Output must contain no output-invariant-error warnings (would indicate compiler bug)
    let invariant_errors: Vec<&str> = output
        .warnings
        .iter()
        .filter(|w| w.contains("output-invariant-error"))
        .map(|w| w.as_str())
        .collect();
    assert!(
        invariant_errors.is_empty(),
        "{filename}: compiler self-check found output invariant errors: {invariant_errors:?}"
    );
}

#[test]
fn fingerprint_identifies_artifact_content() {
    let source = "contract Ident(int x) { function spend() { require(x == 1); } }";
    let first = arkade_compiler::compile(source).unwrap();
    let second = arkade_compiler::compile(source).unwrap();
    assert_eq!(first.compiler.as_ref().unwrap().name, "arkadec");
    let fingerprint = first.fingerprint.as_deref().unwrap();
    assert!(fingerprint.starts_with("sha256:") && fingerprint.len() == 71);
    let mut pinned = first.clone();
    pinned.fingerprint = None;
    pinned.updated_at = None;
    let sha256_of = |bytes: &[u8]| {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(bytes);
        format!(
            "sha256:{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    };
    let digest = |artifact: &arkade_compiler::ContractJson| {
        sha256_of(&serde_json::to_vec(artifact).unwrap())
    };
    assert_eq!(digest(&pinned), fingerprint);
    // `codeHash` hashes the name-free canonical copy, pinned here exactly.
    let single_sig = arkade_compiler::compile("contract SingleSig(pubkey user) {\n  function spend(signature userSig) { require(checkSig(userSig, user)); }\n}\n").unwrap();
    let canonical = r#"{"formatVersion":1,"contractName":"","constructorInputs":[{"name":"$0","type":"pubkey"}],"functions":[{"name":"$0","arkade":{"inputs":[{"name":"$0","type":"signature"}],"asm":["<$0>","OP_CHECKSIG"]},"leaves":[{"name":"$0","witness":[{"name":"$0","type":"signature","encoding":"schnorr-64","injected":true}],"asm":["<OPERATOR_KEY:$0>","OP_CHECKSIG"]}]}]}"#;
    assert_eq!(
        single_sig.code_hash.as_deref(),
        Some(sha256_of(canonical.as_bytes()).as_str())
    );
    // This value pins the artifact's exact serialization, including field order, with the
    // compiler version fixed so releases leave it unchanged.
    pinned.compiler.as_mut().unwrap().version = "0.0.0".into();
    assert_eq!(
        digest(&pinned),
        "sha256:7d5202a2912d27e3bb85c10cd4f3a0b6b84431ab3296390b0f4bfb8d5f60e79f"
    );
    assert_eq!(first.fingerprint, second.fingerprint);
    let commented = arkade_compiler::compile(&format!("{source}\n// comment\n")).unwrap();
    assert_ne!(first.fingerprint, commented.fingerprint);
    assert_eq!(first.code_hash, commented.code_hash);
    let unoptimized = arkade_compiler::compile_sources_with_options(
        "main.ark",
        &[("main.ark".to_string(), source.to_string())].into(),
        crate::common::options(false),
    )
    .unwrap();
    assert_ne!(first.fingerprint, unoptimized.fingerprint);
}

// ─── One test per example contract ───────────────────────────────────────────

#[test]
fn roundtrip_single_sig() {
    let output = compile_example("single_sig/single_sig.ark");
    assert_output_invariants(&output, "single_sig/single_sig.ark");
}

#[test]
fn roundtrip_htlc() {
    let output = compile_example("htlc/htlc.ark");
    assert_output_invariants(&output, "htlc/htlc.ark");
    assert_eq!(output.name, "HTLC");
    // 3 spend groups: claim, refund (function-backed) + unilateral (standalone)
    assert_eq!(output.functions.len(), 3);
    let single_sig = compile_example("single_sig/single_sig.ark");
    assert_eq!(
        output.contracts.get("SingleSig"),
        single_sig.code_hash.as_ref()
    );
}

#[test]
fn roundtrip_controlled_mint() {
    let output = compile_example("controlled_mint/controlled_mint.ark");
    assert_output_invariants(&output, "controlled_mint/controlled_mint.ark");
}

#[test]
fn roundtrip_nft_mint() {
    let output = compile_example("nft_mint/nft_mint.ark");
    assert_output_invariants(&output, "nft_mint/nft_mint.ark");
    for (function, destination) in [
        ("mint", "recipientScriptPubKey"),
        ("transfer", "newOwnerScriptPubKey"),
    ] {
        let arkade = crate::common::group(&output, function)
            .arkade
            .as_ref()
            .unwrap();
        assert!(arkade
            .inputs
            .iter()
            .any(|input| input.name == destination && input.param_type == "ScriptPubKey"));
        assert!(!arkade
            .asm
            .iter()
            .any(|op| op.contains("CONTRACT:SingleSig")));
    }
}

#[test]
fn roundtrip_threshold_oracle() {
    let output = compile_example("threshold_oracle/threshold_oracle.ark");
    assert_output_invariants(&output, "threshold_oracle/threshold_oracle.ark");
}

#[test]
fn roundtrip_non_interactive_swap() {
    let output = compile_example("non_interactive_swap/non_interactive_swap.ark");
    assert_output_invariants(&output, "non_interactive_swap/non_interactive_swap.ark");
    let destination = output
        .functions
        .iter()
        .find(|group| group.name == "swap")
        .and_then(|group| group.arkade.as_ref())
        .and_then(|arkade| {
            arkade
                .inputs
                .iter()
                .find(|input| input.name == "takerScriptPubKey")
        })
        .expect("swap taker destination input");
    assert_eq!(destination.param_type, "ScriptPubKey");
}

#[test]
fn roundtrip_payment_auth() {
    let output = compile_example("payment_auth/payment_auth.ark");
    assert_output_invariants(&output, "payment_auth/payment_auth.ark");
}

#[test]
fn roundtrip_bond_mint() {
    let output = compile_example("bonds/bond_mint.ark");
    assert_output_invariants(&output, "bonds/bond_mint.ark");
    assert_eq!(output.name, "BondMint");
    // 4 function-backed groups (repay, liquidate, auction, roll) + 1 standalone
    // unilateral exit tapscript = 5 spend groups.
    assert_eq!(output.functions.len(), 5);
}

// ─── Cross-cutting invariant: scan ALL examples ───────────────────────────────

/// Recursively collect all .ark files under a directory.
fn collect_ark_files(dir: &PathBuf) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        let mut sorted: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        sorted.sort_by_key(|e| e.path());
        for entry in sorted {
            let path = entry.path();
            if path.is_dir() {
                paths.extend(collect_ark_files(&path));
            } else if path.extension().map(|x| x == "ark").unwrap_or(false) {
                paths.push(path);
            }
        }
    }
    paths
}

/// A library is imported by contracts. It is not a compile entry.
/// The parser's flag covers a library with a leading attribute, and it ignores
/// the word `library` inside a comment.
fn is_library(path: &std::path::Path) -> bool {
    analyze_file(path)
        .contract()
        .is_some_and(|contract| contract.is_library)
}

/// Compile every contract in examples/ (recursively) and assert invariants.
/// This catches any new example added without a dedicated test.
#[test]
fn all_examples_compile_and_satisfy_invariants() {
    let dir = examples_dir();
    let paths: Vec<_> = collect_ark_files(&dir)
        .into_iter()
        .filter(|path| !is_library(path))
        .collect();
    let count = paths.len();

    for path in &paths {
        let rel = path.strip_prefix(&dir).unwrap_or(path);
        let label = rel.display().to_string();
        let output =
            compile_file(path).unwrap_or_else(|e| panic!("failed to compile {label}: {e}"));
        assert_output_invariants(&output, &label);
    }

    assert!(
        count >= 14,
        "expected at least 14 example contracts, found {count}"
    );
}

#[test]
fn loan_oracle_library_matches_the_oracle_copy() {
    let root = examples_dir();
    let oracle = fs::read(root.join("oracles/dia_btc_usd_cents.ark")).unwrap();
    let loan = fs::read(root.join("vaults/loans/dia_btc_usd_cents.ark")).unwrap();
    assert_eq!(
        oracle, loan,
        "the loan copy of DiaBtcUsdCents must stay identical"
    );
}

#[test]
fn lending_pool_carries_ledgers_it_does_not_change() {
    let output = compile_example("vaults/lending_pool/lending_pool.ark");
    let carries = [
        ("sweepLender", &["<debtLedgTxid>"][..]),
        ("sweepBorrower", &["<lenderLedgTxid>", "<debtLedgTxid>"]),
        ("borrow", &["<lenderLedgTxid>"]),
        ("repay", &["<lenderLedgTxid>"]),
        ("withdrawLender", &["<debtLedgTxid>"]),
        ("withdrawColl", &["<lenderLedgTxid>", "<debtLedgTxid>"]),
    ];
    for (function, needles) in carries {
        let asm = crate::common::group(&output, function)
            .arkade
            .as_ref()
            .unwrap()
            .asm
            .join(" ");
        for needle in needles {
            assert!(
                asm.contains(needle),
                "{function} must keep {needle} on the pool output"
            );
        }
    }
}

#[test]
fn no_example_has_a_security_finding() {
    use arkade_compiler::lint::Category;
    for path in collect_ark_files(&examples_dir()) {
        let findings: Vec<_> = arkade_compiler::analyze_file(&path)
            .diagnostics()
            .into_iter()
            .filter(|d| {
                d.lint
                    .is_some_and(|lint| lint.category() == Category::Security)
            })
            .map(|d| d.message)
            .collect();
        assert!(findings.is_empty(), "{}: {findings:?}", path.display());
    }
}
