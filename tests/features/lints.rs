use crate::common;
use arkade_compiler::diagnostics::codes::ErrorCode;
use arkade_compiler::lints::{Level, Levels, Lint};
use arkade_compiler::{analyze, Diagnostic, Severity};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

/// The diagnostics of `source`, except `no-batchable-path`, which most toy contracts would get.
fn diagnostics_with(source: &str, levels: &Levels) -> Vec<Diagnostic> {
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let mut diagnostics = analyze("main.ark", &files).diagnostics_with(levels);
    diagnostics.retain(|diagnostic| diagnostic.lint != Some(Lint::NoBatchablePath));
    diagnostics
}

/// The lint ids `function` reports, in order.
fn lints(function: &str) -> Vec<String> {
    let source = format!("contract C(pubkey owner, pubkey oracle, bytes32 hash) {{ {function} }}");
    let mut levels = Levels::default();
    levels.set_named("all", Level::Warn).unwrap();
    diagnostics_with(&source, &levels)
        .into_iter()
        .filter_map(|d| d.lint)
        .filter(|&lint| lint != Lint::UnusedParameter)
        .map(|lint| lint.id().to_string())
        .collect()
}

#[test]
fn security_lints_report_unauthorized_and_half_constrained_spends() {
    for (function, expected) in [
        ("function f(signature s) { require(checkSig(s, owner)); }", &[][..]),
        (
            "function f() { require(tx.outputs[0].value >= tx.input.current.value); }",
            &["output-script-unchecked", "outputs-shared-across-inputs"],
        ),
        (
            "function f(signature s) { require(checkSig(s, owner)); require(tx.outputs[0].value >= 1); }",
            &[],
        ),
        (
            "function f() { require(tx.numInputs == 1); require(tx.outputs[0].script == tx.input.current.script); }",
            &["output-value-unchecked"],
        ),
        (
            "function f() { require(this.activeInputIndex == 0); require(tx.outputs[0].script == tx.input.current.script); require(tx.outputs[0].value >= tx.input.current.value); }",
            &[],
        ),
        (
            "function f(signature s, bytes32 m) { require(checkSigFromStack(s, oracle, m)); require(tx.outputs[this.activeInputIndex].script == tx.input.current.script); require(tx.outputs[this.activeInputIndex].value >= 1); }",
            &["oracle-message-unbound"],
        ),
        (
            "function f(signature s, bytes32 m) { require(sha256(m) == hash); require(checkSigFromStack(s, oracle, m)); require(tx.outputs[this.activeInputIndex].script == tx.input.current.script); require(tx.outputs[this.activeInputIndex].value >= 1); }",
            &[],
        ),
        (
            "function f(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); }",
            &["offchain-locktime"],
        ),
        (
            "function f(int b) { if (b == 1) { require(1 == 2); } else { require(1 == 2); } require(tx.outputs[0].value >= 1); }",
            &[],
        ),
        (
            "function f(pubkey k, signature s) { require(checkSig(s, k)); }",
            &["signer-from-witness"],
        ),
        (
            "function f(pubkey k, signature s) { require(sha256(k) == hash); require(checkSig(s, k)); }",
            &[],
        ),
        (
            "function f(signature s, signature t, int n) { require(checkMultisig([owner, oracle], [s, t], n)); }",
            &["signer-from-witness"],
        ),
        (
            "function f(signature s, signature t) { require(checkMultisig([owner, owner], [s, t])); }",
            &["duplicate-multisig-key"],
        ),
        (
            "function f(signature s, signature t, signature u) tapscript { require(checkMultisig([operator, owner, owner], [s, t, u])); }",
            &["duplicate-multisig-key"],
        ),
        (
            "function f(signature s, bytes a, bytes b) { require(checkSig(s, owner)); require(sha256(a + b) == hash); }",
            &["ambiguous-hash-concat"],
        ),
        (
            "function f(signature s, bytes a, bytes b) { require(checkSig(s, owner)); require(sha256(a + sha256(b)) == hash); }",
            &[],
        ),
        (
            "function f(signature s, pubkey a, signature b) { require(checkSig(s, owner)); require(sha256(a + b) == hash); }",
            &["ambiguous-hash-concat"],
        ),
        (
            "function f(signature s, bytes a, bytes b) { require(checkSig(s, owner)); require(size(sha1(a + b)) == 20); }",
            &["ambiguous-hash-concat"],
        ),
        (
            "function f(signature s, bytes a, bytes b) { require(checkSig(s, owner)); require(digest(a + b, 1) == hash); }",
            &["ambiguous-hash-concat"],
        ),
        (
            "function f(signature s) { let ok = checkSig(s, owner); if (ok) { require(checkTime(100)); } else { require(checkSig(s, oracle)); } }",
            &["signature-may-fail"],
        ),
        (
            "function f(signature s) { let ok = checkSig(s, owner); require(ok); }",
            &[],
        ),
        (
            "function f(signature s) { let ok = checkSig(s, owner); if (!ok) { require(checkTime(100)); } else { require(checkSig(s, oracle)); } }",
            &["signature-may-fail"],
        ),
        (
            "function f(signature s, int b) { let ok = checkSig(s, owner); ok = ok || b == 1; require(ok); require(checkSig(s, oracle)); }",
            &["signature-may-fail"],
        ),
        (
            "function f(signature s, signature t) { bool ok; ok = checkSig(s, owner); if (ok) { require(checkTime(100)); } ok = checkSig(t, oracle); if (ok) { require(checkTime(200)); } require(checkSig(s, oracle)); }",
            &["signature-may-fail", "signature-may-fail"],
        ),
        (
            "function f(signature s, int b) { let ok = checkSig(s, owner); ok = b > 1; if (ok) { require(checkSig(s, oracle)); } else { require(checkSig(s, owner)); } }",
            &[],
        ),
        (
            "function f(signature s, int b) { if (b == 1) { let ok = checkSig(s, owner); require(ok); } else { let ok = b > 2; if (ok) { require(checkSig(s, oracle)); } else { require(checkSig(s, owner)); } } }",
            &[],
        ),
        (
            "function f(signature s, bool[2] flags, int b) { if (b == 1) { let ok = checkSig(s, owner); require(ok); } for (i, ok) in flags { if (ok) { require(checkSig(s, oracle)); } } require(checkSig(s, owner)); }",
            &[],
        ),
        (
            "function f(signature s, bytes p) { require(checkSig(s, owner)); require(sha256(p) == hash); } function g(signature s) { require(checkSig(s, owner)); require(checkTime(100)); }",
            &[],
        ),
        (
            "function f(signature s, int a) { require(checkSig(s, owner)); require(a / 2 * 3 > 1); require(a * 3 / 2 > 1); }",
            &["divide-before-multiply"],
        ),
        (
            "function f(signature s, int a, int b) { require(checkSig(s, owner)); require(a / 2 * 2 > 1); require(b * (a / b) > 1); }",
            &[],
        ),
        (
            "function f(signature s, int a) { require(checkSig(s, owner)); require(a == a); if (a < 1 || a < 1) { require(a >= a); } }",
            &["self-comparison", "self-comparison", "self-comparison"],
        ),
        (
            "function f(signature s, int a, int b, int c) { require(checkSig(s, owner)); require((a + b) * c == a + b * c); }",
            &[],
        ),
        (
            "function f(signature s, int a, int b, int c) { require(checkSig(s, owner)); require(a - b - c != a - (b - c)); }",
            &[],
        ),
        (
            "function f(signature s, int a, int b, int c) { require(checkSig(s, owner)); require(a + b * c == a + b * c); }",
            &["self-comparison"],
        ),
        (
            "function f(signature s, int a) { require(checkSig(s, owner)); require(-5 <= -5 && (-a) >= (-a)); }",
            &["self-comparison"],
        ),
        (
            "function f(signature s) { require(checkSig(s, owner)); require(tx.outputs[0].script == tx.input.current.script); }",
            &[],
        ),
        (
            "private function w(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); } function late(signature a) tapscript { require(older(blocks(144))); require(checkSig(a, tweak(operator, w))); }",
            &[],
        ),
        (
            "private function w(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); } function late(signature a) tapscript { require(older(blocks(144))); require(checkSig(a, tweak(operator, w))); } function now(signature a) tapscript { require(checkSig(a, tweak(operator, w))); }",
            &["offchain-locktime"],
        ),
        (
            "function w(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); } function late(signature a) tapscript { require(older(blocks(144))); require(checkSig(a, tweak(operator, w))); }",
            &["offchain-locktime"],
        ),
        (
            "private function w(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); } function f(signature s) { w(s); } function late(signature a) tapscript { require(older(blocks(144))); require(checkSig(a, tweak(operator, w))); }",
            &["offchain-locktime"],
        ),
        (
            "private function w(signature s, pubkey k) { require(checkSig(s, k)); } function leaf(signature a) tapscript { require(checkSig(a, tweak(operator, w))); }",
            &["signer-from-witness"],
        ),
        (
            "const pubkey KEY = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798; function f(signature s, signature t, signature u) tapscript { require(checkMultisig([operator, KEY, KEY], [s, t, u])); }",
            &["duplicate-multisig-key"],
        ),
    ] {
        assert_eq!(lints(function), expected, "{function}");
    }

    let source = "contract C(pubkey owner, bytes32 hash) { function f(signature s, pubkey a, signature b) { require(checkSig(s, owner)); require(sha256(a + b) == hash); } }";
    let messages: Vec<String> = diagnostics_with(source, &Levels::default())
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert_eq!(
        messages,
        [
            "sha256 hashes a + b joined together, which vary in length, so other values \
             joined the same way can give the same bytes; hash each part separately \
             before joining them"
        ]
    );
}

#[test]
fn levels_allow_warn_or_deny_each_lint() {
    let source = "contract C(bytes32 h, int unused) { function f(bytes a, bytes b) { require(sha256(a + b) == h); } }";
    let codes = |levels: &Levels| {
        diagnostics_with(source, levels)
            .into_iter()
            .map(|d| (d.code.unwrap(), d.severity))
            .collect::<Vec<_>>()
    };
    let defaults = codes(&Levels::default());
    assert!(
        defaults.contains(&("ambiguous-hash-concat".into(), Severity::Warning)),
        "{defaults:?}"
    );
    assert!(defaults.contains(&("unused-parameter".into(), Severity::Warning)));

    let mut levels = Levels::default();
    levels.set(Lint::AmbiguousHashConcat, Level::Deny);
    levels.set(Lint::UnusedParameter, Level::Allow);
    assert_eq!(
        codes(&levels),
        [("ambiguous-hash-concat".into(), Severity::Error)]
    );

    let mut levels = Levels::default();
    levels.set_named("warnings", Level::Deny).unwrap();
    assert!(codes(&levels)
        .iter()
        .all(|(_, severity)| *severity == Severity::Error));
    assert!(Levels::default()
        .set_named("no-such-lint", Level::Deny)
        .is_err());
}

#[test]
fn an_arkade_script_function_reading_tx_locktime_fails_to_compile() {
    let error = arkade_compiler::compile(
        "contract C(pubkey owner) { function f(signature s) { require(checkSig(s, owner)); require(tx.locktime >= 100); } }",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("error[offchain-locktime]"), "{error}");
}

#[test]
fn lint_attributes_set_levels_on_the_node_they_precede() {
    let codes = |source: &str, levels: &Levels| {
        diagnostics_with(source, levels)
            .into_iter()
            .map(|d| (d.code.unwrap(), d.severity))
            .collect::<Vec<_>>()
    };
    let hashed = |attribute: &str| {
        format!(
            "contract C(bytes32 h) {{\n  {attribute}\n  function f(bytes a, bytes b) {{ require(sha256(a + b) == h); }}\n}}"
        )
    };
    let warning = |code: &str| (code.to_string(), Severity::Warning);
    let error = |code: &str| (code.to_string(), Severity::Error);
    let defaults = Levels::default();
    assert_eq!(
        codes(&hashed(""), &defaults),
        [warning("ambiguous-hash-concat")]
    );
    assert!(codes(
        &hashed(r#"@allow(ambiguous-hash-concat, "a demo")"#),
        &defaults
    )
    .is_empty());
    assert!(codes(
        &hashed(r#"@expect(ambiguous-hash-concat, "a demo")"#),
        &defaults
    )
    .is_empty());
    assert_eq!(
        codes(&hashed("@deny(ambiguous-hash-concat)"), &defaults),
        [error("ambiguous-hash-concat")]
    );
    let mut denied = Levels::default();
    denied.set(Lint::AmbiguousHashConcat, Level::Deny);
    assert!(codes(
        &hashed(r#"@allow(ambiguous-hash-concat, "reviewed")"#),
        &denied
    )
    .is_empty());
    let mut allowed = Levels::default();
    allowed.set(Lint::AmbiguousHashConcat, Level::Allow);
    assert_eq!(
        codes(&hashed("@warn(ambiguous-hash-concat)"), &allowed),
        [warning("ambiguous-hash-concat")]
    );
    let mut deny_warnings = Levels::default();
    deny_warnings.set_named("warnings", Level::Deny).unwrap();
    assert_eq!(
        codes(&hashed("@warn(ambiguous-hash-concat)"), &deny_warnings),
        [error("ambiguous-hash-concat")]
    );
    assert!(codes(
        &hashed(r#"@allow(ambiguous-hash-concat, "reviewed")"#),
        &deny_warnings
    )
    .is_empty());
    assert_eq!(
        codes(&hashed(r#"@allow(anyone-can-spnd, "typo")"#), &defaults),
        [warning("ambiguous-hash-concat"), warning("unknown-lint")]
    );
    assert_eq!(
        codes(
            &hashed(r#"@expect(ambiguous-hash-concat, self-comparison, "one does not fire")"#),
            &defaults
        ),
        [warning("unfulfilled-expectation")]
    );

    let nested = r#"@deny(self-comparison)
    contract C(pubkey k) {
        @allow(self-comparison, "kept on purpose")
        function f(signature s, int x) {
            require(checkSig(s, k));
            require(x == x);
            @deny(self-comparison) require(x != x);
        }
        function g(signature s, int x) { require(checkSig(s, k)); require(x < x); }
    }"#;
    assert_eq!(
        codes(nested, &defaults),
        [error("self-comparison"), error("self-comparison")]
    );
}

#[test]
fn malformed_lint_attributes_are_errors() {
    for (attribute, expected) in [
        ("@allow(self-comparison)", "@allow needs a reason"),
        (r#"@expect(self-comparison, " ")"#, "@expect needs a reason"),
        ("@inline(self-comparison)", "unknown attribute '@inline'"),
        (r#"@deny("why")"#, "@deny needs a lint"),
        (
            r#"@deny("why", self-comparison)"#,
            "takes lint names, then one reason",
        ),
    ] {
        let source =
            format!("contract C(int n) {{ {attribute} function f(int x) {{ require(x == n); }} }}");
        let errors: Vec<_> = diagnostics_with(&source, &Levels::default())
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.len() == 1 && errors[0].message.contains(expected) && errors[0].span.is_some(),
            "{attribute}: {errors:?}"
        );
    }
    let dangling =
        "contract C(int n) { function f(int x) { require(x == n); @deny(self-comparison) } }";
    assert!(diagnostics_with(dangling, &Levels::default())
        .iter()
        .any(|d| d.severity == Severity::Error));
}

#[test]
fn the_cli_applies_lint_levels() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("c.ark");
    fs::write(
        &source,
        "contract C(bytes32 h) { batchable function f(bytes a, bytes b) { require(sha256(a + b) == h); } }",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .arg(&source)
            .arg("-o")
            .arg(dir.path().join("c.json"))
            .args(args)
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (passed, stderr) = run(&[]);
    assert!(
        passed && stderr.contains("warning[ambiguous-hash-concat]"),
        "{stderr}"
    );
    let (passed, stderr) = run(&["--deny", "ambiguous-hash-concat"]);
    assert!(
        !passed && stderr.contains("error[ambiguous-hash-concat]"),
        "{stderr}"
    );
    let (passed, stderr) = run(&["--allow", "ambiguous-hash-concat"]);
    assert!(
        passed && !stderr.contains("ambiguous-hash-concat"),
        "{stderr}"
    );
    let (passed, stderr) = run(&["--deny", "security"]);
    assert!(
        !passed && stderr.contains("error[ambiguous-hash-concat]"),
        "{stderr}"
    );
    let (passed, _) = run(&["--deny", "style"]);
    assert!(passed);
    let (passed, _) = run(&["--allow", "ambiguous-hash-concat", "--deny", "security"]);
    assert!(passed);
    let (passed, _) = run(&["--deny", "all", "--allow", "security"]);
    assert!(passed);
    let (passed, _) = run(&["--allow", "security", "--deny", "all"]);
    assert!(!passed);
    let (passed, _) = run(&["--warn", "ambiguous-hash-concat", "--deny", "warnings"]);
    assert!(!passed);
    let (passed, _) = run(&["--deny", "warnings", "--allow", "warnings"]);
    assert!(passed);
}

#[test]
fn denied_lints_stop_compilation_only_in_the_file_being_compiled() {
    let main = |annotation: &str| {
        format!("import \"fees.ark\";\ncontract C(pubkey k) {{ function f(signature s, int n) {{ {annotation} let x = Fees.fee(n); require(n > 0); require(checkSig(s, k)); }} }}")
    };
    let library = "library Fees { function fee(int n) int { let unused = n; return n + 1; } }";
    let files = |main: String| {
        BTreeMap::from([
            ("main.ark".to_string(), main),
            ("fees.ark".to_string(), library.to_string()),
        ])
    };
    let error = arkade_compiler::compile_sources("main.ark", &files(main("")))
        .unwrap_err()
        .to_string();
    assert!(error.contains("variable 'x'"), "{error}");
    let allowed = files(main(r#"@allow(unused-variable, "kept for the demo")"#));
    let output = arkade_compiler::compile_sources("main.ark", &allowed).unwrap();
    assert!(
        output
            .warnings
            .iter()
            .any(|w| w.contains("unused-variable") && w.ends_with("(fees.ark)")),
        "{:?}",
        output.warnings
    );
    let severity = |entry: &str| {
        analyze(entry, &allowed)
            .diagnostics()
            .into_iter()
            .find(|d| d.code.as_deref() == Some("unused-variable"))
            .map(|d| d.severity)
    };
    assert_eq!(severity("main.ark"), Some(Severity::Warning));
    assert_eq!(severity("fees.ark"), Some(Severity::Error));
    let mut deny_warnings = Levels::default();
    deny_warnings.set_named("warnings", Level::Deny).unwrap();
    let imported = analyze("main.ark", &allowed).diagnostics_with(&deny_warnings);
    assert!(
        imported.iter().any(
            |d| d.code.as_deref() == Some("unused-variable") && d.severity == Severity::Warning
        ),
        "{imported:?}"
    );
}

#[test]
fn a_read_by_a_dead_local_does_not_count_as_a_use() {
    let source = r#"contract C(pubkey k, int p) { function f(signature s) {
        let a = p;
        @allow(unused-variable, "r") let b = a;
        require(checkSig(s, k));
    } }"#;
    let messages: Vec<String> = diagnostics_with(source, &Levels::default())
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert_eq!(
        messages,
        [
            "variable 'a' in function 'f' is never used",
            "constructor parameter 'p' is never used"
        ],
    );
}

#[test]
fn a_tapscript_reading_an_element_or_field_uses_its_parameter() {
    let source = r#"struct Policy { pubkey owner; bytes32 lockHash; }
    contract Vault(pubkey[2] guardians, Policy policy, Policy[2] backups, int exitDelay, int unused) {
        function exit(signature g0Sig, signature g1Sig) tapscript {
            require(older(exitDelay));
            require(checkMultisig([guardians[0], guardians[1]], [g0Sig, g1Sig]));
        }
        function claim(bytes32 preimage, signature operatorSig, signature ownerSig) tapscript {
            require(sha256(preimage) == policy.lockHash);
            require(checkMultisig([operator, policy.owner], [operatorSig, ownerSig]));
        }
        function recover(signature operatorSig, signature backupSig) tapscript {
            require(checkMultisig([operator, backups[1].owner], [operatorSig, backupSig]));
        }
    }"#;
    let messages: Vec<String> = diagnostics_with(source, &Levels::default())
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert_eq!(messages, ["constructor parameter 'unused' is never used"]);
}

#[test]
fn a_helper_call_counts_as_a_use_and_an_empty_branch_does_not() {
    let helper =
        "private function checked(signature s) bool { require(checkSig(s, owner)); return true; }";
    let checked = |attribute: &str| {
        format!(
            "contract C(pubkey owner) {{ function spend(signature sig) {{ {attribute} bool ok = checked(sig); ok = !ok; }} {helper} }}"
        )
    };
    let error = arkade_compiler::compile(&checked(""))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("variable 'ok' in function 'spend' is never used")
            && !error.contains("'sig'"),
        "{error}"
    );
    let output = arkade_compiler::compile(&checked(r#"@allow(unused-variable, "r")"#)).unwrap();
    assert_eq!(
        common::arkade_asm(&output, "spend"),
        format!("{} <owner> OP_CHECKSIG", common::PROOF_GUARD)
    );

    for (parameter, body, unread) in [
        (
            "int amount",
            r#"if (amount > 0) { @allow(unused-variable, "r") let t = 1; }"#,
            "amount",
        ),
        (
            "int[2] xs",
            r#"for (i, x) in xs { @allow(unused-variable, "r") let t = 1; }"#,
            "xs",
        ),
    ] {
        let source = format!(
            "contract C(pubkey owner) {{ function spend(signature sig, {parameter}) {{ require(checkSig(sig, owner)); {body} }} }}"
        );
        let error = arkade_compiler::compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "parameter '{unread}' of function 'spend' is never used"
            )),
            "{error}"
        );
    }

    let error = arkade_compiler::compile(
        "contract C(pubkey owner) { function spend(signature sig) { let t = 1; require(checkSig(sig, owner)); } }",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("error[unused-variable]: "), "{error}");
}

#[test]
fn an_allowed_unused_local_is_dropped_from_the_arkade_script_stack() {
    let source = r#"contract P(pubkey owner) { function spend(signature ownerSig, int amount) {
        @allow(unused-variable, "probe") int doubled = amount * 2;
        require(amount > 0);
        require(checkSig(ownerSig, owner));
    } }"#;
    let output = arkade_compiler::compile(source).unwrap();
    assert_eq!(
        common::arkade_asm(&output, "spend"),
        format!("{} OP_OVER OP_2 OP_MUL OP_DROP OP_SWAP OP_0 OP_GREATERTHAN OP_VERIFY <owner> OP_CHECKSIG", common::PROOF_GUARD)
    );
}

#[test]
fn every_lint_is_documented_and_explained() {
    let lints_doc = include_str!("../../docs/lints.md");
    for &lint in Lint::ALL {
        assert!(
            lints_doc.contains(&format!("| `{}` |", lint.id())),
            "docs/lints.md is missing {}",
            lint.id()
        );
        assert!(!lint.explanation().trim().is_empty(), "{}", lint.id());
    }
    let explain = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .arg("--explain")
            .args(args)
            .output()
            .unwrap()
    };
    let output = explain(&["signer-from-witness"]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(text.starts_with("signer-from-witness: security, warn by default"));
    assert!(text.contains("checkSig"), "{text}");
    assert!(!explain(&["no-such-lint"]).status.success());

    let output = explain(&[]);
    let listed = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    let codes = ErrorCode::ALL
        .iter()
        .map(|code| (code.id(), code.summary()));
    let rows: Vec<_> = Lint::ALL
        .iter()
        .map(|lint| (lint.id(), lint.summary()))
        .chain(codes)
        .collect();
    assert_eq!(listed.lines().count(), rows.len(), "{listed}");
    for (line, (id, summary)) in listed.lines().zip(rows) {
        assert!(
            line.starts_with(&format!("{id} ")) && line.ends_with(summary),
            "{line}"
        );
    }
    assert!(
        listed
            .lines()
            .any(|line| line.starts_with("offchain-locktime ")
                && line.contains("  correctness, deny by default  ")),
        "{listed}"
    );
}

#[test]
fn findings_from_an_imported_helper_sit_at_the_call() {
    let main = |annotation: &str| {
        format!("import \"fees.ark\";\ncontract C(int n) {{\n  function f(int amount) {{\n    {annotation}Fees.check(amount);\n    require(amount == n);\n  }}\n}}")
    };
    let library = "library Fees {\n  function check(int value) {\n    require(tx.outputs[0].value >= value);\n  }\n}";
    let analyze_main = |main: String| {
        let files = BTreeMap::from([
            ("main.ark".to_string(), main.clone()),
            ("fees.ark".to_string(), library.to_string()),
        ]);
        let diagnostics = analyze("main.ark", &files).diagnostics();
        (main, diagnostics)
    };
    let (source, diagnostics) = analyze_main(main(""));
    let finding = diagnostics
        .iter()
        .find(|d| d.lint == Some(Lint::OutputScriptUnchecked))
        .expect("the helper's unpinned output is reported");
    let span = finding.span.unwrap();
    assert_eq!(finding.file, "main.ark");
    assert_eq!(&source[span.start..span.end], "Fees.check(amount)");
    let (_, allowed) = analyze_main(main(
        r#"@allow(output-script-unchecked, "pinned by the caller") "#,
    ));
    assert!(!allowed
        .iter()
        .any(|d| d.lint == Some(Lint::OutputScriptUnchecked)));
}

#[test]
fn a_requirement_that_folds_to_false_disables_the_function() {
    for dead in ["1 > 2", "0xAB != 0xab", "!true", "1 + 1 == 3"] {
        let source = format!(
            "contract C() {{ function f(int x) {{ require({dead}); require(tx.outputs[0].value >= x); }} }}"
        );
        assert!(
            !diagnostics_with(&source, &Levels::default())
                .iter()
                .any(|d| d.lint == Some(Lint::OutputScriptUnchecked)),
            "{dead}"
        );
    }
}

#[test]
fn a_disabled_branch_keeps_the_rest_of_the_function_linted() {
    let source = "contract C() { function f(bool b, int x) { if (b) { require(false); } else { require(tx.outputs[0].value >= x); } } }";
    assert!(diagnostics_with(source, &Levels::default())
        .iter()
        .any(|d| d.lint == Some(Lint::OutputScriptUnchecked)));
}

#[test]
fn a_finding_fulfills_only_the_innermost_expectation() {
    let source = r#"contract C(pubkey k) {
        @expect(self-comparison, "outer")
        function f(signature s, int x) {
            require(checkSig(s, k));
            @expect(self-comparison, "inner") require(x == x);
        }
    }"#;
    let unfulfilled: Vec<_> = diagnostics_with(source, &Levels::default())
        .into_iter()
        .filter(|d| d.lint == Some(Lint::UnfulfilledExpectation))
        .map(|d| d.span.unwrap().start)
        .collect();
    assert_eq!(unfulfilled, [source.find("self-comparison").unwrap()]);
}

#[test]
fn an_attribute_applies_to_findings_on_its_own_node_but_not_a_sibling() {
    let lints = |functions: &str| {
        let source = format!("contract C(pubkey k) {{ {functions} }}");
        diagnostics_with(&source, &Levels::default())
            .into_iter()
            .filter_map(|d| d.lint)
            .collect::<Vec<_>>()
    };
    let body = "(signature s) { require(checkSig(s, k)); }";
    assert!(lints(&format!(
        r#"@allow(unknown-lint, "x") @allow(no-such-lint, "y") function f{body}"#
    ))
    .is_empty());
    assert!(lints(&format!(
        r#"@allow(unfulfilled-expectation, "x") @expect(self-comparison, "y") function f{body}"#
    ))
    .is_empty());
    assert_eq!(
        lints(&format!(
            r#"@allow(unknown-lint, "x") function f{body} @allow(no-such-lint, "y") function g{body}"#
        )),
        [Lint::UnknownLint]
    );
}

#[test]
fn a_constant_operand_is_its_value() {
    let with = |index: &str, scale: &str| {
        lints(&format!(
            "const int FIRST = 0; const int TWO = 2; function f(signature s, signature t, pubkey[2] keys, int a) {{ require(checkMultisig([keys[{index}], keys[0]], [s, t])); require(a / TWO * {scale} > 1); }}"
        ))
    };
    assert_eq!(with("FIRST", "2"), with("0", "TWO"));
    assert!(with("FIRST", "2").contains(&"duplicate-multisig-key".to_string()));
    assert!(!with("FIRST", "2").contains(&"divide-before-multiply".to_string()));
    assert!(with("1", "3").contains(&"divide-before-multiply".to_string()));
    assert!(!with("1", "3").contains(&"duplicate-multisig-key".to_string()));
}

#[test]
fn a_negated_constant_compared_with_itself_is_a_literal() {
    let compared = |operand: &str| {
        lints(&format!(
            "const int K = 2; function f(int a) {{ require((-{operand}) == (-{operand})); require(a > 0); }}"
        ))
    };
    assert!(!compared("K").contains(&"self-comparison".to_string()));
    assert!(compared("a").contains(&"self-comparison".to_string()));
}

#[test]
fn a_contract_with_no_offchain_path_that_accepts_a_proof_is_reported_once() {
    let base = "abstract contract Base(pubkey k) {
  batchable function renewed(signature s) { require(checkSig(s, k)); }
}";
    let found = |source: &str| {
        let files = BTreeMap::from([
            (
                "main.ark".to_string(),
                format!("import \"base.ark\";\n{source}"),
            ),
            ("base.ark".to_string(), base.to_string()),
        ]);
        let diagnostics = arkade_compiler::check("main.ark", &files);
        assert!(
            diagnostics.iter().all(|d| d.severity == Severity::Warning),
            "{source}: {diagnostics:?}"
        );
        (diagnostics.into_iter())
            .filter(|d| d.lint == Some(Lint::NoBatchablePath))
            .map(|d| {
                let span = d.span.unwrap();
                (
                    files["main.ark"][span.start..span.end].to_string(),
                    d.message,
                )
            })
            .collect::<Vec<_>>()
    };
    let check = "{ require(checkSig(s, k)); }";
    let contract = |members: &str| format!("contract C(pubkey k) {{ {members} }}");
    let exit = "function exit(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, k)); }";
    let leaf = "function leaf(signature s) tapscript { require(checkSig(s, tweak(operator, p))); }";
    let late = "function late(signature s) tapscript { require(older(blocks(144))); require(checkSig(s, tweak(operator, p))); }";

    let f = format!("function f(signature s) {check}");
    let g = format!("function g(signature s) {check}");
    let p = format!("private function p(signature s) {check}");
    for members in [
        f.clone(),
        format!("{f} {g} {exit}"),
        format!("{p} {leaf}"),
        // The marked function runs behind a CSV delay only.
        format!("{f} batchable {p} {late}"),
        // The attribute is on a function, and the finding on the contract.
        format!("@allow(no-batchable-path, \"r\") {f}"),
    ] {
        let source = contract(&members);
        assert_eq!(
            found(&source),
            [(
                "C".to_string(),
                "no offchain path of 'C' accepts a proof, so its virtual output cannot join a \
                 batch to renew before it expires; mark a function that is safe in a proof \
                 `batchable`"
                    .to_string()
            )],
            "{source}"
        );
    }
    let allowed = |attribute: &str| {
        let contract = contract(&f);
        format!("{attribute}(no-batchable-path, \"moved before it expires\") {contract}")
    };
    for source in [
        contract(&format!("batchable {f} {g}")),
        contract(&format!("{f} batchable {p} {leaf}")),
        contract(&format!(
            "{f} {}",
            leaf.replace("tweak(operator, p)", "operator")
        )),
        contract(exit),
        contract(&format!("{p} {late}")),
        format!("contract C(pubkey k) is Base(k) {{ {f} }}"),
        format!("abstract contract C(pubkey k) {{ {f} }}"),
        "test contract C(pubkey k) is Base(k) { test function t() { require(1 > 0); } }"
            .to_string(),
        "library C { function f(int n) { require(n > 0); } }".to_string(),
        allowed("@allow"),
        allowed("@expect"),
    ] {
        assert_eq!(found(&source), [], "{source}");
    }
}
