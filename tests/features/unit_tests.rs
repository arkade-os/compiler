//! Tests written in Arkade Language: `test function`, `test contract` and `@fails`, compiled into
//! a test artifact beside, never inside, the contract artifact.

use std::collections::BTreeMap;

use crate::common::*;
use arkade_compiler::artifact::{ContractJson, TestArtifact, TestCase};
use arkade_compiler::{analyze, Severity};

const FEES: &str = r#"library Fees {
    const int BASIS = 10000;

    function calculate(int amount, int bps) int {
        checkRate(bps);
        return amount * bps / BASIS;
    }

    private function checkRate(int bps) {
        require(bps >= 0, "negative rate");
        require(bps <= BASIS, "rate above basis");
    }

    test function calculates_half() {
        require(calculate(100, 5000) == 50);
    }

    @fails("rate above basis")
    test function rejects_rate_above_basis() {
        checkRate(BASIS + 1);
    }
}"#;

const VAULT: &str = r#"contract Vault(int minimum, int offset) {
    private function bump(int value) int {
        return value + offset;
    }

    function spend(int amount) {
        require(bump(amount) >= minimum, "too small");
    }
}"#;

const VAULT_TEST: &str = r#"import "./vault.ark";
import "./fees.ark";

test contract VaultTest() is Vault(5, 3) {
    test function bump_adds_offset() {
        require(Vault.bump(1) == 4);
    }

    @fails("negative rate")
    test function vault_rejects_negative_rate() {
        Fees.checkRate(-1);
    }

    test function bump_is_monotonic(int a, int b) {
        require(a < b || Vault.bump(a) >= Vault.bump(b));
    }
}"#;

fn files(sources: &[(&str, &str)]) -> BTreeMap<String, String> {
    (sources.iter())
        .map(|(path, source)| (path.to_string(), source.to_string()))
        .collect()
}

/// The test artifact of `entry` and the contracts its functions and tests instantiate.
fn tests_with(
    entry: &str,
    sources: &[(&str, &str)],
    optimize: bool,
) -> Result<(TestArtifact, Vec<ContractJson>), String> {
    let analysis = analyze(entry, &files(sources));
    let errors: Vec<_> = (analysis.diagnostics().into_iter())
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.message)
        .collect();
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let compiled = analysis.compile_tests_with(options(optimize), &Default::default());
    compiled.map_err(|errors| {
        let messages: Vec<_> = errors.into_iter().map(|d| d.message).collect();
        messages.join("; ")
    })
}

fn tests(entry: &str, sources: &[(&str, &str)]) -> TestArtifact {
    tests_with(entry, sources, true).unwrap().0
}

fn failure(entry: &str, sources: &[(&str, &str)]) -> String {
    tests_with(entry, sources, true).unwrap_err()
}

fn case<'a>(artifact: &'a TestArtifact, name: &str) -> &'a TestCase {
    let found = artifact.tests.iter().find(|test| test.name == name);
    found.unwrap_or_else(|| panic!("no test {name}"))
}

fn asm(test: &TestCase) -> Vec<&str> {
    test.arkade.asm.iter().map(String::as_str).collect()
}

fn checks(test: &TestCase) -> Vec<(usize, &str)> {
    (test.checks.iter())
        .map(|check| (check.at, check.message.as_str()))
        .collect()
}

fn vault_project() -> [(&'static str, &'static str); 3] {
    [
        ("vault.t.ark", VAULT_TEST),
        ("vault.ark", VAULT),
        ("fees.ark", FEES),
    ]
}

#[test]
fn test_contract_artifact_lists_its_tests_with_checks_and_source_map() {
    let artifact = tests("vault.t.ark", &vault_project());
    let json = serde_json::to_value(&artifact).unwrap();
    let keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "compiler",
            "constructorInputs",
            "contractName",
            "formatVersion",
            "source",
            "tests",
            "updatedAt"
        ]
    );
    assert_eq!(json["compiler"]["options"]["optimize"], false);
    let names: Vec<_> = artifact.tests.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "bump_adds_offset",
            "vault_rejects_negative_rate",
            "bump_is_monotonic"
        ]
    );

    // `Vault.bump` reads `offset` as the `3` that `is Vault(5, 3)` binds.
    let bump = case(&artifact, "bump_adds_offset");
    assert_eq!(
        asm(bump),
        [
            "OP_1",
            "OP_3",
            "OP_ADD",
            "OP_4",
            "OP_NUMEQUAL",
            "OP_VERIFY",
            "OP_1"
        ]
    );
    assert!(bump.checks.is_empty() && bump.fails.is_none());

    let rejects = case(&artifact, "vault_rejects_negative_rate");
    assert_eq!(rejects.fails.as_deref(), Some("negative rate"));
    assert_eq!(
        asm(rejects),
        [
            "OP_1NEGATE",
            "OP_0",
            "OP_GREATERTHANOREQUAL",
            "OP_VERIFY",
            "OP_1NEGATE",
            "10000",
            "OP_LESSTHANOREQUAL",
            "OP_VERIFY",
            "OP_1"
        ]
    );
    assert_eq!(
        checks(rejects),
        [(3, "negative rate"), (7, "rate above basis")]
    );
    // Code inlined from another file maps to its own statement there.
    let map = serde_json::to_value(&rejects.source_map).unwrap();
    assert_eq!(
        map,
        serde_json::json!([
            { "asm": [0, 4], "file": "fees.ark", "start": [10, 9], "end": [10, 44], "message": "negative rate" },
            { "asm": [4, 8], "file": "fees.ark", "start": [11, 9], "end": [11, 51], "message": "rate above basis" },
        ])
    );

    let monotonic = case(&artifact, "bump_is_monotonic");
    let inputs: Vec<_> = (monotonic.arkade.inputs.iter())
        .map(|input| (input.name.as_str(), input.param_type.as_str()))
        .collect();
    assert_eq!(inputs, [("a", "int"), ("b", "int")]);
    // `||` short-circuits: the helper runs only in the arm where `a < b` is false.
    let tokens = asm(monotonic);
    let branch = tokens.iter().position(|t| *t == "OP_IF").unwrap();
    let adds = tokens.iter().position(|t| *t == "OP_ADD").unwrap();
    assert!(tokens[..branch].contains(&"OP_LESSTHAN") && adds > branch);
    assert_eq!(tokens[tokens.len() - 2..], ["OP_VERIFY", "OP_1"]);
}

#[test]
fn library_tests_run_the_helper_arithmetic_and_verify_each_require() {
    let artifact = tests("fees.ark", &[("fees.ark", FEES)]);
    assert_eq!(artifact.name, "Fees");
    assert!(artifact.parameters.is_empty());
    assert!(artifact.functions.is_empty());
    let half = case(&artifact, "calculates_half");
    // The literal arguments do not fold away the helper's checks or arithmetic.
    let tokens = asm(half);
    for opcode in [
        "OP_MUL",
        "OP_DIV",
        "OP_GREATERTHANOREQUAL",
        "OP_LESSTHANOREQUAL",
    ] {
        assert!(tokens.contains(&opcode), "{opcode} in {tokens:?}");
    }
    assert_eq!(tokens.iter().filter(|t| **t == "OP_VERIFY").count(), 3);
    assert_eq!(tokens[tokens.len() - 2..], ["OP_VERIFY", "OP_1"]);
    assert_eq!(
        checks(half),
        [(5, "negative rate"), (10, "rate above basis")]
    );
    for check in &half.checks {
        assert_eq!(tokens[check.at], "OP_VERIFY");
    }
    let above = case(&artifact, "rejects_rate_above_basis");
    assert_eq!(above.fails.as_deref(), Some("rate above basis"));
    // A library is an entry only with `--tests`.
    let error = arkade_compiler::compile_sources("fees.ark", &files(&[("fees.ark", FEES)]));
    assert!(error.unwrap_err().to_string().contains("not a library"));
}

#[test]
fn inline_tests_leave_the_production_artifact_unchanged() {
    let with_tests = r#"contract Vault(pubkey owner, int offset) {
    private function bump(int value) int { return value + offset; }
    function spend(signature sig, int amount) {
        require(checkSig(sig, owner));
        require(bump(amount) > 5 + 5, "too small");
    }
    function exit(signature sig) tapscript {
        require(older(144));
        require(checkSig(sig, owner));
    }
    test function bumps() { require(bump(1) == offset + 1, "bumped"); }
    @fails("too small")
    test function rejects() { require(bump(0) > 10, "too small"); }
}"#;
    let without: String = with_tests
        .lines()
        .filter(|line| !line.contains("test function") && !line.contains("@fails"))
        .collect::<Vec<_>>()
        .join("\n");
    for optimize in [true, false] {
        let compile = |source: &str| {
            arkade_compiler::compile_sources_with_options(
                "vault.ark",
                &files(&[("vault.ark", source)]),
                options(optimize),
            )
            .unwrap()
        };
        let (a, b) = (compile(with_tests), compile(&without));
        assert_eq!(a.code_hash, b.code_hash);
        let groups = |json: &ContractJson| serde_json::to_value(&json.functions).unwrap();
        assert_eq!(groups(&a), groups(&b));
        let (artifact, _) =
            tests_with("vault.ark", &[("vault.ark", with_tests)], optimize).unwrap();
        let json = serde_json::to_value(&artifact).unwrap();
        assert!(serde_json::from_value::<ContractJson>(json.clone()).is_err());
        let mut expected = groups(&a);
        assert!(expected[0].get("sourceMap").is_none());
        expected[0]["sourceMap"] = a.debug_info()["functions"]["spend"]["sourceMap"].clone();
        assert_eq!(json["functions"], expected);
        assert!(json["functions"][1].get("sourceMap").is_none());
        let decoded: TestArtifact = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), json);
        assert_eq!(json["compiler"]["options"]["optimize"], optimize);
        assert!(json.get("codeHash").is_none() && json.get("fingerprint").is_none());
        assert!(asm(case(&artifact, "bumps")).contains(&"OP_VERIFY"));
        assert_eq!(a.debug_info()["functions"], b.debug_info()["functions"]);
        assert_eq!(
            a.functions.iter().map(|g| &g.name).collect::<Vec<_>>(),
            ["spend", "exit"]
        );
    }
    // Inline tests compile with the constructor's placeholders, which the runner fills.
    let artifact = tests("vault.ark", &[("vault.ark", with_tests)]);
    let names: Vec<_> = (artifact.parameters.iter())
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(names, ["owner", "offset"]);
    assert!(asm(case(&artifact, "bumps")).contains(&"<offset>"));
    // `@fails` names a `require` of the test itself here.
    let rejects = case(&artifact, "rejects");
    assert_eq!(rejects.checks.len(), 1);
    assert_eq!(rejects.checks[0].message, "too small");
    assert_eq!(asm(rejects)[rejects.checks[0].at], "OP_VERIFY");
}

#[test]
fn contract_decoder_accepts_metadata_but_rejects_even_empty_tests() {
    let mut json = serde_json::to_value(arkade_compiler::compile(VAULT).unwrap()).unwrap();
    json["metadata"] = serde_json::json!({"label": "Vault"});
    json["warnings"] = serde_json::json!(["warning"]);
    let decoded: ContractJson = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(decoded.warnings, ["warning"]);
    json["tests"] = serde_json::json!([]);
    assert!(serde_json::from_value::<ContractJson>(json).is_err());
}

#[test]
fn spend_groups_and_tests_share_their_structs_and_child_contracts() {
    let main = r#"import "a.ark"; import "b.ark";
struct Amount { int n; }
struct Payment { Amount amount; }
struct Sample { Amount value; }
contract Parent(pubkey k) {
    function spend(Payment p) {
        require(p.amount.n > 0);
        require(tx.outputs[0].script == new A(k));
    }
    test function check(Sample s) {
        require(s.value.n > 0);
        require(tx.outputs[0].script == new B(k));
    }
}"#;
    let a = "contract A(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }";
    let b = "contract B(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].value > 0); } }";
    let files = [("main.ark", main), ("a.ark", a), ("b.ark", b)];
    let (artifact, children) = tests_with("main.ark", &files, true).unwrap();
    let names: Vec<_> = artifact.structs.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Amount", "Payment", "Sample"]);
    assert_eq!(children.len(), 2);
    for child in children {
        assert_eq!(
            artifact.contracts.get(&child.name),
            child.code_hash.as_ref()
        );
    }
}

#[test]
fn inherited_spend_inputs_use_the_declared_struct_name_in_both_artifacts() {
    let main = r#"import { Base } from "base.ark";
struct Amount { int y; }
contract Vault() is Base() { test function ok() { require(true); } }"#;
    let base = "struct Amount { int x; }
abstract contract Base() {
    function spend(Amount a, Amount[2][3] b) { require(a.x == b[0][0].x); }
}";
    let sources = [("main.ark", main), ("base.ark", base)];
    let regular = project("main.ark", &sources).unwrap();
    let test = tests("main.ark", &sources);
    for group in [&regular.functions[0], &test.functions[0].group] {
        let inputs = &group.arkade.as_ref().unwrap().inputs;
        assert_eq!(inputs[0].param_type, "Amount");
        assert_eq!(inputs[1].param_type, "Amount[2][3]");
    }
}

#[test]
fn a_struct_in_a_spend_group_cannot_share_a_name_with_a_different_test_input() {
    let main = r#"import { Payment } from "pay.ark";
struct Amount { int y; }
contract Parent() {
    function spend(Payment p) { require(p.amount.x > 0); }
    test function check(Amount a) { require(a.y > 0); }
}"#;
    let pay = "struct Amount { int x; } struct Payment { Amount amount; }";
    let sources = [("main.ark", main), ("pay.ark", pay)];
    project("main.ark", &sources).unwrap();
    let error = failure("main.ark", &sources);
    assert!(
        error.contains("two structs would be named 'Amount'"),
        "{error}"
    );
}

#[test]
fn test_scripts_stay_unoptimized_when_their_children_are_optimized() {
    let sources = [
        (
            "child.t.ark",
            r#"import "child.ark";
test contract ChildTest(pubkey k) {
    test function pins() {
        require(tx.outputs[0].script == new Child(k, 5));
        require(tx.outputs[0].value >= 1);
    }
}"#,
        ),
        (
            "child.ark",
            r#"contract Child(pubkey k, int n) {
    function spend(signature s) { require(checkSig(s, k)); require(n * 2 + 1 > 0); }
}"#,
        ),
    ];
    let (optimized, optimized_children) = tests_with("child.t.ark", &sources, true).unwrap();
    let (plain, plain_children) = tests_with("child.t.ark", &sources, false).unwrap();
    assert_eq!(
        serde_json::to_value(&optimized.tests).unwrap(),
        serde_json::to_value(&plain.tests).unwrap()
    );
    for (children, optimize) in [(optimized_children, true), (plain_children, false)] {
        let alone = arkade_compiler::compile_sources_with_options(
            "child.ark",
            &files(&sources),
            options(optimize),
        )
        .unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].code_hash, alone.code_hash);
        assert_eq!(
            serde_json::to_value(&children[0].functions).unwrap(),
            serde_json::to_value(&alone.functions).unwrap()
        );
        let pinned = match optimize {
            true => &optimized.contracts,
            false => &plain.contracts,
        };
        assert_eq!(pinned.get("Child"), alone.code_hash.as_ref());
    }
}

#[test]
fn test_contracts_reach_helpers_through_every_base_and_their_bindings() {
    let sources = [
        (
            "base.ark",
            r#"abstract contract Base(int x) {
    private function scaled(int v) int { return v * x; }
    virtual private function bonus() int { return x + 1; }
    function spend() { require(scaled(1) > bonus()); }
}"#,
        ),
        (
            "vault.ark",
            r#"import "base.ark";
contract Vault(pubkey k, int m) is Base(m) {
    private function own(int v) int { return bonus() * v + m; }
    function go(signature s) { require(checkSig(s, k)); require(own(1) > 0); }
}"#,
        ),
        (
            "vault.t.ark",
            r#"import "base.ark";
import "vault.ark";
test contract VaultTest(pubkey k) is Vault(k, 7) {
    test function scales() { require(Base.scaled(2) == 14, "scaled"); }
    test function inherits() { require(bonus() == 8, "bonus"); }
    test function owns() { require(Vault.own(1) == 15, "own"); }
}"#,
        ),
    ];
    let artifact = tests("vault.t.ark", &sources);
    assert_eq!(artifact.parameters.len(), 1);
    assert_eq!(
        asm(case(&artifact, "scales")),
        [
            "OP_2",
            "OP_7",
            "OP_MUL",
            "OP_14",
            "OP_NUMEQUAL",
            "OP_VERIFY",
            "OP_1"
        ]
    );
    let owns = case(&artifact, "owns");
    let files: Vec<_> = owns.source_map.iter().map(|r| r.file.as_str()).collect();
    assert_eq!(files, ["base.ark", "vault.ark", "vault.t.ark"]);
    // A test calls the helpers that stay in its bases' files bare too, to the same scripts.
    let bare = (sources[2].1.replace("Base.scaled", "scaled")).replace("Vault.own", "own");
    let bare = tests(
        "vault.t.ark",
        &[sources[0], sources[1], ("vault.t.ark", &bare)],
    );
    for name in ["scales", "owns"] {
        assert_eq!(asm(case(&bare, name)), asm(case(&artifact, name)), "{name}");
    }
}

#[test]
fn a_test_contract_binds_array_and_struct_state_in_source() {
    let sources = [
        (
            "limits.t.ark",
            r#"import "./limits.ark";

test contract LimitsTest() is Limits([1, 2], Policy { cap: 5, fee: 1 }) {
    test function allows_up_to_both_limits() {
        require(Limits.allowed(3));
        require(!Limits.allowed(4));
    }

    test function picks_a_limit(int i) {
        require(i < 0 || i > 1 || Limits.pick(i) == i + 1);
    }
}"#,
        ),
        (
            "limits.ark",
            r#"struct Policy { int cap; int fee; }

contract Limits(int[2] limits, Policy policy) {
    private function allowed(int amount) bool {
        return amount <= limits[0] + limits[1] && amount <= policy.cap;
    }

    private function pick(int i) int { return limits[i]; }

    function spend(int amount) { require(allowed(amount)); }
}"#,
        ),
    ];
    let artifact = tests("limits.t.ark", &sources);
    assert!(artifact.parameters.is_empty());
    let allows = asm(case(&artifact, "allows_up_to_both_limits"));
    for literal in ["OP_1", "OP_2", "OP_3", "OP_4", "OP_5"] {
        assert!(allows.contains(&literal), "{allows:?}");
    }
    // A runtime index into the bound array keeps its bounds check.
    let picks = asm(case(&artifact, "picks_a_limit"));
    assert!(
        picks.windows(2).any(|w| w == ["OP_WITHIN", "OP_VERIFY"]),
        "{picks:?}"
    );
    let placeholder = |op: &&str| op.starts_with('<');
    assert!(!allows.iter().chain(&picks).any(placeholder));
}

#[test]
fn private_helpers_stay_private_outside_test_contracts() {
    let caller = r#"import "fees.ark";
contract Caller(pubkey k) {
    function spend(signature s) { require(checkSig(s, k)); Fees.checkRate(1); }
}"#;
    let error = failure("caller.ark", &[("caller.ark", caller), ("fees.ark", FEES)]);
    assert!(
        error.contains("library function 'Fees.checkRate' is private"),
        "{error}"
    );
    let caller = r#"import "vault.ark";
contract Caller(pubkey k) {
    function spend(signature s) { require(checkSig(s, k)); require(Vault.bump(1) > 0); }
}"#;
    let error = failure(
        "caller.ark",
        &[("caller.ark", caller), ("vault.ark", VAULT)],
    );
    assert!(
        error.contains("'Vault.bump' is not a static function"),
        "{error}"
    );
}

#[test]
fn production_files_cannot_reach_a_test_contract() {
    let tested = r#"test contract Helpers() {
    static function twice(int a) int { return a * 2; }
    test function doubles() { require(twice(2) == 4); }
}"#;
    for import in [
        r#"import "helpers.t.ark";"#,
        r#"import { Helpers as H } from "helpers.t.ark";"#,
    ] {
        for kind in ["contract", "abstract contract"] {
            let source = format!(
                "{import}\n{kind} P(pubkey k) {{ function spend(signature s) {{ require(checkSig(s, k)); }} }}"
            );
            let error = failure("p.ark", &[("p.ark", &source), ("helpers.t.ark", tested)]);
            assert!(
                error.contains("'helpers.t.ark' declares a test contract"),
                "{error}"
            );
        }
    }
    // Nor through a production file a test imports.
    let middle = r#"import "helpers.t.ark";
library Middle { function f(int a) int { return a; } }"#;
    let test = r#"import "middle.ark";
test contract T() { test function t() { require(Middle.f(1) == 1); } }"#;
    let error = failure(
        "t.t.ark",
        &[
            ("t.t.ark", test),
            ("middle.ark", middle),
            ("helpers.t.ark", tested),
        ],
    );
    assert!(error.contains("declares a test contract"), "{error}");

    // A test contract may import one, but not instantiate it.
    let other = r#"import "helpers.t.ark";
test contract Other(int x) { test function t() { require(tx.outputs[0].script == new Helpers()); } }"#;
    let error = failure(
        "other.t.ark",
        &[("other.t.ark", other), ("helpers.t.ark", tested)],
    );
    assert!(
        error.contains("test contract 'Helpers' cannot be instantiated"),
        "{error}"
    );
}

#[test]
fn a_test_contract_compiles_only_into_a_test_artifact() {
    let project = files(&vault_project());
    let error = arkade_compiler::compile_sources("vault.t.ark", &project).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("compiles only into a test artifact"),
        "{error}"
    );
    // Checking it is not an error, as for a library.
    let analysis = analyze("vault.t.ark", &project);
    let errors: Vec<_> = (analysis.check(options(true)).into_iter())
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    // A test contract inherits no spend path of its base.
    let extended = r#"import "vault.ark";
test contract T() is Vault(1, 2) { test function t() { spend(1); } }"#;
    let error = failure("t.t.ark", &[("t.t.ark", extended), ("vault.ark", VAULT)]);
    assert!(error.contains("unknown function 'spend'"), "{error}");
}

#[test]
fn an_abstract_contract_or_a_file_without_tests_has_no_tests() {
    let base = "abstract contract A(int x) { function spend() { require(x > 0); } }";
    let artifact = tests("a.ark", &[("a.ark", base)]);
    assert!(artifact.tests.is_empty());
    assert!(artifact.functions.is_empty());
    assert_eq!(artifact.parameters.len(), 1);
    let vault = r#"import "a.ark"; contract Vault(int n) is A(n) {}"#;
    let artifact = tests("vault.ark", &[("vault.ark", vault), ("a.ark", base)]);
    assert!(artifact.tests.is_empty());
    let group = serde_json::to_value(&artifact.functions[0]).unwrap();
    assert_eq!(group["name"], "spend");
    assert_eq!(group["sourceMap"], serde_json::json!([]));
    assert_eq!(artifact.name, "Vault");
}

#[test]
fn each_require_keeps_its_own_verify_and_checks_skip_internal_guards() {
    let source = r#"contract C(pubkey k) {
    private function first(int[3] values, int i) int {
        require(values[i] > 0, "positive");
        return values[i];
    }
    test function ordered(int i) {
        int[3] values = [1, 2, 3];
        require(first(values, i) > 0 && i < 2, "compound");
        require(first(values, 0) == 1, "again");
        require(i >= 0, "last");
    }
    function spend(signature s) { require(checkSig(s, k)); }
}"#;
    let artifact = tests("c.ark", &[("c.ark", source)]);
    let ordered = case(&artifact, "ordered");
    let tokens = asm(ordered);
    let messages: Vec<_> = checks(ordered).into_iter().map(|(_, m)| m).collect();
    assert_eq!(
        messages,
        ["positive", "compound", "positive", "again", "last"]
    );
    for check in &ordered.checks {
        assert_eq!(tokens[check.at], "OP_VERIFY");
    }
    // The bounds check of `values[i]` verifies too, but is no `require`'s.
    let verifies = tokens.iter().filter(|t| **t == "OP_VERIFY").count();
    assert!(verifies > ordered.checks.len(), "{tokens:?}");
    let last = ordered.checks.last().unwrap();
    assert_eq!(last.at, tokens.len() - 2);
    assert_eq!(tokens[tokens.len() - 1], "OP_1");
    // The helper's statement keeps its location at each call.
    let positive: Vec<_> = (ordered.source_map.iter())
        .filter(|r| r.message.as_deref() == Some("positive"))
        .map(|r| (r.start, r.end))
        .collect();
    assert_eq!(positive.len(), 2);
    assert_eq!(positive[0], positive[1]);
    assert_eq!(positive[0].0, [3, 9]);
}

#[test]
fn known_invalid_indexes_stay_compile_errors() {
    let source = r#"library L {
    private function at(int[2] values, int i) int { return values[i]; }
    test function reads() { require(at([1, 2], 3) == 1); }
}"#;
    let error = failure("l.ark", &[("l.ark", source)]);
    assert!(error.contains("array index '3' is out of range"), "{error}");
}

#[test]
fn fails_names_exactly_one_require_the_test_runs() {
    let compile = |fails: &str, body: &str| {
        let source = format!(
            r#"import "other.ark";
contract C(pubkey k) {{
    private function check(int a) {{ require(a > 0, "positive"); }}
    {fails}
    test function t() {{ {body} }}
    function spend(signature s) {{ require(checkSig(s, k)); }}
}}"#
        );
        let other = r#"library Other { function check(int a) { require(a < 10, "positive"); } }"#;
        tests_with("c.ark", &[("c.ark", &source), ("other.ark", other)], true)
    };
    // Repeated calls run one statement.
    let artifact = compile(r#"@fails("positive")"#, "check(1); check(0);")
        .unwrap()
        .0;
    assert_eq!(artifact.tests[0].fails.as_deref(), Some("positive"));
    for (fails, body, message) in [
        (
            r#"@fails("missing")"#,
            "check(1);",
            r#"no `require` this test runs, directly or through the functions it calls, has the message "missing""#,
        ),
        (
            r#"@fails("positive")"#,
            "check(1); Other.check(1);",
            r#"2 `require` statements this test runs have the message "positive""#,
        ),
        (
            r#"@fails("positive")"#,
            r#"check(1); require(true, "positive");"#,
            "2 `require` statements",
        ),
        (
            r#"@fails("positive") @fails("positive")"#,
            "check(1);",
            "a test function takes one @fails",
        ),
        (
            r#"@fails("positive", "again")"#,
            "check(1);",
            r#"@fails takes one message: @fails("message")"#,
        ),
        (
            r#"@fails(positive)"#,
            "check(1);",
            "@fails takes one message",
        ),
    ] {
        let error = compile(fails, body).unwrap_err();
        assert!(error.contains(message), "{fails} {body}: {error}");
    }
    let source = r#"contract C(pubkey k) {
    @fails("x")
    function spend(signature s) { require(checkSig(s, k), "x"); }
}"#;
    let error = failure("c.ark", &[("c.ark", source)]);
    assert!(
        error.contains("@fails applies only to a test function"),
        "{error}"
    );
}

#[test]
fn tests_are_called_by_no_one_and_bound_by_no_leaf() {
    let called = r#"contract C(pubkey k) {
    test function t() { require(true); }
    function spend(signature s) { t(); require(checkSig(s, k)); }
}"#;
    let error = failure("c.ark", &[("c.ark", called)]);
    assert!(
        error.contains("test function 't' cannot be called"),
        "{error}"
    );
    let tweaked = r#"contract C(pubkey k) {
    test function t() { require(true); }
    function spend(signature s) { require(checkSig(s, k)); }
    function leaf(signature s) tapscript { require(checkSig(s, tweak(operator, t))); }
}"#;
    let error = failure("c.ark", &[("c.ark", tweaked)]);
    assert!(
        error.contains("cannot bind to test function `t`, which is never a spend path"),
        "{error}"
    );
    // A contract still needs a spend path besides its tests.
    let only = "contract C() { test function t() { require(true); } }";
    let error = arkade_compiler::compile_sources("c.ark", &files(&[("c.ark", only)]));
    assert!(error
        .unwrap_err()
        .to_string()
        .contains("must declare at least one"));
}

#[test]
fn a_test_cannot_take_the_name_of_a_member_its_contract_inherits() {
    let base = r#"abstract contract B(int k) {
    virtual private function guard(int x) { require(x > k, "guarded"); }
    function spend(int x) { guard(x); }
    function other(int x) { require(x > 1); }
}"#;
    let replaced = "has the name of a member inherited from 'B', which it would replace";
    // A test taking the place of a helper a spend path calls, or of a spend path, would change
    // the contract's scripts.
    for name in ["guard", "other"] {
        let source = format!(
            "import \"b.ark\";\ncontract C(int k) is B(k) {{\n    test function {name}(int x) {{ require(x > 0); }}\n}}"
        );
        let project = [("c.ark", source.as_str()), ("b.ark", base)];
        let error = failure("c.ark", &project);
        assert!(error.contains(replaced), "{name}: {error}");
        let production = arkade_compiler::compile_sources("c.ark", &files(&project));
        assert!(production.unwrap_err().to_string().contains(replaced));
    }
    // In a test contract it would take the place of a helper the base's helpers call.
    let tested = r#"import "b.ark";
test contract T() is B(1) { test function guard(int x) { require(x > 0); } }"#;
    let error = failure("t.t.ark", &[("t.t.ark", tested), ("b.ark", base)]);
    assert!(error.contains(replaced), "{error}");
}

#[test]
fn fails_names_a_require_the_test_script_runs() {
    let source = r#"library L {
    private function stop() { return; require(false, "never"); }
    @fails("never")
    test function t() { stop(); require(true); }
}"#;
    let error = failure("l.ark", &[("l.ark", source)]);
    assert!(
        error.contains(r#"the `require` with the message "never" never runs in this test"#),
        "{error}"
    );
    // A statement compilation leaves out shares its message with none.
    let shared = r#"library L {
    private function stop() { return; require(true, "x"); }
    @fails("x")
    test function t() { stop(); require(false, "x"); }
}"#;
    let artifact = tests("l.ark", &[("l.ark", shared)]);
    assert_eq!(checks(case(&artifact, "t")), [(1, "x")]);
    // Checking the file finds a message no `require` has, but leaves the rest to compiling.
    let ambiguous = r#"library L {
    private function h(int a) { require(a > 0, "x"); }
    @fails("x")
    test function t() { h(1); require(false, "x"); }
}"#;
    let analysis = analyze("l.ark", &files(&[("l.ark", ambiguous)]));
    let errors: Vec<_> = (analysis.check(options(true)).into_iter())
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    let error = failure("l.ark", &[("l.ark", ambiguous)]);
    assert!(
        error.contains(r#"2 `require` statements this test runs have the message "x""#),
        "{error}"
    );
    // An asset group lookup verifies inside the `require`, which keeps its check.
    let lookup = r#"contract G(AssetId id) {
    function spend() { require(tx.assetGroups.lookup(id), "no group"); }
    @fails("no group")
    test function t() { require(tx.assetGroups.lookup(id), "no group"); }
}"#;
    let artifact = tests("g.ark", &[("g.ark", lookup)]);
    let test = case(&artifact, "t");
    assert_eq!(checks(test), [(3, "no group")]);
    assert_eq!(asm(test)[3], "OP_VERIFY");
}

#[test]
fn tests_trigger_no_spend_path_lint_and_read_no_constructor_parameter() {
    let warnings = |entry: &str, sources: &[(&str, &str)]| -> Vec<String> {
        (analyze(entry, &files(sources)).diagnostics().into_iter())
            .filter(|d| d.severity == Severity::Warning)
            .map(|d| d.message)
            .collect()
    };
    let source = r#"contract C(pubkey k, int unread) {
    function spend(signature s) { require(checkSig(s, k)); }
    test function same() {
        require(tx.outputs[0].script == tx.input.current.script, "same");
        require(unread > 0);
    }
}"#;
    let found = warnings("c.ark", &[("c.ark", source)]);
    // `unread` is read only by a test, which is no spend path.
    assert!(
        found.contains(&"constructor parameter 'unread' is never used".to_string()),
        "{found:?}"
    );
    assert!(!found.iter().any(|w| w.contains("'same'")), "{found:?}");
    // A test contract reads what it passes to a base, which its tests reach through its helpers.
    let tested = r#"import "vault.ark";
test contract T(int offset) is Vault(5, offset) {
    test function t() { require(Vault.bump(1) == 4); }
}"#;
    let found = warnings("t.t.ark", &[("t.t.ark", tested), ("vault.ark", VAULT)]);
    assert!(!found.iter().any(|w| w.contains("never used")), "{found:?}");
}

#[test]
fn a_child_failing_behind_a_base_helper_is_located_at_the_test() {
    let vault = r#"import "child.ark";
contract Vault(pubkey owner) {
    private function pays() bool { return tx.outputs[0].script == new Child(owner); }
    function spend() { require(pays()); }
}"#;
    let child = r#"contract Child(pubkey owner) {
    private function at(int i) int { int[2] a = [1, 2]; return a[i]; }
    function spend() { require(at(5) == 1); }
}"#;
    let tested = r#"import "vault.ark";
test contract T(pubkey k) is Vault(k) {
    test function pays() { require(Vault.pays()); }
}"#;
    let project = files(&[
        ("t.t.ark", tested),
        ("vault.ark", vault),
        ("child.ark", child),
    ]);
    let analysis = analyze("t.t.ark", &project);
    let errors = analysis
        .compile_tests_with(options(true), &Default::default())
        .unwrap_err();
    assert!(
        errors[0]
            .message
            .contains("contract 'Child' does not compile on its own"),
        "{errors:?}"
    );
    let span = errors[0].span.expect("located");
    assert_eq!(&tested[span.start..span.end], "pays");
}

#[test]
fn a_base_helper_a_test_calls_meets_the_checks_of_its_bindings() {
    let renewing = r#"abstract contract A(int window) {
    private function renew() { requireRenewal(window); }
    function spend() { renew(); }
}"#;
    let vault = r#"contract V(int window) {
    private function renew() { requireRenewal(window); }
    function spend() { renew(); }
}"#;
    for (base, path) in [("A", renewing), ("V", vault)] {
        let tested = format!(
            "import \"b.ark\";\ntest contract T() is {base}(0) {{\n    test function t() {{ {base}.renew(); }}\n}}"
        );
        let error = failure("t.t.ark", &[("t.t.ark", &tested), ("b.ark", path)]);
        assert!(
            error.contains("requireRenewal window must be at least 1, got 0"),
            "{base}: {error}"
        );
    }
}

#[test]
fn a_test_contract_completes_the_helpers_it_calls_qualified() {
    let project = files(&vault_project());
    let analysis = analyze("vault.t.ark", &project);
    let offset = VAULT_TEST.find("Vault.bump(1)").unwrap();
    let visible = analysis.symbols().visible_at("vault.t.ark", offset);
    let names: Vec<_> = visible.iter().map(|(name, _)| *name).collect();
    for name in ["Vault.bump", "Fees.checkRate", "Fees.calculate"] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }
    // A contract importing them does not see them.
    let production = r#"import "vault.ark";
contract P(int k) { function spend() { require(k > 0); } }"#;
    let analysis = analyze(
        "p.ark",
        &files(&[("p.ark", production), ("vault.ark", VAULT)]),
    );
    let visible = analysis
        .symbols()
        .visible_at("p.ark", production.find("require").unwrap());
    assert!(!visible.iter().any(|(name, _)| *name == "Vault.bump"));
}

#[test]
fn each_case_lists_a_push_token_per_input_leaf() {
    let source = r#"struct Fraction { int n; int d; }
    library L {
        const int BASIS = 10_000;

        @case(1, 2)
        @case(-7, -14)
        @case(BASIS, BASIS * 2)
        test function doubles(int x, int want) {
            require(x * 2 == want);
        }

        @case(0x00FF, true, "ab", [1, 2], [Fraction { d: 3, n: 1 }, Fraction { n: 0, d: 1 }])
        test function mixed(bytes b, bool flag, bytes text, int[2] xs, Fraction[2] fs) {
            require(flag && b.length == text.length && xs[0] < fs[0].d);
        }

        test function plain() {
            require(1 == 1);
        }
    }"#;
    let artifact = tests("l.ark", &[("l.ark", source)]);
    assert_eq!(
        case(&artifact, "doubles").cases,
        [["1", "2"], ["-7", "-14"], ["10000", "20000"]]
    );
    assert_eq!(
        case(&artifact, "mixed").cases,
        [["0x00ff", "1", "0x6162", "1", "2", "1", "3", "0", "1"]]
    );
    let json = serde_json::to_value(&artifact).unwrap();
    assert!(json["tests"][2].get("cases").is_none());
    assert_eq!(
        json["tests"][1]["arkade"]["inputs"][4]["type"],
        "Fraction[2]"
    );
}

#[test]
fn each_assume_lists_its_verify_and_stays_in_tests() {
    let source = r#"library L {
        function positive(int x) bool { return x > 0; }

        test function halves(int x, int y) {
            assume(positive(x));
            require(x / 2 <= x, "grows");
            assume(y != 0);
            require(x / y <= x);
        }

        test function plain() { require(1 == 1); }
    }"#;
    let artifact = tests("l.ark", &[("l.ark", source)]);
    let halves = case(&artifact, "halves");
    assert_eq!(halves.assumes.len(), 2);
    assert!(halves
        .assumes
        .iter()
        .all(|&at| asm(halves)[at] == "OP_VERIFY"));
    let grows = checks(halves)[0].0;
    assert!(halves.assumes[0] < grows && grows < halves.assumes[1]);
    let json = serde_json::to_value(&artifact).unwrap();
    assert!(json["tests"][1].get("assumes").is_none());

    let outside = "library L { function f(int x) int { assume(x > 0); return x; } }";
    assert!(failure("l.ark", &[("l.ark", outside)]).contains("assume applies only in a test"));
    let not_bool = "library L { test function t(int x) { assume(x); require(x == x); } }";
    assert!(failure("l.ark", &[("l.ark", not_bool)]).contains("bool"));
}

#[test]
fn a_case_gives_each_parameter_a_constant_of_its_type() {
    let library = |members: &str| format!("struct P {{ int x; int y; }} library L {{ {members} }}");
    let error = |members: &str| failure("l.ark", &[("l.ark", &library(members))]);
    for (members, expected) in [
        (
            "@case(1) test function t(int a, int b) { require(a == b); }",
            "@case gives 1 values to 2 parameters",
        ),
        (
            "@case(1) test function t() { require(1 == 1); }",
            "@case gives 1 values to 0 parameters",
        ),
        (
            "@case(true) test function t(int a) { require(a == 1); }",
            "@case value 'a' expects int, got bool",
        ),
        (
            "@case(0x00) test function t(bytes32 a) { require(a.length == 32); }",
            "@case value 'a' expects bytes32, got bytes",
        ),
        (
            "@case([1, true]) test function t(int[2] a) { require(a[0] == 1); }",
            "@case value 'a[1]' expects int, got bool",
        ),
        (
            "@case([1]) test function t(int[2] a) { require(a[0] == 1); }",
            "@case value 'a' expects int[2], got int[1]",
        ),
        (
            "@case(P { x: 1 }) test function t(P p) { require(p.x == 1); }",
            "@case value 'p' is missing the field 'y'",
        ),
        (
            "@case(a + 1) test function t(int a) { require(a == 1); }",
            "@case value 'a' must be a constant or a literal",
        ),
        (
            "@case(tx.version) test function t(int a) { require(a == 1); }",
            "@case value 'a' must be a constant or a literal",
        ),
        (
            "@case(1) function f(int a) int { return a; }",
            "@case applies only to a test function",
        ),
    ] {
        assert_eq!(error(members), expected, "{members}");
    }
}
