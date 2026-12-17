//! Test artifacts run on the operator's VM, linked with `--features engine`.
#![cfg(feature = "engine")]
#![allow(clippy::unwrap_used, reason = "a failing test should panic")]

use std::collections::BTreeMap;

use arkade_compiler::{analyze_file, CompileOptions};

fn artifact(file: &str) -> serde_json::Value {
    let analysis = analyze_file(format!("tests/e2e/contracts/{file}"));
    let tests = analysis.compile_tests(CompileOptions::default()).unwrap();
    serde_json::to_value(tests).unwrap()
}

/// Minimal script number encoding, little-endian sign-magnitude.
fn int(value: i64) -> Vec<u8> {
    let mut bytes: Vec<u8> = value.unsigned_abs().to_le_bytes().into_iter().collect();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|byte| byte & 0x80 != 0) {
        bytes.push(0);
    }
    if value < 0 {
        *bytes.last_mut().unwrap() |= 0x80;
    }
    bytes
}

fn ints(pairs: &[(&str, i64)]) -> BTreeMap<String, Vec<u8>> {
    pairs
        .iter()
        .map(|&(name, value)| (name.to_string(), int(value)))
        .collect()
}

#[test]
fn tests_pass_or_fail_as_their_assertions_say() {
    let fees = artifact("unit_fees.ark");
    let vault = artifact("unit_vault.ark");
    let vault_test = artifact("unit_vault.t.ark");
    for (artifact, name, values, pass) in [
        (&fees, "calculates_half", ints(&[]), true),
        (&fees, "rejects_rate_above_basis", ints(&[]), true),
        (
            &vault,
            "bump_reads_offset",
            ints(&[("minimum", 5), ("offset", 3)]),
            true,
        ),
        (&vault_test, "bump_adds_offset", ints(&[]), true),
        (&vault_test, "vault_rejects_negative_rate", ints(&[]), true),
        (
            &vault_test,
            "bump_is_monotonic",
            ints(&[("a", 1), ("b", 2)]),
            true,
        ),
        (
            &vault_test,
            "bump_is_monotonic",
            ints(&[("a", 2), ("b", 1)]),
            true,
        ),
        (&vault_test, "ordered", ints(&[("a", 1), ("b", 2)]), true),
        (&vault_test, "ordered", ints(&[("a", 2), ("b", 1)]), false),
        (&vault_test, "wrong_message", ints(&[]), false),
        (&vault_test, "second_fails", ints(&[("a", 1)]), true),
        (&vault_test, "second_fails", ints(&[("a", 0)]), false),
        (&vault_test, "bounded", ints(&[("i", 0)]), true),
        (&vault_test, "bounded", ints(&[("i", 5)]), false),
    ] {
        let outcome = arkade_engine::run_test(artifact, name, &values).unwrap();
        assert_eq!(outcome.passed, pass, "{name} {values:?}: {outcome:?}");
    }
}

#[test]
fn a_failure_names_the_instruction_of_its_verify() {
    let vault_test = artifact("unit_vault.t.ark");
    let tests = vault_test["tests"].as_array().unwrap();
    let wrong = tests
        .iter()
        .find(|test| test["name"] == "wrong_message")
        .unwrap();
    let checks = wrong["checks"].as_array().unwrap();
    let negative = checks
        .iter()
        .find(|check| check["message"] == "negative rate")
        .unwrap();

    let outcome = arkade_engine::run_test(&vault_test, "wrong_message", &ints(&[])).unwrap();
    assert_eq!(
        outcome.instruction,
        negative["at"]
            .as_u64()
            .and_then(|at| usize::try_from(at).ok()),
        "{outcome:?}"
    );
}

#[test]
fn a_missing_input_is_refused_not_failed() {
    let error = arkade_engine::run_test(&artifact("unit_vault.t.ark"), "ordered", &ints(&[]));
    assert!(error.unwrap_err().contains("no value for input"));
}
