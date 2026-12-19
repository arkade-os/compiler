//! Test artifacts run on the operator's VM, linked with `--features engine`.
#![cfg(feature = "engine")]
#![allow(clippy::unwrap_used, reason = "a failing test should panic")]

use std::collections::BTreeMap;

use arkade_compiler::artifact::{TestArtifact, TestCase};
use arkade_compiler::testing::{run_tests, Engine, Fuzz, Outcome, Report, Runner, Verdict};
use arkade_compiler::{analyze_file, CompileOptions};

fn artifact(file: &str) -> TestArtifact {
    let analysis = analyze_file(format!("tests/e2e/contracts/{file}"));
    analysis.compile_tests(CompileOptions::default()).unwrap()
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

fn test<'a>(artifact: &'a TestArtifact, name: &str) -> &'a TestCase {
    artifact
        .tests
        .iter()
        .find(|test| test.name == name)
        .unwrap()
}

fn run(
    artifact: &TestArtifact,
    name: &str,
    values: &BTreeMap<String, Vec<u8>>,
) -> Result<Outcome, String> {
    Runner::new(&Engine, artifact, test(artifact, name), values)?.named(values)
}

fn report<'a>(reports: &'a [Report], name: &str) -> &'a Report {
    reports.iter().find(|report| report.test == name).unwrap()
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
        let outcome = run(artifact, name, &values).unwrap();
        let passed = outcome.verdict == Verdict::Passed;
        assert_eq!(passed, pass, "{name} {values:?}: {outcome:?}");
    }
}

#[test]
fn a_failure_names_the_instruction_and_statement_of_its_verify() {
    let vault_test = artifact("unit_vault.t.ark");
    let checks = &test(&vault_test, "wrong_message").checks;
    let negative = checks.iter().find(|check| check.message == "negative rate");

    let outcome = run(&vault_test, "wrong_message", &ints(&[])).unwrap();
    let failure = outcome.failure.unwrap();
    assert!(failure.verify);
    assert_eq!(failure.instruction, negative.map(|check| check.at));
    assert!(outcome.location.unwrap().file.ends_with("unit_fees.ark"));
}

#[test]
fn a_missing_value_is_refused_not_failed() {
    let vault = artifact("unit_vault.ark");
    let vault_test = artifact("unit_vault.t.ark");
    let input = run(&vault_test, "ordered", &ints(&[]));
    assert!(input.unwrap_err().contains("no value for input a"));
    let placeholder = run(&vault, "bump_reads_offset", &ints(&[]));
    assert!(placeholder.unwrap_err().contains("no value for <"));
}

#[test]
fn each_case_runs_with_its_own_values() {
    let vault_test = artifact("unit_vault.t.ark");
    let reports = run_tests(&Engine, &vault_test, &BTreeMap::new(), None);
    let passed = |name: &str| -> Vec<bool> {
        let runs = &report(&reports, name).runs;
        assert!(runs.iter().enumerate().all(|(i, run)| run.case == Some(i)));
        let passed = |outcome: &Outcome| outcome.verdict == Verdict::Passed;
        (runs
            .iter()
            .map(|run| run.outcome.as_ref().is_ok_and(passed)))
        .collect()
    };
    assert_eq!(passed("ordered_cases"), [true, true]);
    assert_eq!(passed("mixed_cases"), [true, false]);
    assert_eq!(passed("second_fails_case"), [true]);
    // An array and a struct input take their leaves in declaration order.
    assert_eq!(passed("nested_cases"), [true, false]);

    let plain = &report(&reports, "ordered").runs;
    assert_eq!(plain.len(), 1);
    assert!(plain[0].case.is_none() && plain[0].outcome.is_err());
}

#[test]
fn fuzzing_shrinks_a_failure_and_repeats_from_its_seed() {
    let halves = artifact("unit_fuzz.ark");
    let fuzz = Fuzz {
        rounds: 100,
        seed: 7,
    };
    let reports = run_tests(&Engine, &halves, &BTreeMap::new(), Some(fuzz));
    let fuzzed = |name: &str| report(&reports, name).fuzzed.clone().unwrap().unwrap();

    let within = fuzzed("half_is_within_one");
    assert_eq!((within.runs, within.failure), (100, None));
    assert!(within.discarded > 0);

    let inexact = fuzzed("division_is_exact").failure.unwrap();
    assert_eq!(inexact.source, "@case(Ratio { n: 1, d: 2 })");
    assert_eq!(inexact.outcome.verdict, Verdict::Failed);
    assert_eq!(inexact.outcome.location.unwrap().line, 21);

    let nothing = fuzzed("nothing_satisfies");
    assert_eq!((nothing.runs, nothing.failure), (0, None));

    let case = &report(&reports, "a_case_can_break_an_assume").runs[0];
    assert_eq!(case.outcome.clone().unwrap().verdict, Verdict::Discarded);

    assert_eq!(
        run_tests(&Engine, &halves, &BTreeMap::new(), Some(fuzz)),
        reports
    );
    let other = Fuzz { seed: 8, ..fuzz };
    let other = run_tests(&Engine, &halves, &BTreeMap::new(), Some(other));
    assert_ne!(
        report(&other, "half_is_within_one"),
        report(&reports, "half_is_within_one")
    );
}
