//! The test runner, on a VM that fails where a test of this file tells it to.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use arkade_compiler::artifact::TestArtifact;
use arkade_compiler::testing::{run_tests, Failure, NotRun, Report, Runner, Script, Verdict, Vm};
use arkade_compiler::{analyze, CompileOptions};

const SOURCE: &str = r#"struct Pair { int x; bool on; }
library L {
    test function plain() { require(1 == 1); }

    @fails("odd")
    test function property(int a, int b) {
        require(a < 100, "big");
        require(b % 2 == 0, "odd");
    }

    @case([Pair { x: -128, on: true }, Pair { x: 0, on: false }], 0x00ff)
    test function shaped(Pair[2] pairs, bytes tail) {
        require(pairs[0].on || tail.length > pairs[1].x);
    }

    test function grouped(AssetGroup group) { require(group.numInputs >= 0); }
}"#;

fn artifact() -> TestArtifact {
    let sources = BTreeMap::from([("l.ark".to_string(), SOURCE.to_string())]);
    let compiled = analyze("l.ark", &sources).compile_tests(CompileOptions::default());
    compiled.unwrap()
}

/// What a run fails with: a verify at an `asm` index, another error there, or nothing.
type Fails = Rc<dyn Fn(&[Vec<u8>]) -> Option<(bool, usize)>>;

struct Fake(Fails);

impl Vm for Fake {
    fn load(
        &self,
        asm: &[String],
        values: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Box<dyn Script>, String> {
        let placeholder = |token: &&String| token.starts_with('<');
        match asm.iter().find(placeholder).filter(|_| values.is_empty()) {
            Some(token) => Err(format!("no value for {token}")),
            None => Ok(Box::new(Fake(self.0.clone()))),
        }
    }
}

impl Script for Fake {
    fn run(&self, witness: &[Vec<u8>]) -> Result<(), Failure> {
        // Inputs in declaration order: the witness has the first on top.
        let inputs: Vec<_> = witness.iter().rev().cloned().collect();
        match (self.0)(&inputs) {
            None => Ok(()),
            Some((verify, at)) => Err(Failure {
                message: "failed".to_string(),
                verify,
                instruction: Some(at),
            }),
        }
    }
}

fn report<'a>(reports: &'a [Report], name: &str) -> &'a Report {
    reports.iter().find(|report| report.test == name).unwrap()
}

#[test]
fn a_verdict_follows_fails_then_success() {
    let artifact = artifact();
    let property = artifact
        .tests
        .iter()
        .find(|test| test.name == "property")
        .unwrap();
    let check = |message: &str| {
        let found = property
            .checks
            .iter()
            .find(|check| check.message == message);
        found.unwrap().at
    };
    let (big, odd) = (check("big"), check("odd"));
    for (fails, verdict) in [
        (None, Verdict::Failed),
        (Some((true, odd)), Verdict::Passed),
        (Some((true, big)), Verdict::Failed),
        (Some((false, odd)), Verdict::Failed),
    ] {
        let vm = Fake(Rc::new(move |_| fails));
        let runner = Runner::new(&vm, &artifact, property, &BTreeMap::new()).unwrap();
        let outcome = runner.run(&[vec![1], vec![2]]);
        assert_eq!(outcome.verdict, verdict, "{fails:?}");
        let line = outcome.location.map(|at| (at.file, at.line));
        let expected = match fails {
            Some((_, at)) if at == big => Some(7),
            Some(_) => Some(8),
            None => None,
        };
        assert_eq!(line, expected.map(|line| ("l.ark".to_string(), line)));
    }
}

#[test]
fn a_case_gives_each_leaf_its_item_first_leaf_on_top() {
    let artifact = artifact();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let record = seen.clone();
    let vm = Fake(Rc::new(move |inputs| {
        record.borrow_mut().push(inputs.to_vec());
        None
    }));
    let reports = run_tests(&vm, &artifact, &BTreeMap::new());

    let shaped = report(&reports, "shaped");
    assert_eq!(shaped.runs[0].case, Some(0));
    let passed = |report: &Report| {
        report.runs[0]
            .outcome
            .clone()
            .map(|outcome| outcome.verdict)
    };
    assert_eq!(passed(shaped), Ok(Verdict::Passed));
    assert_eq!(passed(report(&reports, "plain")), Ok(Verdict::Passed));
    let items: Vec<Vec<u8>> = vec![vec![0x80, 0x80], vec![1], vec![], vec![], vec![0, 0xff]];
    assert_eq!(*seen.borrow(), [vec![], items]);

    let missing = &report(&reports, "property").runs[0];
    assert_eq!(missing.case, None);
    let reason = missing.outcome.as_ref().unwrap_err().to_string();
    assert_eq!(reason, "no value for input a");
    let shaped = artifact
        .tests
        .iter()
        .find(|test| test.name == "shaped")
        .unwrap();
    let runner = Runner::new(&vm, &artifact, shaped, &BTreeMap::new()).unwrap();
    assert_eq!(
        runner.case(1).unwrap_err().to_string(),
        "shaped has no case 1"
    );
    let names: Vec<_> = runner
        .leaves()
        .iter()
        .map(|leaf| &leaf.emitted_name)
        .collect();
    assert_eq!(
        names,
        ["pairs.0.x", "pairs.0.on", "pairs.1.x", "pairs.1.on", "tail"]
    );
}

#[test]
fn a_test_missing_a_value_is_skipped_and_one_that_cannot_run_is_invalid() {
    struct Broken;
    impl Vm for Broken {
        fn load(
            &self,
            _: &[String],
            _: &BTreeMap<String, Vec<u8>>,
        ) -> Result<Box<dyn Script>, String> {
            Err("unsupported token".to_string())
        }
    }
    let artifact = artifact();
    let outcome = |vm: &dyn Vm, name: &str| {
        let reports = run_tests(vm, &artifact, &BTreeMap::new());
        report(&reports, name).runs[0].outcome.clone().map(|_| ())
    };
    let missing = NotRun::Missing("input a".to_string());
    assert_eq!(outcome(&Fake(Rc::new(|_| None)), "property"), Err(missing));
    let invalid = NotRun::Invalid("unsupported token".to_string());
    assert_eq!(outcome(&Broken, "plain"), Err(invalid.clone()));
    assert_eq!(outcome(&Broken, "shaped"), Err(invalid));

    let shaped = (artifact.tests.iter())
        .find(|test| test.name == "shaped")
        .unwrap();
    let vm = Fake(Rc::new(|_| None));
    let runner = Runner::new(&vm, &artifact, shaped, &BTreeMap::new()).unwrap();
    let invalid = NotRun::Invalid("shaped has no case 1".to_string());
    assert_eq!(runner.case(1).unwrap_err(), invalid);
}
