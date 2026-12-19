//! Runs the tests of a test artifact on a VM: each `@case`, values a caller names, and generated
//! ones. The VM is a trait, so the engine linked with the `engine` feature, a host's, and a
//! fake one in a test all serve.

mod fuzz;

use std::collections::BTreeMap;
use std::str;

pub use fuzz::{Counterexample, Fuzz, Fuzzed};

use crate::front::syntax::ast::{flatten_value, Path, TypeLeaf};
use crate::language::types::TypeName;
use crate::products::artifact::{TestArtifact, TestCase};
use crate::vm::assembly::decimal_scriptnum;
use crate::vm::limits::MAX_ELEMENT_SIZE;

/// What runs Arkade Script as the operator runs an input's.
pub trait Vm {
    /// Instantiates `asm` with `values` filling its placeholders, each named as its token names
    /// it. Fails when it cannot, for example when a placeholder has no value.
    fn load(
        &self,
        asm: &[String],
        values: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Box<dyn Script>, String>;
}

/// An instantiated script.
pub trait Script {
    /// Runs with `witness` as the stack, bottom first.
    fn run(&self, witness: &[Vec<u8>]) -> Result<(), Failure>;
}

/// Why a script did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// The VM failed an `OP_VERIFY`.
    pub verify: bool,
    /// Index in the script's `asm` of the instruction the VM failed at.
    pub instruction: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Passed,
    Failed,
    /// The inputs broke an `assume`, so the run says nothing about the test.
    Discarded,
}

/// How one run of a test went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// The VM's failure, which an `@fails` test that passed has too.
    pub failure: Option<Failure>,
    /// The statement the VM failed in.
    pub location: Option<Location>,
}

/// A 1-based position in a file of the artifact's `source`, the column in UTF-16 code units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
}

/// One test of an artifact, instantiated on a VM.
pub struct Runner<'a> {
    artifact: &'a TestArtifact,
    test: &'a TestCase,
    leaves: Vec<TypeLeaf>,
    script: Box<dyn Script>,
}

impl<'a> Runner<'a> {
    /// Instantiates `test` with `values` filling its constructor placeholders.
    pub fn new(
        vm: &dyn Vm,
        artifact: &'a TestArtifact,
        test: &'a TestCase,
        values: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, String> {
        let mut leaves = Vec::new();
        for input in &test.arkade.inputs {
            let ty = TypeName::parse(&input.param_type);
            let flat = flatten_value(&Path::new(&input.name), &ty, &artifact.structs);
            leaves.extend(flat.map_err(|error| error.to_string())?);
        }
        let script = vm.load(&test.arkade.asm, values)?;
        Ok(Runner {
            artifact,
            test,
            leaves,
            script,
        })
    }

    /// The test's inputs expanded to their scalars, in declaration order.
    pub fn leaves(&self) -> &[TypeLeaf] {
        &self.leaves
    }

    /// Runs the test with `inputs`, the stack item of each leaf.
    pub fn run(&self, inputs: &[Vec<u8>]) -> Outcome {
        // The first scalar is on top of the stack.
        let witness: Vec<_> = inputs.iter().rev().cloned().collect();
        let failure = self.script.run(&witness).err();
        let at = failure.as_ref().and_then(|failure| failure.instruction);
        let verify = at.filter(|_| failure.as_ref().is_some_and(|failure| failure.verify));
        let test = self.test;
        let expected = |message: &String, at| {
            (test.checks.iter()).any(|check| check.at == at && check.message == *message)
        };
        let verdict = match (&test.fails, verify) {
            (_, Some(at)) if test.assumes.contains(&at) => Verdict::Discarded,
            (None, _) if failure.is_none() => Verdict::Passed,
            (Some(message), Some(at)) if expected(message, at) => Verdict::Passed,
            _ => Verdict::Failed,
        };
        let range = at.and_then(|at| {
            (test.source_map.iter()).find(|range| range.asm[0] <= at && at < range.asm[1])
        });
        Outcome {
            verdict,
            location: range.map(|range| Location {
                file: range.file.clone(),
                line: range.start[0],
                column: range.start[1],
            }),
            failure,
        }
    }

    /// Runs the test with its `@case` at `index`.
    pub fn case(&self, index: usize) -> Result<Outcome, String> {
        let name = &self.test.name;
        let tokens = (self.test.cases.get(index)).ok_or(format!("{name} has no case {index}"))?;
        if tokens.len() != self.leaves.len() {
            let (given, wanted) = (tokens.len(), self.leaves.len());
            return Err(format!(
                "case {index} has {given} values for {wanted} inputs"
            ));
        }
        let item = |token: &String| {
            let item = match token.strip_prefix("0x") {
                Some(digits) => unhex(digits),
                None => decimal_scriptnum(token, MAX_ELEMENT_SIZE),
            };
            item.ok_or(format!("case {index}: unsupported value {token}"))
        };
        let inputs: Vec<_> = tokens.iter().map(item).collect::<Result<_, _>>()?;
        Ok(self.run(&inputs))
    }

    /// Runs the test with the stack item `values` has for each leaf, by its name.
    pub fn named(&self, values: &BTreeMap<String, Vec<u8>>) -> Result<Outcome, String> {
        let item = |leaf: &TypeLeaf| {
            let name = &leaf.emitted_name;
            (values.get(name).cloned()).ok_or(format!("no value for input {name}"))
        };
        let inputs: Vec<_> = self.leaves.iter().map(item).collect::<Result<_, _>>()?;
        Ok(self.run(&inputs))
    }
}

/// One run of a test: of its case at index `case`, or of the test itself when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub case: Option<usize>,
    /// How it ran, or why it could not, for example a missing input value.
    pub outcome: Result<Outcome, String>,
}

/// Every run of one test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub test: String,
    pub runs: Vec<Run>,
    /// Its generated inputs, when asked for and the test has inputs.
    pub fuzzed: Option<Result<Fuzzed, String>>,
}

/// Runs every test of `artifact`, in order: each of its cases, or the test once when it has
/// none, with `values` filling the constructor placeholders and the inputs no case gives. With
/// `fuzz`, a test with inputs also runs with generated ones, in place of the run without a case.
pub fn run_tests(
    vm: &dyn Vm,
    artifact: &TestArtifact,
    values: &BTreeMap<String, Vec<u8>>,
    fuzz: Option<Fuzz>,
) -> Vec<Report> {
    let report = |test: &TestCase| {
        let (mut runs, mut fuzzed) = (Vec::new(), None);
        match Runner::new(vm, artifact, test, values) {
            Err(reason) => runs.push(Run {
                case: None,
                outcome: Err(reason),
            }),
            Ok(runner) => {
                let fuzz = fuzz.filter(|_| !runner.leaves().is_empty());
                runs.extend((0..test.cases.len()).map(|case| Run {
                    case: Some(case),
                    outcome: runner.case(case),
                }));
                if runs.is_empty() && fuzz.is_none() {
                    runs.push(Run {
                        case: None,
                        outcome: runner.named(values),
                    });
                }
                fuzzed = fuzz.map(|fuzz| runner.fuzz(fuzz));
            }
        }
        Report {
            test: test.name.clone(),
            runs,
            fuzzed,
        }
    };
    artifact.tests.iter().map(report).collect()
}

fn unhex(digits: &str) -> Option<Vec<u8>> {
    let digit = |pair: &[u8]| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok();
    match digits.len() % 2 {
        0 => digits.as_bytes().chunks(2).map(digit).collect(),
        _ => None,
    }
}

/// The VM of the emulator's Go engine, linked into the binary.
#[cfg(feature = "engine")]
pub struct Engine;

#[cfg(feature = "engine")]
impl Vm for Engine {
    fn load(
        &self,
        asm: &[String],
        values: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Box<dyn Script>, String> {
        Ok(Box::new(arkade_engine::Script::load(asm, values)?))
    }
}

#[cfg(feature = "engine")]
impl Script for arkade_engine::Script {
    fn run(&self, witness: &[Vec<u8>]) -> Result<(), Failure> {
        arkade_engine::Script::run(self, witness).map_err(|failure| Failure {
            message: failure.message,
            verify: failure.verify,
            instruction: failure.instruction,
        })
    }
}
