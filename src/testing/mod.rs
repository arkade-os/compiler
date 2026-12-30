//! Runs the tests of a test artifact on a VM: each `@case`, or values a caller names.
//! The VM is a trait, so the engine linked with the `engine` feature, a host's, and a fake one
//! in a test all serve.

use std::collections::BTreeMap;
use std::{fmt, str};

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

/// Why a test did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRun {
    /// No value was given for this input or constructor placeholder, which a caller may give.
    Missing(String),
    /// The test cannot run as the artifact writes it, or the VM refused it.
    Invalid(String),
}

impl fmt::Display for NotRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotRun::Missing(what) => write!(f, "no value for {what}"),
            NotRun::Invalid(reason) => f.write_str(reason),
        }
    }
}

/// One test of an artifact, instantiated on a VM.
pub struct Runner<'a> {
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
    ) -> Result<Self, NotRun> {
        let mut leaves = Vec::new();
        for input in &test.arkade.inputs {
            let ty = TypeName::parse(&input.param_type);
            let flat = flatten_value(&Path::new(&input.name), &ty, &artifact.structs);
            leaves.extend(flat.map_err(|error| NotRun::Invalid(error.to_string()))?);
        }
        let unfilled = (test.arkade.asm.iter()).find(|token| {
            let name = token
                .strip_prefix('<')
                .and_then(|name| name.strip_suffix('>'));
            name.is_some_and(|name| !values.contains_key(name))
        });
        if let Some(token) = unfilled {
            return Err(NotRun::Missing(token.clone()));
        }
        let script = vm.load(&test.arkade.asm, values).map_err(NotRun::Invalid)?;
        Ok(Runner {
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
    pub fn case(&self, index: usize) -> Result<Outcome, NotRun> {
        let name = &self.test.name;
        let tokens = (self.test.cases.get(index))
            .ok_or_else(|| NotRun::Invalid(format!("{name} has no case {index}")))?;
        if tokens.len() != self.leaves.len() {
            let (given, wanted) = (tokens.len(), self.leaves.len());
            return Err(NotRun::Invalid(format!(
                "case {index} has {given} values for {wanted} inputs"
            )));
        }
        let item = |token: &String| {
            let item = match token.strip_prefix("0x") {
                Some(digits) => unhex(digits),
                None => decimal_scriptnum(token, MAX_ELEMENT_SIZE),
            };
            item.ok_or_else(|| NotRun::Invalid(format!("case {index}: unsupported value {token}")))
        };
        let inputs: Vec<_> = tokens.iter().map(item).collect::<Result<_, _>>()?;
        Ok(self.run(&inputs))
    }

    /// Runs the test with the stack item `values` has for each leaf, by its name.
    pub fn named(&self, values: &BTreeMap<String, Vec<u8>>) -> Result<Outcome, NotRun> {
        let item = |leaf: &TypeLeaf| {
            let name = &leaf.emitted_name;
            (values.get(name).cloned()).ok_or_else(|| NotRun::Missing(format!("input {name}")))
        };
        let inputs: Vec<_> = self.leaves.iter().map(item).collect::<Result<_, _>>()?;
        Ok(self.run(&inputs))
    }
}

/// One run of a test: of its case at index `case`, or of the test itself when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub case: Option<usize>,
    /// How it ran, or why it could not.
    pub outcome: Result<Outcome, NotRun>,
}

/// Every run of one test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub test: String,
    pub runs: Vec<Run>,
}

/// Runs every test of `artifact`, in order: each of its cases, or the test once when it has
/// none, with `values` filling the constructor placeholders and the inputs no case gives.
pub fn run_tests(
    vm: &dyn Vm,
    artifact: &TestArtifact,
    values: &BTreeMap<String, Vec<u8>>,
) -> Vec<Report> {
    let report = |test: &TestCase| {
        let mut runs = Vec::new();
        match Runner::new(vm, artifact, test, values) {
            Err(reason) => runs.push(Run {
                case: None,
                outcome: Err(reason),
            }),
            Ok(runner) => {
                runs.extend((0..test.cases.len()).map(|case| Run {
                    case: Some(case),
                    outcome: runner.case(case),
                }));
                if runs.is_empty() {
                    runs.push(Run {
                        case: None,
                        outcome: runner.named(values),
                    });
                }
            }
        }
        Report {
            test: test.name.clone(),
            runs,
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
