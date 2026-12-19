//! Generated inputs for a test: values by type, the search for a failing set, and its shrinking
//! to the `@case` that repeats it.

use sha2::{Digest, Sha256};

use super::{Outcome, Runner, Verdict};
use crate::front::syntax::ast::{StructDefinition, TypeLeaf};
use crate::language::types::{builtin_struct_fields, TypeName};
use crate::vm::assembly::decimal_scriptnum;
use crate::vm::limits::MAX_ELEMENT_SIZE;

/// How many generated inputs to run a test with, and the seed they come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fuzz {
    pub rounds: u32,
    pub seed: u64,
}

/// How the generated inputs of a test ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fuzzed {
    /// The inputs the test ran with, the failing one included.
    pub runs: u32,
    /// The inputs that broke an `assume`.
    pub discarded: u32,
    pub failure: Option<Counterexample>,
}

/// A failing input, shrunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    /// The `@case(...)` that repeats the failure.
    pub source: String,
    pub outcome: Outcome,
}

/// Inputs tried for each one wanted, when `assume` rejects most.
const DISCARD_FACTOR: u32 = 10;
const SHRINK_BUDGET: u32 = 2000;

/// Valid x-only keys: those of the secrets `01..01` to `08..08`.
const KEYS: [&str; 8] = [
    "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
    "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
    "531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
    "462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b",
    "62c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7",
    "f006a18d5653c4edf5391ff23a61f03ff83d237e880ee61187fa9f379a028e0a",
    "989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f",
    "f991f944d1e1954a7fc8b9bf62e0d78f015f4c07762d505e20e6c45260a3661b",
];

const EDGES: [i128; 14] = [
    0,
    1,
    -1,
    2,
    127,
    128,
    255,
    256,
    65535,
    65536,
    0x7fff_ffff,
    -0x8000_0000,
    0x7fff_ffff_ffff_ffff,
    -0x8000_0000_0000_0000,
];

impl Runner<'_> {
    /// Runs the test with up to `fuzz.rounds` generated inputs that meet its `assume`s, stopping
    /// at the first that fails. The inputs depend only on the seed and the test's name. Fails
    /// when an input has a type with no generator.
    pub fn fuzz(&self, fuzz: Fuzz) -> Result<Fuzzed, String> {
        let name = Sha256::digest(self.test.name.as_bytes());
        let name = name
            .iter()
            .take(8)
            .fold(0, |hash, &byte| hash << 8 | u64::from(byte));
        let mut rng = Rng(fuzz.seed ^ name);
        let run = |values: &[Value]| {
            let inputs: Vec<_> = values.iter().map(Value::item).collect();
            self.run(&inputs)
        };
        let mut fuzzed = Fuzzed {
            runs: 0,
            discarded: 0,
            failure: None,
        };
        for _ in 0..fuzz.rounds.saturating_mul(DISCARD_FACTOR) {
            if fuzzed.runs == fuzz.rounds {
                break;
            }
            let generate = |leaf: &TypeLeaf| {
                let name = &leaf.emitted_name;
                generate(&mut rng, leaf.leaf_type.base_name())
                    .ok_or(format!("input {name}: no generator for {}", leaf.leaf_type))
            };
            let values: Vec<_> = (self.leaves.iter().map(generate)).collect::<Result<_, _>>()?;
            let outcome = run(&values);
            match outcome.verdict {
                Verdict::Discarded => fuzzed.discarded += 1,
                Verdict::Passed => fuzzed.runs += 1,
                Verdict::Failed => {
                    fuzzed.runs += 1;
                    let (values, outcome) = shrink(values, outcome, &run);
                    let mut values = values.iter().map(Value::source);
                    let arguments: Vec<_> = (self.test.arkade.inputs.iter())
                        .map(|input| {
                            let ty = TypeName::parse(&input.param_type);
                            source(&ty, &self.artifact.structs, &mut values)
                        })
                        .collect();
                    fuzzed.failure = Some(Counterexample {
                        source: format!("@case({})", arguments.join(", ")),
                        outcome,
                    });
                    break;
                }
            }
        }
        Ok(fuzzed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Int(i128),
    Bool(bool),
    /// `fixed` when the type gives the length.
    Bytes {
        data: Vec<u8>,
        fixed: bool,
    },
    /// An index into [`KEYS`].
    Key(usize),
}

impl Value {
    fn item(&self) -> Vec<u8> {
        let number = |n: i128| decimal_scriptnum(&n.to_string(), MAX_ELEMENT_SIZE);
        match self {
            Value::Int(n) => number(*n).unwrap_or_default(),
            Value::Bool(set) => number(i128::from(*set)).unwrap_or_default(),
            Value::Bytes { data, .. } => data.clone(),
            Value::Key(key) => super::unhex(KEYS[*key]).unwrap_or_default(),
        }
    }

    fn source(&self) -> String {
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        match self {
            Value::Int(n) => n.to_string(),
            Value::Bool(set) => set.to_string(),
            Value::Bytes { data, .. } if data.is_empty() => "\"\"".to_string(),
            Value::Bytes { data, .. } => format!("0x{}", hex(data)),
            Value::Key(key) => format!("0x{}", KEYS[*key]),
        }
    }
}

/// The literal of a value of type `ty`, taking its scalars from `values` in order.
fn source(
    ty: &TypeName,
    structs: &[StructDefinition],
    values: &mut impl Iterator<Item = String>,
) -> String {
    if let Some((element, length)) = ty.array_parts() {
        let elements: Vec<_> = (0..length)
            .map(|_| source(element, structs, values))
            .collect();
        return format!("[{}]", elements.join(", "));
    }
    let name = ty.base_name();
    let fields: Option<Vec<(String, TypeName)>> = match builtin_struct_fields(name) {
        Some(fields) => Some(
            (fields.iter())
                .map(|(name, ty)| (name.to_string(), TypeName::parse(ty)))
                .collect(),
        ),
        None => structs.iter().find(|s| s.name == name).map(|definition| {
            (definition.fields.iter())
                .map(|field| (field.name.clone(), field.param_type.clone()))
                .collect()
        }),
    };
    let Some(fields) = fields else {
        return values.next().unwrap_or_default();
    };
    let fields: Vec<_> = (fields.iter())
        .map(|(name, ty)| format!("{name}: {}", source(ty, structs, values)))
        .collect();
    format!("{name} {{ {} }}", fields.join(", "))
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    /// One in eight is all zeros, which a hash never is.
    fn bytes(&mut self, length: usize) -> Vec<u8> {
        match self.below(8) {
            0 => vec![0; length],
            _ => (0..length).map(|_| self.next().to_le_bytes()[0]).collect(),
        }
    }
}

fn generate(rng: &mut Rng, ty: &str) -> Option<Value> {
    let fixed = |data| Value::Bytes { data, fixed: true };
    Some(match ty {
        "int" => Value::Int(integer(rng)),
        "bool" => Value::Bool(rng.below(2) == 1),
        "bytes20" => fixed(rng.bytes(20)),
        "bytes32" => fixed(rng.bytes(32)),
        "signature" => fixed(rng.bytes(64)),
        "pubkey" => Value::Key(rng.below(KEYS.len())),
        "bytes" => {
            let length = [0, 1, 32, rng.below(81)][rng.below(4)];
            let data = rng.bytes(length);
            Value::Bytes { data, fixed: false }
        }
        _ => return None,
    })
}

/// Favors the edges and small magnitudes: bit widths are uniform, so half the values are under
/// 2^32, and one in eight reaches past 64 bits.
fn integer(rng: &mut Rng) -> i128 {
    let width = match rng.below(8) {
        0 | 1 => return EDGES[rng.below(EDGES.len())],
        2 => 127,
        _ => 64,
    };
    let bits = u32::try_from(rng.below(width + 1)).unwrap_or(0);
    let wide = u128::from(rng.next()) << 64 | u128::from(rng.next());
    let magnitude = wide.checked_shr(128 - bits).unwrap_or(0);
    let magnitude = i128::try_from(magnitude).unwrap_or(i128::MAX);
    match rng.below(2) {
        0 => magnitude,
        _ => -magnitude,
    }
}

/// Walks `failing` toward zero values one scalar at a time, keeping each step that still fails
/// without breaking an assume.
fn shrink(
    mut failing: Vec<Value>,
    mut outcome: Outcome,
    run: &dyn Fn(&[Value]) -> Outcome,
) -> (Vec<Value>, Outcome) {
    let mut budget = SHRINK_BUDGET;
    let mut changed = true;
    while changed {
        changed = false;
        for index in 0..failing.len() {
            'value: loop {
                for candidate in smaller(&failing[index]) {
                    if budget == 0 {
                        return (failing, outcome);
                    }
                    budget -= 1;
                    let mut values = failing.clone();
                    values[index] = candidate;
                    let next = run(&values);
                    if next.verdict == Verdict::Failed {
                        (failing, outcome, changed) = (values, next, true);
                        continue 'value;
                    }
                }
                break;
            }
        }
    }
    (failing, outcome)
}

/// Simpler values to try in place of `value`, simplest first.
fn smaller(value: &Value) -> Vec<Value> {
    match value {
        Value::Bool(set) => Vec::from_iter(set.then_some(Value::Bool(false))),
        Value::Key(key) => Vec::from_iter((*key > 0).then_some(Value::Key(0))),
        Value::Int(n) => {
            // Zero, one, the positive of a negative, then ever smaller steps toward zero.
            let mut numbers = vec![0, 1, n.saturating_neg()];
            let mut gap = n / 2;
            while gap != 0 {
                numbers.push(n - gap);
                gap /= 2;
            }
            numbers.push(n - n.signum());
            let simpler = |c: &i128| c.unsigned_abs() < n.unsigned_abs() || (*c > 0 && *n < 0);
            numbers
                .into_iter()
                .filter(simpler)
                .map(Value::Int)
                .collect()
        }
        Value::Bytes { data, fixed } => {
            let bytes = |data: Vec<u8>| Value::Bytes {
                data,
                fixed: *fixed,
            };
            let mut shorter = vec![0, data.len() / 2, data.len().saturating_sub(1)];
            shorter.retain(|&length| !fixed && length < data.len());
            let mut out: Vec<_> = (shorter.iter())
                .map(|&length| bytes(data[..length].to_vec()))
                .collect();
            if data.iter().any(|&byte| byte != 0) {
                out.push(bytes(vec![0; data.len()]));
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;

    fn failed() -> Outcome {
        Outcome {
            verdict: Verdict::Failed,
            failure: None,
            location: None,
        }
    }

    #[test]
    fn shrinking_stops_at_the_smallest_failing_input() {
        // Fails when a >= 100 and b is odd; b == 0 breaks an assume.
        let run = |values: &[Value]| {
            let [Value::Int(a), Value::Int(b)] = values else {
                return failed();
            };
            let verdict = match (*a, *b) {
                (_, 0) => Verdict::Discarded,
                (a, b) if a >= 100 && b % 2 != 0 => Verdict::Failed,
                _ => Verdict::Passed,
            };
            Outcome {
                verdict,
                ..failed()
            }
        };
        let start = vec![Value::Int(987_654_321), Value::Int(-4_001)];
        let (shrunk, outcome) = shrink(start, failed(), &run);
        assert_eq!(shrunk, [Value::Int(100), Value::Int(1)]);
        assert_eq!(outcome.verdict, Verdict::Failed);
    }

    #[test]
    fn bytes_shrink_to_empty_and_fixed_ones_to_zeros() {
        let run = |_: &[Value]| failed();
        let bytes = |data: &[u8], fixed| Value::Bytes {
            data: data.to_vec(),
            fixed,
        };
        let start = vec![
            bytes(&[7, 8, 9], false),
            bytes(&[7, 8], true),
            Value::Key(5),
            Value::Bool(true),
        ];
        let (shrunk, _) = shrink(start, failed(), &run);
        assert_eq!(
            shrunk,
            [
                bytes(&[], false),
                bytes(&[0, 0], true),
                Value::Key(0),
                Value::Bool(false)
            ]
        );
    }

    #[test]
    fn a_literal_follows_the_shape_of_its_type() {
        let pair = StructDefinition {
            name: "Pair".to_string(),
            fields: serde_json::from_str(
                r#"[{"name":"x","type":"int"},{"name":"on","type":"bool"}]"#,
            )
            .expect("fields"),
            span: Default::default(),
        };
        let values = [
            Value::Int(-7),
            Value::Bool(true),
            Value::Int(0),
            Value::Bool(false),
            Value::Bytes {
                data: Vec::new(),
                fixed: false,
            },
            Value::Bytes {
                data: vec![0xab, 0x01],
                fixed: true,
            },
            Value::Int(3),
        ];
        let mut values = values.iter().map(Value::source);
        let mut literal = |ty| source(&TypeName::parse(ty), slice::from_ref(&pair), &mut values);
        assert_eq!(
            literal("Pair[2]"),
            "[Pair { x: -7, on: true }, Pair { x: 0, on: false }]"
        );
        assert_eq!(literal("bytes"), "\"\"");
        assert_eq!(literal("Outpoint"), "Outpoint { txid: 0xab01, vout: 3 }");
    }

    #[test]
    fn generated_values_have_the_shape_of_their_type() {
        let mut rng = Rng(1);
        for _ in 0..500 {
            for (ty, length) in [
                ("bytes20", 20),
                ("bytes32", 32),
                ("signature", 64),
                ("pubkey", 32),
            ] {
                assert_eq!(generate(&mut rng, ty).map(|v| v.item().len()), Some(length));
            }
            let n = integer(&mut rng);
            assert_eq!(Value::Int(n).source(), n.to_string());
            assert!(n.unsigned_abs() < 1 << 127);
        }
        assert_eq!(generate(&mut rng, "AssetGroup"), None);
        assert_eq!(Value::Int(-128).item(), [0x80, 0x80]);
        assert_eq!(Value::Bool(false).item(), [0u8; 0]);
    }
}
