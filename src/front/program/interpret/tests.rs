use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs, slice};

use serde_json::{json, Value as Json};

use super::*;
use crate::pipeline::{self, Analysis};
use crate::products::artifact::ContractJson;
use crate::CompileOptions;

/// Test keys the VM side derives as `fixedPrivateKey(KEY_BASE + n)`.
const KEYS: u8 = 4;
const ATTEMPTS: usize = 6000;
const KEPT: usize = 40;

fn analyze_source(source: &str) -> Analysis {
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    pipeline::analyze("main.ark", &files, false)
}

fn entry_functions(program: &Program, file: super::super::FileId) -> Vec<DefId> {
    let Some(owner) = program.files[file].contract else {
        return Vec::new();
    };
    program.children(owner, DefKind::Function).collect()
}

fn function_named(analysis: &Analysis, name: &str) -> DefId {
    let (program, file) = analysis.program().expect("the source checks");
    let functions = entry_functions(program, file).into_iter();
    let mut named = functions.filter(|&f| program.defs[f].name == name);
    named.next().expect("the function is declared")
}

fn spend_tx() -> Tx {
    Tx {
        locktime: 0,
        input_value: 10_000,
        outputs: vec![10_000],
    }
}

fn number(n: i128) -> Item {
    Item::Bytes(encode_number(n))
}

fn verdict(analysis: &Analysis, function: &str, constructor: &[Item], witness: &[Item]) -> Verdict {
    let (program, file) = analysis.program().expect("the source checks");
    let owner = program.files[file].contract.expect("a contract");
    let parameters = program.children(owner, DefKind::Parameter);
    let constructor = parameters
        .zip(constructor)
        .map(|(p, item)| (p, vec![item.clone()]));
    let function = function_named(analysis, function);
    run(
        program,
        function,
        &constructor.collect(),
        witness,
        &spend_tx(),
    )
    .verdict
}

#[test]
fn a_loop_item_reads_the_array_as_the_body_left_it() {
    let analysis = analyze_source(
        "contract C() {
            function spend(int[3] xs, int expected) {
                int total = 0;
                for (i, x) in xs {
                    xs[2] = 10;
                    total = total + x;
                }
                require(total == expected);
            }
        }",
    );
    let xs = [number(1), number(2), number(3)];
    let with = |expected| [xs.as_slice(), &[number(expected)]].concat();
    assert_eq!(verdict(&analysis, "spend", &[], &with(13)), Verdict::Accept);
    assert!(matches!(
        verdict(&analysis, "spend", &[], &with(6)),
        Verdict::Reject(_)
    ));
}

#[test]
fn division_truncates_and_a_zero_divisor_rejects() {
    let analysis = analyze_source(
        "contract C(int d) {
            function spend(int n, int q, int r) {
                require(n / d == q);
                require(n % d == r);
            }
        }",
    );
    let spend = |d, n, q, r| {
        verdict(
            &analysis,
            "spend",
            &[number(d)],
            &[number(n), number(q), number(r)],
        )
    };
    assert_eq!(spend(2, -7, -3, -1), Verdict::Accept);
    assert!(matches!(spend(2, -7, -4, 1), Verdict::Reject(_)));
    assert!(matches!(spend(0, 1, 0, 0), Verdict::Reject(_)));
}

#[test]
fn an_empty_signature_is_false_and_another_keys_rejects() {
    let analysis = analyze_source(
        "contract C(pubkey owner) {
            function spend(signature s) {
                require(!checkSig(s, owner));
            }
        }",
    );
    let spend = |sig| verdict(&analysis, "spend", &[Item::Key(0)], &[Item::Sig(sig)]);
    assert_eq!(spend(None), Verdict::Accept);
    assert!(matches!(spend(Some(0)), Verdict::Reject(_)));
    assert!(matches!(spend(Some(1)), Verdict::Reject(_)));
}

#[test]
fn a_witness_bool_other_than_empty_or_one_rejects() {
    let analysis = analyze_source(
        "contract C() {
            function spend(bool flag) {
                require(flag || !flag);
            }
        }",
    );
    let spend = |bytes: &[u8]| verdict(&analysis, "spend", &[], &[Item::Bytes(bytes.to_vec())]);
    assert_eq!(spend(&[1]), Verdict::Accept);
    assert!(matches!(spend(&[2]), Verdict::Reject(_)));
}

/// A deterministic xorshift generator, so every run writes the same vectors.
struct Rng(u64);

impl Rng {
    fn seeded(name: &str) -> Rng {
        let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
        Rng(hash | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % n).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

fn boundary_ints() -> Vec<i128> {
    let i64s = [i64::MAX, i64::MIN, i64::MIN + 1].map(i128::from);
    let mut ints = vec![
        0,
        1,
        -1,
        2,
        16,
        17,
        127,
        128,
        -128,
        255,
        256,
        0x7fff_ffff,
        -0x7fff_ffff,
    ];
    ints.extend(i64s);
    ints.extend([1 << 63, i128::MAX, -i128::MAX]);
    ints
}

/// Boundary items of `ty`; malformed ones only where a witness checks them.
fn boundaries(ty: &Ty) -> Vec<Item> {
    let key_items = (0..KEYS).map(Item::Key);
    match ty {
        Ty::Int => {
            let unnormalized = [vec![0], vec![0x80], vec![5, 0], vec![0xff, 0x80, 0]];
            let numbers = boundary_ints().into_iter().map(number);
            numbers.chain(unnormalized.map(Item::Bytes)).collect()
        }
        Ty::Bool => vec![
            Item::Bytes(Vec::new()),
            Item::Bytes(vec![1]),
            Item::Bytes(vec![2]),
        ],
        Ty::Bytes => [0, 1, 20, 32, 33, 520]
            .map(|len| Item::Bytes(vec![0xab; len]))
            .to_vec(),
        Ty::Bytes20 | Ty::Bytes32 => {
            let width = ty.width().unwrap_or(0);
            [width, 0, width - 1]
                .map(|len| Item::Bytes(vec![0; len]))
                .to_vec()
        }
        Ty::Pubkey => key_items.chain([Item::Bytes(Vec::new())]).collect(),
        Ty::Signature => (0..KEYS)
            .map(|k| Item::Sig(Some(k)))
            .chain([Item::Sig(None)])
            .collect(),
        _ => Vec::new(),
    }
}

fn fresh(ty: &Ty, rng: &mut Rng) -> Item {
    match ty {
        Ty::Int => {
            let n = match rng.below(8) {
                0 => *rng.pick(&boundary_ints()),
                1 => i128::from(i64::from_le_bytes(rng.next().to_le_bytes())),
                _ => i128::try_from(rng.below(40)).unwrap_or(0) - 10,
            };
            number(n)
        }
        Ty::Bool => Item::Bytes(if rng.below(2) == 0 {
            Vec::new()
        } else {
            vec![1]
        }),
        Ty::Bytes => {
            let len = *rng.pick(&[0, 1, 2, 4, 8, 20, 32, 64]);
            Item::Bytes(rng.bytes(len))
        }
        Ty::Bytes20 | Ty::Bytes32 => Item::Bytes(rng.bytes(ty.width().unwrap_or(0))),
        Ty::Pubkey => Item::Key(*rng.pick(&[0, 1, 2, 3])),
        Ty::Signature => match rng.below(3) {
            0 => Item::Sig(None),
            _ => Item::Sig(Some(*rng.pick(&[0, 1, 2, 3]))),
        },
        _ => Item::Bytes(Vec::new()),
    }
}

/// An int item moved by one, or left as is when it is no number.
fn nudged(item: &Item, rng: &mut Rng) -> Item {
    let n = decode_number(bytes_of(item)).unwrap_or(0);
    let step = if rng.below(2) == 0 { 1 } else { -1 };
    number(n.checked_add(step).unwrap_or(n))
}

/// `value` as an item of type `ty`.
fn item_of(ty: &Ty, value: &Value) -> Option<Item> {
    match (ty, value) {
        (Ty::Int, Value::Int(n)) => Some(number(*n)),
        (Ty::Bool, Value::Bool(b)) => Some(Item::Bytes(if *b { vec![1] } else { Vec::new() })),
        (Ty::Bytes | Ty::Pubkey, Value::Bytes(bytes)) => Some(Item::Bytes(bytes.clone())),
        (Ty::Bytes20 | Ty::Bytes32, Value::Bytes(bytes)) if Some(bytes.len()) == ty.width() => {
            Some(Item::Bytes(bytes.clone()))
        }
        (Ty::Pubkey, Value::Key(key)) => Some(Item::Key(*key)),
        (Ty::Signature, Value::Key(key)) => Some(Item::Sig(Some(*key))),
        (Ty::Signature, Value::Sig(Sig::Empty)) => Some(Item::Sig(None)),
        (Ty::Signature, Value::Sig(Sig::By { key, .. })) => Some(Item::Sig(Some(*key))),
        _ => None,
    }
}

/// `candidate` with each input that reads as the first of a pair replaced by the second, or
/// with the second put in `only`.
fn replaced(
    inputs: &[Leaf],
    candidate: &[Item],
    pairs: &[(Value, Value)],
    only: Option<usize>,
) -> Vec<Item> {
    let mut mutated = candidate.to_vec();
    for (position, leaf) in inputs.iter().enumerate() {
        for (from, to) in pairs {
            let matches = match only {
                Some(only) => only == position,
                None => item_of(&leaf.ty, from).as_ref() == Some(&candidate[position]),
            };
            if let (true, Some(item)) = (matches, item_of(&leaf.ty, to)) {
                mutated[position] = item;
            }
        }
    }
    mutated
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Constructor(DefId),
    Witness,
    Locktime,
    InputValue,
    OutputCount,
    Output(usize),
}

const MAX_OUTPUTS: usize = 3;
const MAX_MONEY: i128 = 2_100_000_000_000_000;

/// One scalar input: a constructor or witness leaf, named as the ABI flattens it, or a number of
/// the spending transaction.
#[derive(Clone)]
struct Leaf {
    role: Role,
    name: String,
    ty: Ty,
}

fn context_leaves() -> Vec<Leaf> {
    let roles = [Role::Locktime, Role::InputValue, Role::OutputCount];
    let roles = roles.into_iter().chain((0..MAX_OUTPUTS).map(Role::Output));
    let leaf = |role| Leaf {
        role,
        name: String::new(),
        ty: Ty::Int,
    };
    roles.map(leaf).collect()
}

/// The transaction the context leaves spell, when it is one.
fn tx_of(inputs: &[Leaf], items: &[Item]) -> Option<Tx> {
    let mut tx = Tx {
        locktime: 0,
        input_value: 0,
        outputs: Vec::new(),
    };
    let mut count = 0;
    for (leaf, item) in inputs.iter().zip(items) {
        let n = || decode_number(bytes_of(item));
        match leaf.role {
            Role::Locktime => tx.locktime = n().filter(|n| (0..=0xffff_ffff).contains(n))?,
            Role::InputValue => tx.input_value = n().filter(|n| (0..=MAX_MONEY).contains(n))?,
            Role::OutputCount => {
                count = usize::try_from(n()?)
                    .ok()
                    .filter(|c| (1..=MAX_OUTPUTS).contains(c))?
            }
            Role::Output(_) => tx
                .outputs
                .push(n().filter(|n| (0..=MAX_MONEY).contains(n))?),
            Role::Constructor(_) | Role::Witness => {}
        }
    }
    tx.outputs.truncate(count);
    Some(tx)
}

fn leaf_boundaries(leaf: &Leaf) -> Vec<Item> {
    match leaf.role {
        Role::Locktime => [0, 1, 499_999_999, 500_000_000, 0xffff_ffff]
            .map(number)
            .to_vec(),
        Role::InputValue | Role::Output(_) => [0, 1, 330, 10_000, MAX_MONEY].map(number).to_vec(),
        Role::OutputCount => [1, 2, 3].map(number).to_vec(),
        Role::Constructor(_) | Role::Witness => boundaries(&leaf.ty),
    }
}

fn fresh_leaf(leaf: &Leaf, rng: &mut Rng) -> Item {
    match leaf.role {
        Role::Locktime | Role::OutputCount if rng.below(2) == 0 => {
            rng.pick(&leaf_boundaries(leaf)).clone()
        }
        Role::Locktime => number(i128::from(rng.next() % 0x1_0000_0000)),
        Role::InputValue | Role::Output(_) => number(i128::from(rng.next() % 20_000)),
        Role::OutputCount => number(1),
        Role::Constructor(_) | Role::Witness => fresh(&leaf.ty, rng),
    }
}

struct Vector {
    function: String,
    constructor: Vec<(String, String)>,
    witness: Vec<(String, String)>,
    tx: Tx,
    accept: bool,
}

#[derive(Default)]
struct Coverage {
    functions: usize,
    vectors: usize,
    accepts: usize,
    requires: usize,
    flipped: usize,
    skipped: Vec<String>,
    /// Functions some of whose inputs reach what the interpreter does not model.
    partial: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::from("0x"), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn spelled(item: &Item, slot: Option<usize>, signed: &HashMap<usize, Signed>) -> String {
    match item {
        Item::Bytes(bytes) => hex(bytes),
        Item::Sig(None) => "0x".to_string(),
        Item::Key(key) => format!("key:{key}"),
        Item::Sig(Some(key)) => match slot.and_then(|slot| signed.get(&slot)) {
            Some(Signed::Message(message)) => format!("sig:{key}:{}", hex(message)),
            _ => format!("sig:{key}"),
        },
    }
}

fn bytes_of(item: &Item) -> &[u8] {
    match item {
        Item::Bytes(bytes) => bytes,
        _ => &[],
    }
}

/// Vectors for each of `analysis`'s Arkade Script functions the interpreter runs.
fn vectors(
    path: &str,
    analysis: &Analysis,
    artifact: &ContractJson,
    coverage: &mut Coverage,
) -> Vec<Vector> {
    let Some((program, file)) = analysis.program() else {
        return Vec::new();
    };
    let Some(owner) = program.files[file].contract else {
        return Vec::new();
    };
    let mut constructor_leaves = Vec::new();
    for parameter in program.children(owner, DefKind::Parameter) {
        let name = &program.defs[parameter].name;
        let Some(leaves) = leaves(program, &program.def_ty(parameter)) else {
            coverage.skipped.push(format!(
                "{path}: constructor parameter {name} has no stack form"
            ));
            return Vec::new();
        };
        constructor_leaves.extend(leaves.into_iter().map(|(suffix, ty)| Leaf {
            role: Role::Constructor(parameter),
            name: format!("{name}{suffix}"),
            ty,
        }));
    }
    let mut all = Vec::new();
    for function in entry_functions(program, file) {
        let name = program.defs[function].name.clone();
        let group = artifact
            .functions
            .iter()
            .find(|g| g.name == name && g.arkade.is_some());
        if !group.is_some_and(|g| g.leaves.iter().any(|leaf| leaf.name == name)) {
            coverage.skipped.push(format!(
                "{path}: {name} has no Arkade Script with its own leaf"
            ));
            continue;
        }
        let asm = group
            .and_then(|g| g.arkade.as_ref())
            .map(|a| a.asm.as_slice())
            .unwrap_or_default();
        if asm.iter().any(|token| token.starts_with("<CONTRACT:")) {
            coverage
                .skipped
                .push(format!("{path}: {name} instantiates a contract"));
            continue;
        }
        let Some((body, _, _)) = program.function_body(function) else {
            continue;
        };
        let types = &program.body_types[&function];
        let mut witness_leaves = Vec::new();
        for &param in &body.params {
            let ty = types.locals.get(&param).cloned().unwrap_or(Ty::Unknown);
            let local = &body.locals[param].name;
            let Some(leaves) = leaves(program, &ty) else {
                witness_leaves.clear();
                coverage
                    .skipped
                    .push(format!("{path}: {name} takes {local}: {ty:?}"));
                break;
            };
            witness_leaves.extend(leaves.into_iter().map(|(suffix, ty)| Leaf {
                role: Role::Witness,
                name: format!("{local}{suffix}"),
                ty,
            }));
        }
        if witness_leaves.is_empty() && !body.params.is_empty() {
            continue;
        }
        let inputs: Vec<Leaf> = (constructor_leaves.iter().cloned())
            .chain(witness_leaves)
            .chain(context_leaves())
            .collect();
        match function_vectors(
            program,
            function,
            &inputs,
            &format!("{path}::{name}"),
            coverage,
        ) {
            Ok(vectors) => all.extend(vectors),
            Err(why) => coverage.skipped.push(format!("{path}: {name}: {why}")),
        }
    }
    all
}

fn function_vectors(
    program: &Program,
    function: DefId,
    inputs: &[Leaf],
    name: &str,
    coverage: &mut Coverage,
) -> Result<Vec<Vector>, String> {
    let mut rng = Rng::seeded(name);
    let execute = |items: &[Item]| {
        let tx = tx_of(inputs, items)?;
        let mut constructor: HashMap<DefId, Vec<Item>> = HashMap::new();
        let mut witness = Vec::new();
        for (leaf, item) in inputs.iter().zip(items) {
            match leaf.role {
                Role::Constructor(parameter) => {
                    constructor.entry(parameter).or_default().push(item.clone());
                }
                Role::Witness => witness.push(item.clone()),
                _ => {}
            }
        }
        Some((run(program, function, &constructor, &witness, &tx), tx))
    };
    let mut candidates: Vec<Vec<Item>> = Vec::new();
    let base: Vec<Item> = inputs
        .iter()
        .map(|leaf| fresh_leaf(leaf, &mut rng))
        .collect();
    candidates.push(base.clone());
    for (position, leaf) in inputs.iter().enumerate() {
        for item in leaf_boundaries(leaf) {
            let malformed_constructor = matches!(leaf.role, Role::Constructor(_))
                && (leaf.ty == Ty::Bool && item == Item::Bytes(vec![2])
                    || leaf.ty == Ty::Int && !minimal(bytes_of(&item))
                    || leaf.ty.width().is_some_and(|w| bytes_of(&item).len() != w));
            if malformed_constructor {
                continue;
            }
            let mut candidate = base.clone();
            candidate[position] = item;
            candidates.push(candidate);
        }
    }
    let mut queue: VecDeque<Vec<Item>> = candidates.into();
    let mut tried: HashSet<Vec<Item>> = HashSet::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept: Vec<(Vec<Item>, Run, Tx)> = Vec::new();
    let mut accepted: Vec<Vec<Item>> = Vec::new();
    // A sample of the runs that covered nothing new, which fills the vectors up to KEPT.
    let mut others: Vec<(Vec<Item>, Run, Tx)> = Vec::new();
    let mut runs = 0;
    let mut unsupported: BTreeSet<String> = BTreeSet::new();
    let mut outcomes: HashSet<(usize, usize, bool)> = HashSet::new();
    for _ in 0..ATTEMPTS {
        let candidate = queue.pop_front().unwrap_or_else(|| {
            let mut candidate: Vec<Item> = match rng.below(4) {
                _ if kept.is_empty() => inputs
                    .iter()
                    .map(|leaf| fresh_leaf(leaf, &mut rng))
                    .collect(),
                0 => inputs
                    .iter()
                    .map(|leaf| fresh_leaf(leaf, &mut rng))
                    .collect(),
                1 if !accepted.is_empty() => rng.pick(&accepted).clone(),
                _ => rng.pick(&kept).0.clone(),
            };
            let position = rng.below(inputs.len());
            if let Some(leaf) = inputs.get(position) {
                candidate[position] = match (&leaf.ty, rng.below(3)) {
                    (Ty::Int, 0) => nudged(&candidate[position], &mut rng),
                    _ => fresh_leaf(leaf, &mut rng),
                };
            }
            candidate
        });
        if !tried.insert(candidate.clone()) {
            continue;
        }
        let Some((result, tx)) = execute(&candidate) else {
            continue;
        };
        if let Verdict::Unsupported(what) = &result.verdict {
            let end = what
                .find([' ', '[', '('])
                .filter(|_| what.contains(" of ["))
                .unwrap_or(what.len());
            unsupported.insert(what[..end].to_string());
            continue;
        }
        if result.verdict == Verdict::Accept {
            accepted.push(candidate.clone());
        }
        let mut keys: Vec<String> = (result.requires.iter())
            .map(|(def, stmt, held)| format!("{}:{}:{held}", def.index(), stmt.index()))
            .collect();
        keys.push(format!("{:?}", result.verdict));
        outcomes.extend(
            result
                .requires
                .iter()
                .map(|(d, s, h)| (d.index(), s.index(), *h)),
        );
        let mut new = false;
        for key in keys {
            new |= seen.insert(key);
        }
        if !new || kept.len() >= KEPT {
            runs += 1;
            let slot = rng.below(runs);
            match others.len() < KEPT {
                true => others.push((candidate, result, tx)),
                false if slot < KEPT => others[slot] = (candidate, result, tx),
                false => {}
            }
            continue;
        }
        // Redqueen-style: an input a comparison read directly, replaced by its other side,
        // decides it the other way; a computed one may be matched by the other side's input.
        for pairs in &result.hints {
            queue.push_front(replaced(inputs, &candidate, pairs, None));
            if let [pair] = pairs.as_slice() {
                for only in 0..inputs.len() {
                    queue.push_front(replaced(
                        inputs,
                        &candidate,
                        slice::from_ref(pair),
                        Some(only),
                    ));
                }
            }
        }
        kept.push((candidate, result, tx));
    }
    let room = KEPT.saturating_sub(kept.len());
    kept.extend(others.into_iter().take(room));
    if kept.is_empty() {
        return Err(unsupported.into_iter().collect::<Vec<_>>().join("; "));
    }
    if !unsupported.is_empty() {
        let what: Vec<String> = unsupported.into_iter().collect();
        coverage
            .partial
            .push(format!("{name}: {}", what.join("; ")));
    }
    let requires: HashSet<(usize, usize)> = outcomes.iter().map(|&(d, s, _)| (d, s)).collect();
    coverage.functions += 1;
    coverage.requires += requires.len();
    coverage.flipped += requires
        .iter()
        .filter(|&&(d, s)| outcomes.contains(&(d, s, true)) && outcomes.contains(&(d, s, false)))
        .count();
    let function_name = program.defs[function].name.clone();
    let vectors: Vec<Vector> = kept
        .iter()
        .map(|(items, result, tx)| {
            let mut constructor = Vec::new();
            let mut witness = Vec::new();
            let mut slot = 0;
            for (leaf, item) in inputs.iter().zip(items) {
                match leaf.role {
                    Role::Constructor(_) => {
                        constructor.push((leaf.name.clone(), spelled(item, None, &result.signed)));
                    }
                    Role::Witness => {
                        let spelling = spelled(item, Some(slot), &result.signed);
                        witness.push((leaf.name.clone(), spelling));
                        slot += 1;
                    }
                    _ => {}
                }
            }
            Vector {
                function: function_name.clone(),
                constructor,
                witness,
                tx: tx.clone(),
                accept: result.verdict == Verdict::Accept,
            }
        })
        .collect();
    coverage.vectors += vectors.len();
    coverage.accepts += vectors.iter().filter(|v| v.accept).count();
    Ok(vectors)
}

fn corpus(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut directories = vec![root.join("examples"), root.join("tests/e2e/contracts")];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|e| e == "ark") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// The vectors file's lines: the artifacts, then one vector each.
fn differential(files: &[PathBuf], coverage: &mut Coverage) -> Vec<Json> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut artifacts = Vec::new();
    let mut lines = Vec::new();
    for file in files {
        let path = file
            .strip_prefix(root)
            .unwrap_or(file)
            .display()
            .to_string();
        let analysis = pipeline::analyze_file(file, &[], false);
        let Ok(artifact) = analysis.compile(CompileOptions::default()) else {
            coverage
                .skipped
                .push(format!("{path}: does not compile on its own"));
            continue;
        };
        let found = vectors(&path, &analysis, &artifact, coverage);
        if found.is_empty() {
            continue;
        }
        let index = artifacts.len();
        artifacts.push(serde_json::to_value(&artifact).expect("the artifact serializes"));
        lines.extend(found.into_iter().map(|vector| {
            let map = |pairs: Vec<(String, String)>| pairs.into_iter().collect::<BTreeMap<_, _>>();
            json!({
                "Artifact": index,
                "Source": path,
                "Function": vector.function,
                "Constructor": map(vector.constructor),
                "Witness": map(vector.witness),
                "Locktime": vector.tx.locktime.to_string(),
                "InputValue": vector.tx.input_value.to_string(),
                "Outputs": vector.tx.outputs.iter().map(i128::to_string).collect::<Vec<_>>(),
                "Accept": vector.accept,
            })
        }));
    }
    let mut all = vec![json!({ "Artifacts": artifacts })];
    all.extend(lines);
    all
}

fn summary(coverage: &Coverage) -> String {
    format!(
        "{} functions, {} vectors ({} accepting), {} of {} requires flipped\npartial:\n{}\nskipped:\n{}",
        coverage.functions,
        coverage.vectors,
        coverage.accepts,
        coverage.flipped,
        coverage.requires,
        coverage.partial.join("\n"),
        coverage.skipped.join("\n"),
    )
}

#[test]
fn the_interpreter_runs_both_verdicts_on_a_handful_of_contracts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = [
        "static_arrays",
        "symbolic_stack",
        "reference_semantics",
        "structs",
    ]
    .map(|name| root.join(format!("tests/e2e/contracts/{name}.ark")));
    let mut coverage = Coverage::default();
    let lines = differential(&files, &mut coverage);
    assert!(coverage.functions >= 4, "{}", summary(&coverage));
    assert!(
        coverage.accepts > 0 && coverage.accepts < coverage.vectors,
        "{}",
        summary(&coverage)
    );
    assert_eq!(lines.len(), coverage.vectors + 1);
}

/// Writes the vectors `TestHIRInterpreterMatchesVM` replays to `$HIR_VECTORS`.
#[test]
#[expect(
    clippy::print_stderr,
    reason = "the coverage summary is this test's report"
)]
#[ignore = "writes the vectors for the Go differential test; run by scripts/hir-differential.sh"]
fn write_differential_vectors() {
    let path = env::var("HIR_VECTORS").expect("HIR_VECTORS names the output file");
    let mut coverage = Coverage::default();
    let lines = differential(
        &corpus(Path::new(env!("CARGO_MANIFEST_DIR"))),
        &mut coverage,
    );
    let text: Vec<String> = lines.iter().map(Json::to_string).collect();
    fs::write(&path, text.join("\n") + "\n").expect("the vectors file is written");
    eprintln!("{}", summary(&coverage));
}
