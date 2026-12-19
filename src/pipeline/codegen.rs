//! The order of the compiler's phases: a validated, typed contract into one Arkade Script per
//! public function and the artifact JSON. Each script ends with a single true item on its stack.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::result;

use chrono::Utc;

use crate::back;
use crate::diagnostics::{self};
use crate::error::{CompileError, CompileErrorKind, InternalError};
use crate::front::program::{self, DefId, DefKind};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Parameter, Path, StructDefinition};
use crate::front::tapscript::CheckedLeaf;
use crate::language::types::{ArkType, TypeName};
use crate::middle::{ir, lowering};
use crate::products::artifact::abi::function_inputs;
use crate::products::artifact::cost::most_executions;
use crate::products::artifact::hash::{canonical, sha256, structs_used, used_structs};
use crate::products::artifact::invariants;
use crate::products::artifact::source_map::{require_messages, source_map, test_source_map};
use crate::products::artifact::spend_groups;
use crate::products::artifact::{
    ArkadeScript, CompilerInfo, ContractJson, Cost, FunctionInput, SourceBundle, TestArtifact,
    TestCase, TestCheck, ARTIFACT_FORMAT_VERSION,
};
use crate::vm::assembly::{Op, SpannedOp};
use crate::vm::limits::{MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS};
use crate::vm::{Literal, Opcode};

type Result<T, E = CompileError> = result::Result<T, E>;

/// Compile the contract of the file `entry`, whose checked tapscripts are `leaves`.
pub(crate) fn build_artifact(
    program: &program::Program,
    entry: program::FileId,
    leaves: &[CheckedLeaf],
    source: SourceBundle,
    warnings: Vec<String>,
    options: crate::CompileOptions,
    child_code_hash: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<ContractJson> {
    let contract = program.files[entry].contract;
    let contract = contract.expect("the rules require an entrypoint");
    let parameters = program.constructor(entry, contract);
    let structs = program.struct_table(entry);
    let functions = program.script_functions(contract);
    // Each span of an inherited function is in the file that wrote it.
    let origin = |function: DefId| {
        let file = program.defs[function].file;
        (file != entry).then(|| program.files[file].path.clone())
    };
    let locate = |error: CompileError, function: DefId| CompileError {
        file: origin(function),
        ..error.at(program.defs[function].span)
    };
    let entry_source = source.files.get(&source.entry).cloned().unwrap_or_default();
    let entry_lines = diagnostics::Lines::new(&entry_source);
    let own = program.children(contract, DefKind::Function);
    let messages = own.flat_map(|function| require_messages(program, function));
    let messages: HashMap<_, _> = messages.collect();

    let mut json = ContractJson {
        format_version: ARTIFACT_FORMAT_VERSION,
        name: program.defs[contract].name.clone(),
        structs: Vec::new(),
        parameters: parameters.clone(),
        functions: Vec::new(),
        contracts: Default::default(),
        code_hash: None,
        source: Some(source),
        compiler: Some(CompilerInfo {
            name: "arkadec".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            options: Some(options),
        }),
        updated_at: None,
        fingerprint: None,
        warnings,
    };

    let module = lowering::lower(program, entry)
        .map_err(|unsupported| InternalError::Codegen {
            message: unsupported.0,
        })?
        .checked("lowering", false)
        .inline()
        .checked("inlining", true);
    if let Some((error, at, origin)) = failed_check(&module) {
        // Spans of an imported helper index another file: its call's statement stands in.
        let span = match (at, origin) {
            (Some((file, span)), _) if file == entry => Some(span),
            (_, origin) => origin.map(|(_, statement)| statement),
        };
        return Err(match span {
            Some(span) => error.at(span),
            None => error,
        });
    }
    // Before folding, which could turn a push the VM rejects into a constant result.
    oversized_literal(&module, |error, name| {
        match functions.iter().find(|&&f| program.defs[f].name == name) {
            Some(&function) => locate(error, function),
            None => error,
        }
    })?;
    let module = module.optimize(options);
    let irs: HashMap<&str, &ir::Function> = module
        .functions
        .iter()
        .map(|(_, ir)| (ir.name.as_str(), ir))
        .collect();
    let widths = widths(&parameters, &structs)?;
    let mut scripts: HashMap<String, ArkadeScript> = HashMap::new();
    for &function in &functions {
        let name = &program.defs[function].name;
        let Some(&ir) = irs.get(name.as_str()) else {
            return Err(InternalError::Codegen {
                message: format!("no IR for '{name}'"),
            }
            .into());
        };
        let (block, costs) =
            arkade_script_for(ir, &widths, |ir| back::arkade_script::compile(ir, options))
                .map_err(|error| locate(error, function))?;
        let ops: Vec<SpannedOp> = back::stack_machine::assembly::ops(&block)
            .into_iter()
            .map(|(op, origin)| {
                let span = origin.filter(|(file, _)| *file == entry);
                (op, span.map(|(_, span)| span))
            })
            .collect();
        let script = ArkadeScript {
            inputs: function_inputs(program, entry, function),
            asm: ops.iter().map(|(op, _)| op.spell()).collect(),
            // An inherited function's statements are in another file, so its map is empty.
            source_map: match origin(function) {
                None => source_map(&ops, &entry_lines, &messages),
                Some(_) => Vec::new(),
            },
            costs,
        };
        scripts.insert(name.clone(), script);
    }

    json.functions =
        spend_groups::build(program, &functions, &parameters, &structs, leaves, scripts)?;
    json.structs = used_structs(&json, &structs);

    let output_issues = invariants::violations(&json);
    if !output_issues.is_empty() {
        return Err(CompileErrorKind::InvalidArtifact {
            errors: output_issues,
        }
        .into());
    }
    let instantiated = children(json.functions.iter().filter_map(|g| g.arkade.as_ref()));
    for name in instantiated {
        let hash = child_code_hash(&name)?;
        json.contracts.insert(name, hash);
    }
    let (source, compiler) = (json.source.take(), json.compiler.take());
    json.code_hash = Some(sha256(&canonical(&json)?)?);
    (json.source, json.compiler) = (source, compiler);
    json.fingerprint = Some(sha256(&json)?);
    json.updated_at = Some(Utc::now().to_rfc3339());

    Ok(json)
}

/// The bytes of each fixed-width placeholder the constructor fills, by name; 0 for the others.
fn widths(
    parameters: &[Parameter],
    structs: &[StructDefinition],
) -> Result<HashMap<String, usize>> {
    let mut widths = HashMap::new();
    for parameter in parameters {
        for leaf in ast::flatten_value(&Path::new(&parameter.name), &parameter.param_type, structs)?
        {
            let width = match leaf.leaf_type.ark_type() {
                ArkType::Signature => 64,
                ArkType::Bytes32 => 32,
                ArkType::Bytes20 => 20,
                _ => 0,
            };
            widths.insert(leaf.emitted_name, width);
        }
    }
    Ok(widths)
}

/// The test artifact of `entry`'s contract or library: each of its tests, inlined with every
/// statement keeping its own file and compiled unoptimized, each `require` with its own
/// `OP_VERIFY`. `paths` gives a file's path in `source` where it is not the path it is read by.
pub(crate) fn build_tests(
    program: &program::Program,
    entry: program::FileId,
    source: SourceBundle,
    paths: &BTreeMap<String, String>,
    warnings: Vec<String>,
    child_code_hash: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<TestArtifact> {
    let Some(contract) = program.files[entry].contract else {
        let name = program.files[entry].path.clone();
        return Err(InternalError::ContractNotLoaded { name }.into());
    };
    let parameters = program.constructor(entry, contract);
    let structs = program.struct_table(entry);
    let tests_of = program.children(contract, DefKind::Function);
    let tests_of: Vec<DefId> = tests_of.filter(|f| program.tests.contains(f)).collect();
    let test = |name: &str| {
        tests_of
            .iter()
            .copied()
            .find(|&f| program.defs[f].name == name)
    };
    let at_test = |error: CompileError, name: &str| match test(name) {
        Some(function) => error.at(program.defs[function].span),
        None => error,
    };
    let module = lowering::lower_tests(program, entry)
        .map_err(|unsupported| InternalError::Codegen {
            message: unsupported.0,
        })?
        .checked("lowering", false)
        .inline_keeping_origins()
        .checked("inlining", true);
    let path = |file: program::FileId| program.files[file].path.clone();
    if let Some((error, at, origin)) = failed_check(&module) {
        return Err(match at.or(origin) {
            Some((file, span)) => CompileError {
                file: (file != entry).then(|| path(file)),
                ..error.at(span)
            },
            None => error,
        });
    }
    oversized_literal(&module, at_test)?;
    let bundled = |file| {
        let path = path(file);
        paths.get(&path).cloned().unwrap_or(path)
    };
    let mut files = HashMap::new();
    for (file, _) in program.files.iter() {
        if let Some(text) = source.files.get(&bundled(file)) {
            files.insert(file, (bundled(file), diagnostics::Lines::new(text)));
        }
    }
    let mut messages = HashMap::new();
    let mut assumed = HashSet::new();
    for (&def, (body, map)) in &program.bodies {
        for (statement, node) in body.stmts.iter() {
            let at = (program.defs[def].file, map.stmts[&statement]);
            match node {
                program::body::Stmt::Require { assume: true, .. } => {
                    assumed.insert(at);
                }
                program::body::Stmt::Require {
                    message: Some(message),
                    ..
                } => {
                    messages.insert(at, message.clone());
                }
                _ => {}
            }
        }
    }
    let widths = widths(&parameters, &structs)?;
    let mut tests = Vec::new();
    for (_, ir) in module.functions.iter() {
        let Some(function) = test(&ir.name) else {
            return Err(InternalError::Codegen {
                message: format!("no test '{}'", ir.name),
            }
            .into());
        };
        let (block, costs) = arkade_script_for(ir, &widths, back::arkade_script::compile_test)
            .map_err(|error| error.at(program.defs[function].span))?;
        let (asm, runs) = back::stack_machine::assembly::tokens_and_runs(&block);
        let asserts = back::stack_machine::assembly::asserts(&block);
        let attribute = program.fails.get(&function).map(|f| &f[0]);
        let fails = match attribute.map(|attribute| &attribute.args[..]) {
            Some([ast::AttributeArg::Text(message, _)]) => Some(message.clone()),
            _ => None,
        };
        // The statements of the script's checks with this message: lowering drops one that
        // never runs, such as one after a `return`, and a repeated call or an unrolled loop
        // checks one statement more than once.
        if let (Some(message), Some(attribute)) = (&fails, attribute) {
            let targets: HashSet<_> = (asserts.iter())
                .filter(|(_, statement)| messages.get(statement) == Some(message))
                .map(|(_, statement)| statement)
                .collect();
            if targets.len() != 1 {
                let (message, found) = (message.clone(), targets.len());
                let error = CompileErrorKind::FailsTarget { message, found };
                return Err(CompileError::from(error).at(attribute.span));
            }
        }
        let assumes = (asserts.iter())
            .filter(|(_, statement)| assumed.contains(statement))
            .map(|(at, _)| *at)
            .collect();
        let checks: Vec<_> = (asserts.into_iter())
            .filter_map(|(at, statement)| {
                let message = messages.get(&statement)?.clone();
                Some(TestCheck { at, message })
            })
            .collect();
        let inputs = function_inputs(program, entry, function);
        let cases = program.cases.get(&function).into_iter().flatten();
        let cases = cases
            .map(|case| case_tokens(program, case, &inputs, &structs))
            .collect::<Result<_>>()?;
        tests.push(TestCase {
            name: ir.name.clone(),
            fails,
            cases,
            arkade: ArkadeScript {
                inputs,
                asm,
                source_map: Vec::new(),
                costs,
            },
            checks,
            assumes,
            source_map: test_source_map(&runs, &files, &messages),
        });
    }
    let used = structs_used(
        &parameters,
        (tests.iter())
            .flat_map(|test| &test.arkade.inputs)
            .map(|input| &input.param_type),
        &structs,
    );
    let mut contracts = BTreeMap::new();
    for name in children(tests.iter().map(|test| &test.arkade)) {
        let hash = child_code_hash(&name).map_err(|error| match error.span {
            Some(_) => error,
            // A test reaches `new` through a helper of another file, so locate the test.
            None => {
                let test = (tests.iter())
                    .find(|test| children([&test.arkade].into_iter()).contains(&name));
                match test {
                    Some(test) => at_test(error, &test.name),
                    None => error,
                }
            }
        })?;
        contracts.insert(name, hash);
    }
    Ok(TestArtifact {
        format_version: ARTIFACT_FORMAT_VERSION,
        name: program.defs[contract].name.clone(),
        structs: used,
        parameters,
        functions: Vec::new(),
        tests,
        contracts,
        source: Some(source),
        compiler: Some(CompilerInfo {
            name: "arkadec".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            options: Some(crate::CompileOptions { optimize: false }),
        }),
        updated_at: Some(Utc::now().to_rfc3339()),
        warnings,
    })
}

/// The contracts a `<CONTRACT:Name(...)>` placeholder of `scripts` names, by name.
fn children<'a>(scripts: impl Iterator<Item = &'a ArkadeScript>) -> BTreeSet<String> {
    (scripts.flat_map(|arkade| &arkade.asm))
        .filter_map(|token| Some(token.strip_prefix("<CONTRACT:")?.split_once('(')?.0.into()))
        .collect()
}

/// The error of the first check of `module` that fails on constants, such as an index out of
/// range, with what it checks where it knows that, and its statement.
fn failed_check(module: &ir::Module) -> Option<(CompileError, ir::Origin, ir::Origin)> {
    let (check, value, origin) = module.failed_check()?;
    let value = match value {
        Literal::Int(number) => number,
        Literal::Bytes(_) => unreachable!("a check compares numbers"),
    };
    let (error, at) = match check {
        ir::Check::Index { len, array, at } => {
            let array = array.unwrap_or_else(|| format!("an array of {len}"));
            let error = CompileErrorKind::IndexOutOfRange {
                index: value,
                array,
            };
            (error, Some(at))
        }
        ir::Check::Threshold => (CompileErrorKind::MultisigThresholdRange, None),
    };
    Some((error.into(), at, origin))
}

/// Fails at the function of `module` that pushes a constant the VM rejects, as `locate` places
/// the error of the function it names.
fn oversized_literal(
    module: &ir::Module,
    locate: impl Fn(CompileError, &str) -> CompileError,
) -> Result<()> {
    for (_, ir) in module.functions.iter() {
        let oversized = ir.insts.iter().any(|(_, inst)| match &inst.kind {
            ir::InstKind::Const(literal) => literal_op(literal).pushes_more_than(MAX_ELEMENT_SIZE),
            _ => false,
        });
        if oversized {
            let error = CompileError::from(CompileErrorKind::ElementSizeLimit {
                function: ir.name.clone(),
            });
            return Err(locate(error, &ir.name));
        }
    }
    Ok(())
}

/// The block `compile` schedules for `ir`, and what the block costs, failing past the VM's stack,
/// script and element size limits, with `widths` the bytes of each placeholder. Compute budgets are
/// deployment-configurable; compare the reported counts with the operator's limits rather than
/// enforcing defaults here.
fn arkade_script_for(
    ir: &ir::Function,
    widths: &HashMap<String, usize>,
    compile: impl FnOnce(&ir::Function) -> result::Result<back::arkade_script::Script, String>,
) -> Result<(back::stack_machine::Block, Vec<Cost>)> {
    // An instruction's operands are on the stack at once, a row select's one column at a time:
    // a bound found before scheduling, which takes time quadratic in the stack.
    let operands = ir.insts.iter().map(|(_, inst)| match inst.kind {
        ir::InstKind::Select => 1 + (inst.args.len() - 1) / inst.results.len(),
        _ => inst.args.len(),
    });
    let operands = operands.max();
    if let Some(peak) = operands.filter(|&operands| operands > MAX_STACK_ITEMS) {
        let function = ir.name.clone();
        return Err(CompileErrorKind::StackLimit { function, peak }.into());
    }
    let script = compile(ir).map_err(|message| match message.as_str() {
        back::stack_machine::OVERFLOW => CompileErrorKind::StackOverflow {
            function: ir.name.clone(),
        },
        _ => CompileErrorKind::Internal(InternalError::Codegen { message }),
    })?;
    let ops: Vec<SpannedOp> = back::stack_machine::assembly::ops(&script.block)
        .into_iter()
        .map(|(op, _)| (op, None))
        .collect();
    let peak = script.peak;
    let width = |name: &str| widths.get(name).copied().unwrap_or(0);
    // A lower bound: a variable-width parameter counts as its shortest push, so an instance
    // with long values can still exceed the limit.
    let size: usize = ops.iter().map(|(op, _)| op.min_size(&width)).sum();
    if peak > MAX_STACK_ITEMS {
        return Err(CompileErrorKind::StackLimit {
            function: ir.name.clone(),
            peak,
        }
        .into());
    }
    if size > MAX_SCRIPT_SIZE {
        return Err(CompileErrorKind::ScriptSizeLimit {
            function: ir.name.clone(),
            size,
        }
        .into());
    }
    if ops
        .iter()
        .any(|(op, _)| op.pushes_more_than(MAX_ELEMENT_SIZE))
    {
        return Err(CompileErrorKind::ElementSizeLimit {
            function: ir.name.clone(),
        }
        .into());
    }
    let mut executions = most_executions(&ops, &mut 0);
    // Conditional opcodes execute even inside skipped branches.
    for (op, _) in &ops {
        if let Op::Opcode(opcode @ (Opcode::If | Opcode::Else | Opcode::EndIf)) = op {
            *executions.entry(*opcode).or_default() += 1;
        }
    }
    let cost = |name: &str, used| Cost {
        name: name.to_string(),
        used,
    };
    let mut costs = vec![
        cost("script bytes (min)", size),
        cost("stack items (peak)", peak),
    ];
    let mut executions: Vec<_> = executions.into_iter().collect();
    executions.sort_unstable_by_key(|(opcode, _)| opcode.name());
    for (opcode, count) in executions {
        costs.push(cost(opcode.name(), count));
    }
    Ok((script.block, costs))
}

/// The push token of each leaf of `inputs`, as `case` gives it, in ABI order.
fn case_tokens(
    program: &program::Program,
    case: &program::Case,
    inputs: &[FunctionInput],
    structs: &[StructDefinition],
) -> Result<Vec<String>> {
    let unchecked = || InternalError::Codegen {
        message: "an unchecked @case".to_string(),
    };
    let mut tokens = Vec::new();
    for (input, (body, _)) in inputs.iter().zip(&case.values) {
        let program::body::Root::Value(value) = body.root else {
            return Err(unchecked().into());
        };
        let literal = program.literal(body, value).map_err(|_| unchecked())?;
        let ty = TypeName::parse(&input.param_type);
        for leaf in ast::flatten_value(&Path::new(&input.name), &ty, structs)? {
            let (part, _) = literal.follow(&leaf.access.segments);
            tokens.push(match part.scalar().ok_or_else(unchecked)? {
                "true" => "1".to_string(),
                "false" => "0".to_string(),
                value => value.to_string(),
            });
        }
    }
    Ok(tokens)
}

fn literal_op(literal: &Literal) -> Op {
    match literal {
        Literal::Int(number) => Op::Push(number.clone()),
        Literal::Bytes(bytes) => Op::Push(format!(
            "0x{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        )),
    }
}
