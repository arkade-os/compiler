//! The order of the compiler's phases: a validated, typed contract into one Arkade Script per
//! public function and the artifact JSON. Each script ends with a single true item on its stack.

use std::collections::{BTreeSet, HashMap};
use std::result;

use chrono::Utc;

use crate::back;
use crate::diagnostics::{self};
use crate::error::{CompileError, CompileErrorKind, InternalError};
use crate::front::program;
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, Function, Parameter, Path, StructDefinition};
use crate::front::tapscript;
use crate::language::types::ArkType;
use crate::middle::{ir, lowering};
use crate::products::artifact::abi::function_inputs;
use crate::products::artifact::cost::most_executions;
use crate::products::artifact::hash::{canonical, sha256, used_structs};
use crate::products::artifact::invariants;
use crate::products::artifact::source_map::{require_messages, source_map};
use crate::products::artifact::spend_groups;
use crate::products::artifact::{
    ArkadeScript, CompilerInfo, ContractJson, Cost, FunctionInput, SourceBundle,
    ARTIFACT_FORMAT_VERSION,
};
use crate::vm::assembly::{Op, SpannedOp};
use crate::vm::limits::{MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS};
use crate::vm::{Literal, Opcode};

type Result<T, E = CompileError> = result::Result<T, E>;

#[allow(
    clippy::too_many_arguments,
    reason = "the HIR comes in beside the AST until every stage reads it"
)]
pub(crate) fn build_artifact(
    program: &program::Program,
    entry: program::FileId,
    contract: &Contract,
    leaves: &[tapscript::CheckedLeaf],
    source: SourceBundle,
    warnings: Vec<String>,
    options: crate::CompileOptions,
    child_code_hash: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<ContractJson> {
    let parameters = contract.parameters.clone();
    let entry_source = source.files.get(&source.entry).cloned().unwrap_or_default();
    let entry_lines = diagnostics::Lines::new(&entry_source);
    let mut messages = HashMap::new();
    // An inherited function's statements are in another file, so the source map leaves them out.
    let own = |f: &&Function| !f.is_imported() && f.origin.is_none();
    for function in contract.functions.iter().filter(own) {
        require_messages(&function.statements, &mut messages);
    }

    let mut json = ContractJson {
        format_version: ARTIFACT_FORMAT_VERSION,
        name: contract.name.clone(),
        structs: Vec::new(),
        parameters,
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
    if let Some((check, value, origin)) = module.failed_check() {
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
        // Spans of an imported helper index another file: its call's statement stands in.
        let span = match (at, origin) {
            (Some((file, span)), _) if file == entry => Some(span),
            (_, origin) => origin.map(|(_, statement)| statement),
        };
        let error = CompileError::from(error);
        return Err(match span {
            Some(span) => error.at(span),
            None => error,
        });
    }
    // Before folding, which could turn a push the VM rejects into a constant result.
    for (_, ir) in module.functions.iter() {
        let oversized = ir.insts.iter().any(|(_, inst)| match &inst.kind {
            ir::InstKind::Const(literal) => literal_op(literal).pushes_more_than(MAX_ELEMENT_SIZE),
            _ => false,
        });
        if oversized {
            let function = contract.functions.iter().find(|f| f.name == ir.name);
            let error = CompileError::from(CompileErrorKind::ElementSizeLimit {
                function: ir.name.clone(),
            });
            return Err(match function {
                Some(function) => CompileError {
                    file: function.origin.clone(),
                    ..error.at(function.span)
                },
                None => error,
            });
        }
    }
    let module = module.optimize(options);
    let irs: HashMap<&str, &ir::Function> = module
        .functions
        .iter()
        .map(|(_, ir)| (ir.name.as_str(), ir))
        .collect();
    let mut scripts: HashMap<String, ArkadeScript> = HashMap::new();
    for function in contract
        .functions
        .iter()
        .filter(|f| tapscript::has_own_script(f, leaves))
    {
        let Some(&ir) = irs.get(function.name.as_str()) else {
            return Err(InternalError::Codegen {
                message: format!("no IR for '{}'", function.name),
            }
            .into());
        };
        scripts.insert(
            function.name.clone(),
            arkade_script_for(
                function,
                ir,
                entry,
                &contract.parameters,
                &contract.structs,
                options,
            )
            .map(|(inputs, ops, costs)| ArkadeScript {
                inputs,
                asm: ops.iter().map(|(op, _)| op.spell()).collect(),
                source_map: match own(&function) {
                    true => source_map(&ops, &entry_lines, &messages),
                    false => Vec::new(),
                },
                costs,
            })
            // Each span of an inherited function is in the file that wrote it.
            .map_err(|error| CompileError {
                file: function.origin.clone(),
                ..error.at(function.span)
            })?,
        );
    }

    json.functions = spend_groups::build(contract, leaves, scripts)?;
    json.structs = used_structs(&json, &contract.structs);

    let output_issues = invariants::violations(&json);
    if !output_issues.is_empty() {
        return Err(CompileErrorKind::InvalidArtifact {
            errors: output_issues,
        }
        .into());
    }
    let instantiated: BTreeSet<String> = json
        .functions
        .iter()
        .filter_map(|group| group.arkade.as_ref())
        .flat_map(|arkade| &arkade.asm)
        .filter_map(|token| Some(token.strip_prefix("<CONTRACT:")?.split_once('(')?.0.into()))
        .collect();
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

/// Compute budgets are deployment-configurable; compare the reported counts with the
/// operator's limits rather than enforcing defaults here.
fn arkade_script_for(
    function: &Function,
    ir: &ir::Function,
    entry: program::FileId,
    constructor_parameters: &[Parameter],
    structs: &[StructDefinition],
    options: crate::CompileOptions,
) -> Result<(Vec<FunctionInput>, Vec<SpannedOp>, Vec<Cost>)> {
    // An instruction's operands are on the stack at once, a row select's one column at a time:
    // a bound found before scheduling, which takes time quadratic in the stack.
    let operands = ir.insts.iter().map(|(_, inst)| match inst.kind {
        ir::InstKind::Select => 1 + (inst.args.len() - 1) / inst.results.len(),
        _ => inst.args.len(),
    });
    let operands = operands.max();
    if let Some(peak) = operands.filter(|&operands| operands > MAX_STACK_ITEMS) {
        let function = function.name.clone();
        return Err(CompileErrorKind::StackLimit { function, peak }.into());
    }
    let script =
        back::arkade_script::compile(ir, options).map_err(|message| match message.as_str() {
            back::stack_machine::OVERFLOW => CompileErrorKind::StackOverflow {
                function: function.name.clone(),
            },
            _ => CompileErrorKind::Internal(InternalError::Codegen { message }),
        })?;
    let ops: Vec<SpannedOp> = back::stack_machine::assembly::ops(&script.block)
        .into_iter()
        .map(|(op, origin)| {
            (
                op,
                origin
                    .filter(|(file, _)| *file == entry)
                    .map(|(_, span)| span),
            )
        })
        .collect();
    let peak = script.peak;
    let mut widths = HashMap::new();
    for parameter in constructor_parameters {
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
    let width = |name: &str| widths.get(name).copied().unwrap_or(0);
    // A lower bound: a variable-width parameter counts as its shortest push, so an instance
    // with long values can still exceed the limit.
    let size: usize = ops.iter().map(|(op, _)| op.min_size(&width)).sum();
    if peak > MAX_STACK_ITEMS {
        return Err(CompileErrorKind::StackLimit {
            function: function.name.clone(),
            peak,
        }
        .into());
    }
    if size > MAX_SCRIPT_SIZE {
        return Err(CompileErrorKind::ScriptSizeLimit {
            function: function.name.clone(),
            size,
        }
        .into());
    }
    if ops
        .iter()
        .any(|(op, _)| op.pushes_more_than(MAX_ELEMENT_SIZE))
    {
        return Err(CompileErrorKind::ElementSizeLimit {
            function: function.name.clone(),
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
    Ok((function_inputs(&function.parameters), ops, costs))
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
