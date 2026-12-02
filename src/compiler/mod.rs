use crate::diagnostics::{CompileError, Diagnostic, Span};
use crate::models::{
    ArkadeScript, AssignmentTarget, CompilerInfo, Contract, ContractJson, ExprKind, Expression,
    Function, FunctionInput, LocatedStatement, Parameter, Path, Segment, SourceRange, Statement,
    TypeName,
};
use crate::opcodes::Opcode::{
    self, Add, Bin2Num, BoolAnd, Cat, CheckSig, CheckSigAdd, Drop, Dup, EcPairing, Else, EndIf,
    Equal, EqualVerify, FindAssetGroupByAssetId, GreaterThanOrEqual, If, InspectAssetGroup,
    InspectAssetGroupAssetId, InspectAssetGroupCtrl, InspectAssetGroupMetadataHash,
    InspectAssetGroupNum, InspectAssetGroupSum, InspectInAssetAt, InspectInAssetCount,
    InspectInAssetLookup, InspectInputArkadeScriptHash, InspectInputArkadeWitnessHash,
    InspectInputOutpoint, InspectInputPacket, InspectInputScriptPubKey, InspectInputSequence,
    InspectInputValue, InspectIntentMessage, InspectLockTime, InspectNumAssetGroups,
    InspectNumInputs, InspectNumOutputs, InspectOutAssetAt, InspectOutAssetCount,
    InspectOutAssetLookup, InspectOutputScriptPubKey, InspectOutputValue, InspectPacket,
    InspectVersion, Int0, Int1, Mul, Nip, Not, NotEqual0, NumEqual, Pick, PushCurrentInputIndex,
    PushExpiry, Put, Roll, Rot, Size, Sub, Swap, Tunnel, TxWeight, Txid, Verify, Within,
};
use crate::types::{self};
use crate::validator;
use chrono::Utc;
use sha2::{Digest, Sha256};

pub mod tapscript;

type Result<T, E = CompileError> = std::result::Result<T, E>;

// ASM codegen and rewrite passes split into submodules;
// siblings reach each other via `use super::*`.
mod access;
mod asset;
mod comparison;
pub(crate) mod constants;
pub(crate) use constants::{fold as fold_constants, resolve as resolve_constants};
mod expr;
mod functions;
mod ir;
pub(crate) use ir::{Op, Spanned};
mod introspection;
mod loops;
mod lowering;
mod optimization;
mod stack;
mod statements;
use lowering::Lowered;
use statements::{emit_body, emit_function};

pub(crate) use asset::*;
pub(crate) use expr::*;
pub(crate) use introspection::*;
pub(crate) use loops::*;

#[derive(Clone, Debug, PartialEq, Eq)]
enum BindingKind {
    Constructor,
    FunctionInput,
    Local,
    /// A wide literal bound once and read wherever the function would push it, static helpers
    /// included; it is named by the literal, which no source name can be.
    Constant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StackItem {
    Binding { name: Path, kind: BindingKind },
    Temporary,
}

/// Data and alt stack items the VM allows at once (`txscript.MaxStackSize`).
const MAX_STACK_ITEMS: usize = 1000;
/// Bytes the VM allows in a script (`txscript.MaxScriptSize`).
const MAX_SCRIPT_SIZE: usize = 10_000;
/// Iterations a loop and the loops nested in it may unroll, checked before unrolling. An
/// iteration can emit no bytes, so `MAX_SCRIPT_SIZE` alone does not bound the work.
pub(crate) const MAX_LOOP_ITERATIONS: usize = 10_000;
/// Bytes the VM allows in one stack element (`txscript.MaxScriptElementSize`).
const MAX_ELEMENT_SIZE: usize = 520;

fn integer_op(value: usize) -> Op {
    use crate::opcodes::Opcode::*;
    const SMALL: [Opcode; 17] = [
        Int0, Int1, Int2, Int3, Int4, Int5, Int6, Int7, Int8, Int9, Int10, Int11, Int12, Int13,
        Int14, Int15, Int16,
    ];
    match SMALL.get(value) {
        Some(&opcode) => opcode.into(),
        None => Op::Push(value.to_string()),
    }
}

struct Generator {
    optimize: bool,
    asm: ir::Assembly,
    stack: Vec<StackItem>,
    /// The most items the stacks hold at once, data and alt together.
    max_depth: usize,
    scopes: Vec<(usize, types::Scope)>,
    deferred: std::collections::HashSet<String>,
    /// Placeholders of constructor parameters that flatten to other leaves.
    constructor_expansions: Vec<(String, Vec<String>)>,
    structs: Vec<crate::models::StructDefinition>,
    scope: types::Scope,
    constructor_scope: types::Scope,
    functions: Vec<Function>,
    // Constructor leaves pushed at their single read instead of in the prologue.
    inlined: std::collections::HashMap<Path, String>,
    // Emitted reads per constructor slot; runtime-indexed slots count as two.
    constructor_reads: std::collections::HashMap<Path, usize>,
    // Read-only scalar parameters can name slots in the pinned caller frame.
    aliases: std::collections::HashMap<Path, usize>,
    // None outside a helper; Some(None) inside a void helper.
    return_type: Option<Option<TypeName>>,
    direct_return: bool,
    // Record reads once, then replay final uses at their new stack depths.
    final_reads: Vec<bool>,
    last_reads: std::collections::HashMap<(Path, usize), usize>,
    read_cursor: Option<usize>,
    preserve_bindings: bool,
    pinned_stack_len: usize,
    // Rebinding the top slot can consume its old value without changing a branch join.
    replacement: Option<(Path, BindingKind, usize)>,
    /// How often each literal that takes 4 or more bytes is pushed.
    wide_pushes: std::collections::BTreeMap<String, usize>,
}

impl Generator {
    fn new(
        function_parameters: &[Parameter],
        constructor_parameters: &[Parameter],
        structs: &[crate::models::StructDefinition],
        inlined_bindings: &std::collections::HashSet<Path>,
    ) -> Result<Self> {
        let mut function_bindings = Vec::new();
        for parameter in function_parameters {
            for_each_expanded_param(parameter, structs, |_, binding_name, leaf_type| {
                function_bindings.push((binding_name, leaf_type));
            })?;
        }
        let mut stack = function_bindings
            .iter()
            .rev()
            .map(|(name, _)| StackItem::Binding {
                name: name.clone(),
                kind: BindingKind::FunctionInput,
            })
            .collect::<Vec<_>>();

        let mut constructor_bindings = Vec::new();
        let mut constructor_expansions = Vec::new();
        for parameter in constructor_parameters {
            let mut placeholders = Vec::new();
            for_each_expanded_param(parameter, structs, |placeholder, binding_name, _| {
                placeholders.push(placeholder.clone());
                constructor_bindings.push((placeholder, binding_name));
            })?;
            if placeholders != [parameter.name.as_str()] {
                constructor_expansions.push((parameter.name.clone(), placeholders));
            }
        }
        let mut asm = ir::Assembly::default();
        let mut inlined = std::collections::HashMap::new();
        for (placeholder, binding_name) in constructor_bindings.into_iter().rev() {
            if inlined_bindings.contains(&binding_name) {
                inlined.insert(binding_name, placeholder);
                continue;
            }
            asm.push(Op::Param(placeholder));
            stack.push(StackItem::Binding {
                name: binding_name,
                kind: BindingKind::Constructor,
            });
        }
        // Witness inputs carry any bytes; pin fixed-width and bool ones before the body reads them.
        let prologue = asm.len();
        let mut prologue_peak = 0;
        for (index, (_, leaf_type)) in function_bindings.iter().enumerate() {
            let depth = prologue + index;
            let width = match leaf_type.ark_type() {
                types::ArkType::Bytes20 => "20",
                types::ArkType::Bytes32 => "32",
                types::ArkType::Bool => {
                    // Only empty and 0x01 equal their own 0NOTEQUAL, so `require`, `if` and `==` agree.
                    prologue_peak = prologue_peak.max(2);
                    asm.extend(match depth {
                        0 => vec![Dup.into()],
                        _ => vec![integer_op(depth), Pick.into()],
                    });
                    asm.extend([Dup.into(), NotEqual0.into(), EqualVerify.into()]);
                    continue;
                }
                _ => continue,
            };
            // The copy, its size and the expected width.
            prologue_peak = prologue_peak.max(2 + usize::from(depth > 0));
            if depth > 0 {
                asm.extend([integer_op(depth), Pick.into()]);
            }
            asm.extend([Size.into(), Op::Push(width.into()), EqualVerify.into()]);
            if depth > 0 {
                asm.push(Drop.into());
            }
        }
        let constructor_scope = types::build_scope_with_structs(constructor_parameters, structs);
        let mut scope = constructor_scope.clone();
        scope.extend(types::build_scope_with_structs(
            function_parameters,
            structs,
        ));
        Ok(Self {
            optimize: false,
            asm,
            max_depth: stack.len() + prologue_peak,
            stack,
            scopes: Vec::new(),
            deferred: std::collections::HashSet::new(),
            constructor_expansions,
            structs: structs.to_vec(),
            scope,
            constructor_scope,
            functions: Vec::new(),
            inlined,
            constructor_reads: std::collections::HashMap::new(),
            aliases: std::collections::HashMap::new(),
            return_type: None,
            direct_return: false,
            final_reads: Vec::new(),
            last_reads: std::collections::HashMap::new(),
            read_cursor: None,
            preserve_bindings: false,
            pinned_stack_len: 0,
            replacement: None,
            wide_pushes: Default::default(),
        })
    }

    fn lower_raw_opcode(&mut self, opcode: Opcode) -> Result<()> {
        match opcode {
            // These move bindings as well as temporaries.
            Nip => self.nip(),
            Swap => self.swap(),
            Tunnel => {
                // Fixed exception counts are emitted immediately before the opcode.
                let inputs = self
                    .asm
                    .last()
                    .and_then(|count| match count {
                        Op::Push(count) => count.parse::<usize>().ok(),
                        _ => None,
                    })
                    .and_then(|count| count.checked_mul(2)?.checked_add(3))
                    .ok_or("invalid tunnel exception count")?;
                self.apply(opcode, inputs, 1)
            }
            _ => {
                let (inputs, outputs) = opcode.stack_effect().ok_or_else(|| {
                    CompileError::internal(format!("unknown expression opcode {opcode}"))
                })?;
                self.apply(opcode, inputs, outputs)
            }
        }
    }

    fn lower_op(&mut self, op: Op) -> Result<()> {
        match op {
            Op::Opcode(opcode) => self.lower_raw_opcode(opcode),
            Op::Push(value) => {
                let op = Op::Push(value.clone());
                if op.pushes_more_than(3) {
                    let hoisted = Path::new(value.as_str());
                    if self.binding_index(&hoisted).is_some() {
                        return self.read_static_binding(&hoisted, false);
                    }
                    *self.wide_pushes.entry(value).or_default() += 1;
                }
                self.push_temporary(op);
                Ok(())
            }
            Op::Read(path) => self.read_binding(&path),
            Op::ArrayElement(array) => self.select_indexed_value(&array),
            Op::Contract { name, args } => {
                let args = args
                    .into_iter()
                    .flat_map(|arg| {
                        let expansion = match arg.as_slice() {
                            [Op::Param(param)] => self
                                .constructor_expansions
                                .iter()
                                .find(|(name, _)| name == param),
                            _ => None,
                        };
                        match expansion {
                            Some((_, placeholders)) => placeholders
                                .iter()
                                .map(|placeholder| vec![Op::Param(placeholder.clone())])
                                .collect(),
                            None => vec![arg],
                        }
                    })
                    .collect();
                self.push_temporary(Op::Contract { name, args });
                Ok(())
            }
            Op::Value(_) => Err(CompileError::internal(
                "extracted value outside an expression",
            )),
            Op::Param(_) => Err(CompileError::internal(
                "constructor parameter inside an expression",
            )),
        }
    }

    fn emit_expression(&mut self, expression: &Expression) -> Result<()> {
        if matches!(&expression.kind, ExprKind::ArrayLiteral(_)) {
            return Err("array literals may only initialize an array declaration; composite values are not supported".into());
        }
        if matches!(&expression.kind, ExprKind::StructLiteral { .. }) {
            return Err("struct literals may only initialize a typed struct declaration; composite values are not supported".into());
        }
        self.emit_expression_items(expression, 1)
    }

    fn emit_expression_items(&mut self, expression: &Expression, expected: usize) -> Result<()> {
        // Counts temporaries instead of a stack watermark: a consuming read can
        // remove a binding below the watermark, so only the top `expected` items
        // are checked for being temporaries.
        let before = self
            .stack
            .iter()
            .filter(|item| matches!(item, StackItem::Temporary))
            .count();
        let mut raw = Vec::new();
        let mut expression = expression.clone();
        let mut values = Vec::new();
        functions::extract_values(&mut expression, &mut values);
        emit_expression_asm(&expression, &mut raw);
        // ponytail: short-circuit joins need identical layouts, so reads inside an open branch stay
        // copies and leave their slots to the final cleanup; moving them needs path-sensitive liveness.
        let preserved = self.preserve_bindings;
        let mut branches = Vec::new();
        for op in raw {
            self.preserve_bindings = preserved || !branches.is_empty();
            match op {
                Op::Opcode(If) => {
                    self.apply(If, 1, 0)?;
                    branches.push(self.stack.clone());
                }
                Op::Opcode(token @ (Else | EndIf)) => {
                    self.pop_temporaries(1, token)?;
                    if branches.last() != Some(&self.stack) {
                        return Err("logical branch must produce exactly one stack item".into());
                    }
                    if token == EndIf {
                        branches.pop();
                        self.stack.push(StackItem::Temporary);
                    }
                    self.asm.push(token.into());
                }
                Op::Value(index) => {
                    let value = values.get(index).ok_or("invalid call marker")?;
                    if let ExprKind::BinaryOp { left, op, right } = &value.kind {
                        let ty = self
                            .composite_type(left)
                            .or_else(|| self.composite_type(right))
                            .ok_or("invalid comparison marker")?;
                        self.emit_composite_comparison(left, *op, right, &ty, false)?;
                    } else if matches!(&value.kind, ExprKind::Call { .. }) {
                        self.emit_call(value)?;
                    } else if matches!(&value.kind, ExprKind::Builtin { builtin, .. } if matches!(builtin.lowering, crate::builtins::Lowering::Pairing))
                    {
                        self.emit_pairing(value)?;
                    } else if matches!(&value.kind, ExprKind::Builtin { builtin, .. } if matches!(builtin.lowering, crate::builtins::Lowering::Multisig))
                    {
                        self.emit_multisig(value)?;
                    } else if matches!(
                        &value.kind,
                        ExprKind::GroupIOAccess {
                            source: crate::models::GroupIOSource::Inputs,
                            ..
                        }
                    ) {
                        self.emit_group_input(value)?;
                    } else {
                        self.emit_access_value(value, &TypeName::from(&value.ty))?;
                    }
                }
                op => self.lower_op(op)?,
            }
        }
        self.preserve_bindings = preserved;
        if !branches.is_empty() {
            return Err("unclosed logical branch".into());
        }
        let after = self
            .stack
            .iter()
            .filter(|item| matches!(item, StackItem::Temporary))
            .count();
        if after != before + expected
            || self
                .stack
                .iter()
                .rev()
                .take(expected)
                .any(|item| !matches!(item, StackItem::Temporary))
        {
            return Err(format!(
                "expression produces {} stack items; exactly {expected} required",
                after.saturating_sub(before),
            )
            .into());
        }
        Ok(())
    }

    /// The Arkade Script's instructions, each with its statement's span, and its stack peak.
    fn finish(mut self) -> Result<(Vec<Spanned>, usize)> {
        if !self.scopes.is_empty() {
            return Err(CompileError::internal("unbalanced generator scope"));
        }
        self.asm.set_span(None);
        self.push_temporary(Int1);
        while self.stack.len() > 1 {
            self.nip()?;
        }
        if self.stack != vec![StackItem::Temporary] {
            return Err(CompileError::internal(
                "Arkade Script did not finish cleanly",
            ));
        }
        Ok((self.asm.into_spanned(), self.max_depth))
    }
}

/// Compiles an Arkade Language contract into a JSON-serializable structure.
///
/// Takes source code, parses it into an AST, and transforms it into a ContractJson
/// structure. The output includes contract name, constructor inputs (with asset ID
/// decomposition for lookup parameters), spend groups, optional Arkade Scripts,
/// and L1 tapleaf assemblies.
///
/// # Arguments
///
/// * `source_code` - The Arkade Language source code
///
/// # Returns
///
/// A Result containing a ContractJson or an error message
pub fn compile(source_code: &str) -> Result<ContractJson, String> {
    crate::imports::compile_sources(
        "main.ark",
        &std::collections::BTreeMap::from([("main.ark".to_string(), source_code.to_string())]),
        crate::CompileOptions::default(),
    )
}

/// A validated contract's warnings and its checked tapscript leaves, in declaration order.
pub(crate) struct Prepared {
    pub lints: crate::lint::Lints,
    pub leaves: Vec<tapscript::CheckedLeaf>,
}

/// Runs semantic validation, including type checking, on `contract`. Returns its
/// warnings and checked leaves on success, every error (each its own diagnostic, not
/// joined into one message) on failure. Diagnostic messages carry no location prefix —
/// `Diagnostic::span` is the byte range; `diagnostics::render_errors` adds a
/// `"line N, column M: "` prefix only when rendering the joined string.
pub(crate) fn prepare(
    contract: &mut Contract,
    require_entrypoint: bool,
    file: &str,
) -> std::result::Result<Prepared, Vec<Diagnostic>> {
    types::annotate(contract);

    // ── Semantic validation ────────────────────────────────────────────────
    // Catch errors the PEG grammar cannot express (duplicate names, missing
    // timelocks, etc.) before we attempt code generation.
    let ast_issues = validator::validate_ast(contract, require_entrypoint);
    if !ast_issues.is_empty() {
        return Err(ast_issues
            .iter()
            .map(|i| {
                let suggestions = i.suggestion.iter().filter_map(|(replacement, span)| {
                    Some(crate::diagnostics::Suggestion {
                        message: format!("replace with '{replacement}'"),
                        span: span.or(i.span)?,
                        replacement: replacement.clone(),
                    })
                });
                Diagnostic::error(file, i.message.clone())
                    .with_code(i.code)
                    .with_span(i.span)
                    .with_suggestions(suggestions.collect())
            })
            .collect());
    }
    let mut leaves = Vec::new();
    let mut leaf_errors = Vec::new();
    for ts in &contract.tapscripts {
        match tapscript::check_tapscript(contract, ts) {
            Ok(leaf) => leaves.push(leaf),
            Err(message) => leaf_errors.push(
                Diagnostic::error(file, message)
                    .with_code("validation")
                    .with_span(ts.span),
            ),
        }
    }
    if !leaf_errors.is_empty() {
        return Err(leaf_errors);
    }
    Ok(Prepared {
        lints: crate::lint::check(contract),
        leaves,
    })
}

pub(crate) fn emit(
    contract: &Contract,
    leaves: &[tapscript::CheckedLeaf],
    source: crate::models::SourceBundle,
    warnings: Vec<String>,
    options: crate::CompileOptions,
    code_hash: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<ContractJson> {
    let parameters = contract.parameters.clone();
    let entry_source = source.files.get(&source.entry).cloned().unwrap_or_default();
    let mut messages = std::collections::HashMap::new();
    for function in contract.functions.iter().filter(|f| !f.is_imported()) {
        require_messages(&function.statements, &mut messages);
    }

    let mut json = ContractJson {
        format_version: crate::models::ARTIFACT_FORMAT_VERSION,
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

    // Build the Arkade Script of each public function.
    let mut scripts: std::collections::HashMap<String, ArkadeScript> =
        std::collections::HashMap::new();
    for function in contract.functions.iter().filter(|f| !f.is_private) {
        scripts.insert(
            function.name.clone(),
            arkade_script_for(
                function,
                &contract.parameters,
                &contract.structs,
                &contract.functions,
                options.optimize,
            )
            .map(|(inputs, ops, costs)| ArkadeScript {
                inputs,
                asm: ops.iter().map(|(op, _)| op.spell()).collect(),
                source_map: source_map(&ops, &entry_source, &messages),
                costs,
            })
            .map_err(|error| error.at(function.span))?,
        );
    }

    json.functions = tapscript::build_function_groups(contract, leaves, scripts)?;
    json.structs = used_structs(&json, &contract.structs);

    // ── Output invariant check ─────────────────────────────────────────────
    // Self-check the emitted JSON for structural invariants.
    let output_issues = validator::validate_output(&json);
    if !output_issues.is_empty() {
        return Err(output_issues
            .iter()
            .map(|issue| format!("output validation error: {}", issue.message))
            .collect::<Vec<_>>()
            .join("; ")
            .into());
    }
    let instantiated: std::collections::BTreeSet<String> = json
        .functions
        .iter()
        .filter_map(|group| group.arkade.as_ref())
        .flat_map(|arkade| &arkade.asm)
        .filter_map(|token| Some(token.strip_prefix("<CONTRACT:")?.split_once('(')?.0.into()))
        .collect();
    for name in instantiated {
        let hash = code_hash(&name)?;
        json.contracts.insert(name, hash);
    }
    // Serialized field order is part of both hashes; reordering artifact fields changes them.
    let sha256 = |json: &ContractJson| -> Result<String> {
        let bytes = serde_json::to_vec(json).map_err(|error| error.to_string())?;
        let digest = Sha256::digest(bytes);
        Ok(format!(
            "sha256:{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ))
    };
    let (source, compiler) = (json.source.take(), json.compiler.take());
    json.code_hash = Some(sha256(&canonical(&json)?)?);
    (json.source, json.compiler) = (source, compiler);
    json.fingerprint = Some(sha256(&json)?);
    json.updated_at = Some(Utc::now().to_rfc3339());

    Ok(json)
}

/// The structs `json`'s types name, each after the structs its fields name, in order of first use,
/// so names, declaration order and imports never decide the position `codeHash` names a struct by.
/// Validation has rejected recursive layouts.
// ponytail: lookups scan the lists, quadratic in the struct count; index by name if that grows.
fn used_structs(
    json: &ContractJson,
    structs: &[crate::models::StructDefinition],
) -> Vec<crate::models::StructDefinition> {
    fn visit(
        name: &str,
        structs: &[crate::models::StructDefinition],
        used: &mut Vec<crate::models::StructDefinition>,
    ) {
        let Some(definition) = structs.iter().find(|s| s.name == name) else {
            return;
        };
        if used.iter().all(|s| s.name != name) {
            for field in &definition.fields {
                visit(field.param_type.base_name(), structs, used);
            }
            used.push(definition.clone());
        }
    }
    let functions = json.functions.iter().flat_map(|group| {
        let inputs = group.arkade.iter().flat_map(|arkade| &arkade.inputs);
        let witness = group.leaves.iter().flat_map(|leaf| &leaf.witness);
        inputs
            .map(|input| &input.param_type)
            .chain(witness.map(|element| &element.elem_type))
    });
    let mut used = Vec::new();
    for name in json
        .parameters
        .iter()
        .map(|parameter| parameter.param_type.base_name())
        .chain(functions.map(|ty| ty.split_once('[').map_or(ty.as_str(), |(base, _)| base)))
    {
        visit(name, structs, &mut used);
    }
    used
}

/// The copy of `json` that `codeHash` hashes: every identifier is renamed to `$` and its position,
/// each `<CONTRACT:...>` names its child by `codeHash`, and `contracts` is empty. Placeholders are
/// renamed, never replaced by values, so a parameter read never hashes like a literal.
fn canonical(json: &ContractJson) -> Result<ContractJson> {
    use std::collections::HashMap;
    let position = |index: usize| format!("${index}");
    let structs: HashMap<&str, String> = json
        .structs
        .iter()
        .enumerate()
        .map(|(k, definition)| (definition.name.as_str(), position(k)))
        .collect();
    // A struct type keeps its array suffixes: `Policy[2]` becomes `$0[2]`.
    let retype = |ty: &str| {
        let (base, sizes) = ty.split_at(ty.find('[').unwrap_or(ty.len()));
        format!("{}{sizes}", structs.get(base).map_or(base, String::as_str))
    };
    let rename = |parameters: &mut [Parameter]| {
        for (i, parameter) in parameters.iter_mut().enumerate() {
            parameter.name = position(i);
            parameter.param_type = TypeName::parse(&retype(&parameter.param_type.to_string()));
        }
    };
    let mut canonical = json.clone();
    canonical.name = String::new();
    canonical.contracts.clear();
    for definition in &mut canonical.structs {
        definition.name = structs[definition.name.as_str()].clone();
        rename(&mut definition.fields);
    }
    rename(&mut canonical.parameters);
    let paths: HashMap<String, String> =
        expanded_placeholder_params(&json.parameters, &json.structs)?
            .into_iter()
            .zip(expanded_placeholder_params(
                &canonical.parameters,
                &canonical.structs,
            )?)
            .map(|(old, new)| (old.name, new.name))
            .collect();
    let groups: HashMap<&str, String> = json
        .functions
        .iter()
        .enumerate()
        .map(|(g, group)| (group.name.as_str(), position(g)))
        .collect();
    let unknown = |name: &str| CompileError::internal(format!("codeHash: unknown name '{name}'"));
    let path = |name: &str| paths.get(name).ok_or_else(|| unknown(name));
    let group = |name: &str| groups.get(name).ok_or_else(|| unknown(name));
    let placeholder = |token: &str| -> Result<String> {
        let Some(name) = token.strip_prefix('<').and_then(|t| t.strip_suffix('>')) else {
            return Ok(token.to_string());
        };
        Ok(format!("<{}>", path(name)?))
    };
    let token = |token: &String| -> Result<String> {
        let Some(inner) = token.strip_prefix('<').and_then(|t| t.strip_suffix('>')) else {
            return Ok(token.clone());
        };
        if inner == "OPERATOR_KEY" || inner == "OPERATOR_EXIT_DELAY" {
            return Ok(token.clone());
        }
        if let Some(func) = inner.strip_prefix("OPERATOR_KEY:") {
            return Ok(format!("<OPERATOR_KEY:{}>", group(func)?));
        }
        if let Some((base, func)) = inner.strip_prefix("TWEAK:").and_then(|t| t.split_once(':')) {
            return Ok(format!("<TWEAK:{}:{}>", path(base)?, group(func)?));
        }
        let child = inner.strip_prefix("CONTRACT:");
        if let Some((name, args)) = child.and_then(|t| t.strip_suffix(')')?.split_once('(')) {
            let hash = json.contracts.get(name).ok_or_else(|| unknown(name))?;
            // A parameterless child's "" splits into one empty arg, which maps to itself: `()`.
            let args = args
                .split(',')
                .map(|arg| {
                    Ok(arg
                        .split(' ')
                        .map(placeholder)
                        .collect::<Result<Vec<_>>>()?
                        .join(" "))
                })
                .collect::<Result<Vec<_>>>()?
                .join(",");
            return Ok(format!("<CONTRACT:{hash}({args})>"));
        }
        placeholder(token)
    };
    for (g, function) in canonical.functions.iter_mut().enumerate() {
        function.name = position(g);
        if let Some(arkade) = &mut function.arkade {
            for (i, input) in arkade.inputs.iter_mut().enumerate() {
                input.name = position(i);
                input.param_type = retype(&input.param_type);
            }
            arkade.asm = arkade.asm.iter().map(token).collect::<Result<_>>()?;
        }
        for (l, leaf) in function.leaves.iter_mut().enumerate() {
            leaf.name = position(l);
            for (i, element) in leaf.witness.iter_mut().enumerate() {
                element.name = position(i);
                element.elem_type = retype(&element.elem_type);
            }
            leaf.asm = leaf.asm.iter().map(token).collect::<Result<_>>()?;
        }
    }
    Ok(canonical)
}

/// The placeholder namespace a parameter list emits: array types (e.g.
/// `pubkey[3]`) flatten to `name.0`, `name.1`, `name.2`; every other param
/// passes through unchanged. This is the `<name>` namespace in `asm`, not the
/// artifact ABI, which keeps one entry per source parameter.
pub(crate) fn expanded_placeholder_params(
    params: &[Parameter],
    structs: &[crate::models::StructDefinition],
) -> Result<Vec<Parameter>> {
    let mut result = Vec::new();
    for param in params {
        for_each_expanded_param(param, structs, |name, _, param_type| {
            result.push(Parameter {
                span: Default::default(),
                name,
                param_type,
            });
        })?;
    }
    Ok(result)
}

/// Build an `ArkadeScript` for a public function.
/// Compute budgets are deployment-configurable; compare the reported counts with the target
/// emulator's limits rather than enforcing defaults here.
fn arkade_script_for(
    function: &Function,
    constructor_parameters: &[Parameter],
    structs: &[crate::models::StructDefinition],
    functions: &[Function],
    optimize: bool,
) -> Result<(Vec<FunctionInput>, Vec<Spanned>, Vec<crate::models::Cost>)> {
    let inputs = function_inputs(&function.parameters);
    let references =
        crate::validator::references::referenced_parameters(&function.statements, functions);
    let retained_parameters = constructor_parameters
        .iter()
        .filter(|parameter| references.contains(parameter.name.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let new = |inlined: &std::collections::HashSet<Path>| -> Result<Generator> {
        let mut generator =
            Generator::new(&function.parameters, &retained_parameters, structs, inlined)?;
        generator.optimize = optimize;
        generator.functions = functions.to_vec();
        Ok(generator)
    };
    let mut counting = new(&Default::default())?;
    if !optimize {
        let mut checked = std::collections::HashSet::new();
        lowering::check_folded(
            &function.statements,
            &counting.scope,
            &counting.constructor_scope,
            structs,
            functions,
            &mut checked,
        )?;
    }
    let body = counting.lower(&function.statements)?;
    emit_body(&body, &mut counting)?;
    // A leaf read once costs no more as an inline push than as a prologue slot; an unread leaf is never pushed.
    let mut inlined = std::collections::HashSet::new();
    for parameter in &retained_parameters {
        for_each_expanded_param(parameter, structs, |_, binding_name, _| {
            if counting
                .constructor_reads
                .get(&binding_name)
                .copied()
                .unwrap_or(0)
                <= 1
            {
                inlined.insert(binding_name);
            }
        })?;
    }
    // A wide literal is bound once when its pushes cost more than one push, a 3-byte read per
    // use and a final drop.
    let hoisted: Vec<_> = counting
        .wide_pushes
        .iter()
        .filter(|&(literal, &uses)| {
            let width = Op::Push(literal.to_string()).min_size(&|_| 0);
            optimize && uses * width > width + 3 * uses + 1
        })
        .map(|(literal, _)| literal.clone())
        .collect();
    let emit = |analysis: Generator, hoisted: &[String]| -> Result<(Vec<Spanned>, usize)> {
        let mut generator = new(&inlined)?;
        generator.final_reads = analysis.final_reads;
        generator.read_cursor = Some(0);
        emit_function(&body, &mut generator, hoisted)?;
        if generator.read_cursor != Some(generator.final_reads.len()) {
            return Err(CompileError::internal(
                "final-use analysis diverged from emission",
            ));
        }
        let (mut ops, mut peak) = generator.finish()?;
        if optimize {
            let (optimized, raise) = optimization::optimize(ops);
            ops = optimized;
            peak += raise;
        }
        Ok((ops, peak))
    };
    // Without inlined leaves the counting pass already has the emission layout.
    let analysis = if inlined.is_empty() {
        counting
    } else {
        let mut analysis = new(&inlined)?;
        emit_body(&body, &mut analysis)?;
        analysis
    };
    let (mut ops, mut peak) = emit(analysis, &[])?;
    let mut widths = std::collections::HashMap::new();
    for parameter in &retained_parameters {
        for leaf in crate::models::flatten_parameter(parameter, structs)? {
            let width = match leaf.leaf_type.ark_type() {
                types::ArkType::Signature => 64,
                types::ArkType::Bytes32 => 32,
                types::ArkType::Bytes20 => 20,
                _ => 0,
            };
            widths.insert(leaf.emitted_name, width);
        }
    }
    let width = |name: &str| widths.get(name).copied().unwrap_or(0);
    // A lower bound: a variable-width parameter counts as its shortest push, so an instance
    // with long values can still exceed the limit.
    let size_of =
        |ops: &[Spanned]| -> usize { ops.iter().map(|(op, _)| op.min_size(&width)).sum() };
    // Bound at the start, the literals sit below every local, so assigning the top local still
    // replaces it in place. They deepen reads of the inputs below them, so they are kept only
    // when the script gets smaller.
    if !hoisted.is_empty() {
        let mut analysis = new(&inlined)?;
        emit_function(&body, &mut analysis, &hoisted)?;
        let (hoisted_ops, hoisted_peak) = emit(analysis, &hoisted)?;
        if size_of(&hoisted_ops) < size_of(&ops) && hoisted_peak <= MAX_STACK_ITEMS {
            (ops, peak) = (hoisted_ops, hoisted_peak);
        }
    }
    if peak > MAX_STACK_ITEMS {
        return Err(format!(
            "function '{}' can hold {peak} stack items, above the VM limit of {MAX_STACK_ITEMS}",
            function.name
        )
        .into());
    }
    let size = size_of(&ops);
    if size > MAX_SCRIPT_SIZE {
        return Err(format!(
            "function '{}' assembles to at least {size} bytes, above the VM limit of {MAX_SCRIPT_SIZE}",
            function.name
        ).into());
    }
    if ops
        .iter()
        .any(|(op, _)| op.pushes_more_than(MAX_ELEMENT_SIZE))
    {
        return Err(format!(
            "function '{}' pushes a value above the VM element limit of {MAX_ELEMENT_SIZE}",
            function.name
        )
        .into());
    }
    let mut executions = most_executions(&ops, &mut 0);
    // Conditional opcodes execute even inside skipped branches.
    for (op, _) in &ops {
        if let Op::Opcode(opcode @ (If | Else | EndIf)) = op {
            *executions.entry(*opcode).or_default() += 1;
        }
    }
    let cost = |name: &str, used| crate::models::Cost {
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
    Ok((inputs, ops, costs))
}

/// Runs of `ops` from one statement, located in `source`.
fn source_map(
    ops: &[Spanned],
    source: &str,
    messages: &std::collections::HashMap<Span, String>,
) -> Vec<SourceRange> {
    let mut ranges: Vec<(Span, SourceRange)> = Vec::new();
    for (index, (_, span)) in ops.iter().enumerate() {
        let Some(span) = *span else {
            continue;
        };
        if let Some((last, range)) = ranges.last_mut() {
            if *last == span && range.asm[1] == index {
                range.asm[1] += 1;
                continue;
            }
        }
        let position =
            |offset| crate::diagnostics::position(source, offset).map(<[usize; 2]>::from);
        let (Some(start), Some(end)) = (position(span.start), position(span.end)) else {
            continue;
        };
        let message = messages.get(&span).cloned();
        let range = SourceRange {
            asm: [index, index + 1],
            start,
            end,
            message,
        };
        ranges.push((span, range));
    }
    ranges.into_iter().map(|(_, range)| range).collect()
}

fn require_messages(
    statements: &[LocatedStatement],
    messages: &mut std::collections::HashMap<Span, String>,
) {
    for statement in statements {
        if let Some(message) = &statement.message {
            messages.insert(statement.span, message.clone());
        }
        match &statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                require_messages(then_body, messages);
                require_messages(else_body.as_deref().unwrap_or_default(), messages);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => require_messages(body, messages),
            _ => {}
        }
    }
}

/// An upper bound on executions of each non-conditional opcode from `position` to the
/// enclosing `Else` or `EndIf`. Correlated branch conditions are counted independently.
fn most_executions(
    ops: &[Spanned],
    position: &mut usize,
) -> std::collections::HashMap<Opcode, usize> {
    let mut counts = std::collections::HashMap::new();
    while let Some((op, _)) = ops.get(*position) {
        match op {
            Op::Opcode(Else | EndIf) => break,
            Op::Opcode(If) => {
                *position += 1;
                let mut branch = most_executions(ops, position);
                if matches!(ops.get(*position), Some((Op::Opcode(Else), _))) {
                    *position += 1;
                    for (opcode, count) in most_executions(ops, position) {
                        let longest = branch.entry(opcode).or_default();
                        *longest = (*longest).max(count);
                    }
                }
                for (opcode, count) in branch {
                    *counts.entry(opcode).or_default() += count;
                }
            }
            Op::Opcode(opcode) => *counts.entry(*opcode).or_default() += 1,
            _ => {}
        }
        *position += 1;
    }
    counts
}

fn function_inputs(params: &[Parameter]) -> Vec<FunctionInput> {
    params
        .iter()
        .map(|param| FunctionInput {
            name: param.name.clone(),
            param_type: param.param_type.to_string(),
        })
        .collect()
}

fn for_each_expanded_param(
    param: &Parameter,
    structs: &[crate::models::StructDefinition],
    mut f: impl FnMut(String, Path, TypeName),
) -> Result<()> {
    for leaf in crate::models::flatten_parameter(param, structs)? {
        f(leaf.emitted_name, leaf.access, leaf.leaf_type);
    }
    Ok(())
}
