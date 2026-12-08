//! Typing. [`annotate`] takes a parsed contract and stores each expression's [`ArkType`] on
//! `Expression::ty`, resolving call results, `.length` and asset-group members on the way; the
//! validator and emission read only that field. An expression it cannot type stays `Unknown`.

use std::collections::HashMap;

use crate::builtins;
use crate::models::{
    self, ArraySize, AssignmentTarget, Contract, ExprKind, Expression, GroupIOSource, HashFn,
    LocatedStatement, Parameter, Path, Statement, StructDefinition, TypeName,
};
use crate::opcodes::limits::MAX_STACK_ITEMS;
use crate::operators::{BinaryOperator, OperatorClass, UnaryOperator};
use crate::properties::{GroupIoProperty, GroupProperty};

/// The type of an Arkade value. `Void` and `Unknown` come only from typing; every other
/// variant can be declared in source.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ArkType {
    /// 64-byte Schnorr signature
    Signature,
    /// Arbitrary-length byte array; `pubkey` is an alias
    Bytes,
    /// 20-byte array (e.g., HASH160 output)
    Bytes20,
    /// 32-byte array (e.g., SHA256 output, txid)
    Bytes32,
    /// Standard Bitcoin script integer (CScriptNum, variable-length LE)
    Int,
    /// Boolean: empty is false and 0x01 is true, the only encodings a witness may use
    Bool,
    /// Position of an asset group in the transaction's asset packet
    AssetGroup,

    /// Homogeneous fixed-size array (e.g., `pubkey[3]`)
    Array(Box<ArkType>, usize),
    /// A struct by name, user-defined or built in such as `AssetId`.
    Struct(String),

    /// No stack value: a call to a function without a result.
    Void,

    /// Not resolved; the validator reports the expression.
    Unknown,
}

impl ArkType {
    /// Whether the type widens to `bytes`: it can be concatenated with `+` and compared or
    /// bound to `bytes`, but never to another sized type.
    pub(crate) fn is_bytes_like(&self) -> bool {
        matches!(
            self,
            ArkType::Bytes | ArkType::Bytes20 | ArkType::Bytes32 | ArkType::Signature
        )
    }

    pub(crate) fn accepts(&self, actual: &ArkType) -> bool {
        self == actual
            || *self == ArkType::Bytes && actual.is_bytes_like()
            || matches!(
                (self, actual),
                (ArkType::Array(expected, expected_len), ArkType::Array(actual, actual_len))
                    if expected_len == actual_len && expected.accepts(actual)
            )
    }

    /// Parse from a grammar `data_type` string (e.g., `"pubkey"`, `"bytes32[4]"`).
    pub fn parse(s: &str) -> ArkType {
        TypeName::parse(s).ark_type()
    }

    pub(crate) fn named(s: &str) -> ArkType {
        match s {
            "signature" => ArkType::Signature,
            "bytes" | "pubkey" => ArkType::Bytes,
            "bytes20" => ArkType::Bytes20,
            "bytes32" => ArkType::Bytes32,
            "int" => ArkType::Int,
            "bool" => ArkType::Bool,
            "AssetGroup" => ArkType::AssetGroup,
            _ if !s.is_empty() => ArkType::Struct(s.to_string()),
            _ => ArkType::Unknown,
        }
    }

    /// Wire encoding in leaf `witness` output. A stable identifier: client generators switch on
    /// it to pick a serializer.
    pub fn encoding(&self) -> &'static str {
        match self {
            ArkType::Signature => "schnorr-64",
            ArkType::Bytes => "raw",
            ArkType::Bytes20 => "raw-20",
            ArkType::Bytes32 => "raw-32",
            ArkType::Int => "scriptnum",
            ArkType::Bool => "scriptnum",
            ArkType::AssetGroup => "scriptnum",
            ArkType::Array(..) => "array",
            ArkType::Struct(..) => "struct",
            ArkType::Void => "void",
            ArkType::Unknown => "unknown",
        }
    }

    /// Canonical string form matching Arkade Language syntax.
    pub fn as_str(&self) -> String {
        match self {
            ArkType::Signature => "signature".to_string(),
            ArkType::Bytes => "bytes".to_string(),
            ArkType::Bytes20 => "bytes20".to_string(),
            ArkType::Bytes32 => "bytes32".to_string(),
            ArkType::Int => "int".to_string(),
            ArkType::Bool => "bool".to_string(),
            ArkType::AssetGroup => "AssetGroup".to_string(),
            ArkType::Array(..) => TypeName::from(self).to_string(),
            ArkType::Struct(name) => name.clone(),
            ArkType::Void => "void".to_string(),
            ArkType::Unknown => "unknown".to_string(),
        }
    }
}

impl From<&ArkType> for TypeName {
    fn from(ty: &ArkType) -> Self {
        match ty {
            ArkType::Array(element, length) => TypeName::array((&**element).into(), *length),
            _ => TypeName::Named(ty.as_str()),
        }
    }
}

pub type Scope = HashMap<String, ArkType>;

pub fn build_scope_with_structs(params: &[Parameter], structs: &[StructDefinition]) -> Scope {
    let mut scope = Scope::new();
    for p in params {
        insert_type_bindings(&mut scope, &p.name, &p.param_type, structs, &mut Vec::new());
    }
    scope
}

/// No value with more items fits the VM stack, and validation rejects it; binding each would
/// take memory exponential in the type's depth.
fn exceeds_stack(declared_type: &TypeName, structs: &[StructDefinition], depth: usize) -> bool {
    items(declared_type, structs, depth) > MAX_STACK_ITEMS
}

/// The type's stack items, counted no further than past `MAX_STACK_ITEMS`.
fn items(declared_type: &TypeName, structs: &[StructDefinition], depth: usize) -> usize {
    if depth > 64 {
        return 1;
    }
    if let Some((base, length)) = declared_type.array_parts() {
        return length.saturating_mul(items(base, structs, depth + 1));
    }
    let type_name = declared_type.name().unwrap_or_default();
    let fields: Vec<TypeName> = match models::builtin_struct_fields(type_name) {
        Some(fields) => fields.iter().map(|(_, ty)| TypeName::parse(ty)).collect(),
        None => match structs.iter().find(|s| s.name == type_name) {
            Some(definition) => definition
                .fields
                .iter()
                .map(|f| f.param_type.clone())
                .collect(),
            None => return 1,
        },
    };
    let mut total: usize = 0;
    for field in &fields {
        total = total.saturating_add(items(field, structs, depth + 1));
        if total > MAX_STACK_ITEMS {
            break;
        }
    }
    // An empty struct still takes a binding, so counting it keeps the work bounded.
    total.max(1)
}

fn insert_type_bindings(
    scope: &mut Scope,
    name: &str,
    declared_type: &TypeName,
    structs: &[StructDefinition],
    stack: &mut Vec<String>,
) {
    if let Some((base, length)) = declared_type.array_parts() {
        scope.insert(
            name.to_string(),
            ArkType::Array(Box::new(base.ark_type()), length),
        );
        if exceeds_stack(declared_type, structs, 0) {
            return;
        }
        for index in 0..length {
            insert_type_bindings(scope, &format!("{name}[{index}]"), base, structs, stack);
        }
        return;
    }
    let type_name = declared_type.name().unwrap_or_default();
    if let Some(fields) = models::builtin_struct_fields(type_name) {
        scope.insert(name.to_string(), ArkType::Struct(type_name.to_string()));
        for (field_name, field_type) in fields {
            insert_type_bindings(
                scope,
                &format!("{name}.{field_name}"),
                &TypeName::parse(field_type),
                structs,
                stack,
            );
        }
        return;
    }
    if let Some(definition) = structs
        .iter()
        .find(|definition| definition.name == type_name)
    {
        scope.insert(name.to_string(), ArkType::Struct(type_name.to_string()));
        if stack.iter().any(|name| name == type_name) || exceeds_stack(declared_type, structs, 0) {
            return;
        }
        stack.push(type_name.to_string());
        for field in &definition.fields {
            insert_type_bindings(
                scope,
                &format!("{name}.{}", field.name),
                &field.param_type,
                structs,
                stack,
            );
        }
        stack.pop();
        return;
    }
    scope.insert(name.to_string(), declared_type.ark_type());
}

pub(crate) fn bind_local_type(
    scope: &mut Scope,
    name: &str,
    declared_type: Option<&TypeName>,
    inferred: ArkType,
    structs: &[StructDefinition],
) {
    let expanded = match declared_type {
        Some(declared_type) => Some(declared_type.clone()),
        None if matches!(inferred, ArkType::Struct(_) | ArkType::Array(..)) => {
            Some(TypeName::from(&inferred))
        }
        None => None,
    };
    match expanded {
        Some(declared_type) => {
            insert_type_bindings(scope, name, &declared_type, structs, &mut Vec::new())
        }
        None => {
            scope.insert(name.to_string(), inferred);
        }
    }
}

/// Type every expression of the contract's own functions, first resolving
/// call return types and asset-group members, which depend on the types.
pub(crate) fn annotate(contract: &mut Contract) {
    let constructor = build_scope_with_structs(&contract.parameters, &contract.structs);
    let signatures: HashMap<_, _> = contract
        .functions
        .iter()
        .map(|f| {
            let parameters = f.parameters.iter().map(|p| p.param_type.clone()).collect();
            (f.name.clone(), (parameters, f.return_type.clone()))
        })
        .collect();
    for function in contract.functions.iter_mut().filter(|f| !f.is_imported()) {
        let mut scope = constructor.clone();
        scope.extend(build_scope_with_structs(
            &function.parameters,
            &contract.structs,
        ));
        Typing {
            structs: &contract.structs,
            signatures: Some(&signatures),
            result: function.return_type.as_ref(),
        }
        .statements(&mut function.statements, &mut scope);
    }
}

/// Each function's parameter and result types, by name.
type Signatures = HashMap<String, (Vec<TypeName>, Option<TypeName>)>;

struct Typing<'a> {
    structs: &'a [StructDefinition],
    /// Present on the first pass, which also resolves names.
    signatures: Option<&'a Signatures>,
    /// The result type of the function being typed.
    result: Option<&'a TypeName>,
}

impl Typing<'_> {
    fn statements(&self, statements: &mut [LocatedStatement], scope: &mut Scope) {
        for statement in statements {
            match &mut statement.statement {
                Statement::Call(value) | Statement::Require(value) => self.expression(value, scope),
                Statement::Return(Some(value)) => {
                    self.expression(value, scope);
                    if let Some(result) = self.result {
                        self.expect(value, &result.ark_type());
                    }
                }
                Statement::Return(None) => {}
                Statement::Declaration {
                    name,
                    declared_type,
                } => {
                    bind_local_type(
                        scope,
                        name,
                        Some(declared_type),
                        declared_type.ark_type(),
                        self.structs,
                    );
                }
                Statement::LetBinding {
                    name,
                    declared_type,
                    value,
                } => {
                    self.expression(value, scope);
                    if let Some(declared_type) = declared_type {
                        self.expect(value, &declared_type.ark_type());
                    }
                    // A void initializer leaves no stack value to bind, so the binding is Unknown.
                    let ty = match (declared_type.as_ref(), &value.ty) {
                        (Some(declared_type), _) => declared_type.ark_type(),
                        (None, ArkType::Void) => ArkType::Unknown,
                        (None, ty) => ty.clone(),
                    };
                    bind_local_type(scope, name, declared_type.as_ref(), ty, self.structs);
                }
                Statement::VarAssign { target, value } => {
                    if let AssignmentTarget::Access(index)
                    | AssignmentTarget::ArrayIndex { index, .. } = target
                    {
                        self.expression(index, scope);
                    }
                    self.expression(value, scope);
                    let target = match target {
                        AssignmentTarget::Binding(path) => scope.get(&path.key()).cloned(),
                        AssignmentTarget::ArrayIndex { array, .. } => match scope.get(&array.key())
                        {
                            Some(ArkType::Array(element, _)) => Some((**element).clone()),
                            _ => None,
                        },
                        AssignmentTarget::Access(access) => Some(access.ty.clone()),
                    };
                    if let Some(target) = target {
                        self.expect(value, &target);
                    }
                }
                Statement::IfElse {
                    condition,
                    then_body,
                    else_body,
                } => {
                    self.expression(condition, scope);
                    self.statements(then_body, &mut scope.clone());
                    if let Some(else_body) = else_body {
                        self.statements(else_body, &mut scope.clone());
                    }
                }
                Statement::ForIn {
                    index_var,
                    value_var,
                    iterable,
                    body,
                } => {
                    self.expression(iterable, scope);
                    // Expecting its own type gives a literal's later elements the first one's type.
                    self.expect(iterable, &iterable.ty.clone());
                    let mut body_scope = scope.clone();
                    body_scope.insert(index_var.clone(), ArkType::Int);
                    let element = match &iterable.ty {
                        ArkType::Array(element, _) => (**element).clone(),
                        _ => ArkType::Unknown,
                    };
                    bind_local_type(&mut body_scope, value_var, None, element, self.structs);
                    self.statements(body, &mut body_scope);
                }
                Statement::ForCount { count, body } => {
                    self.expression(count, scope);
                    self.statements(body, &mut scope.clone());
                }
                Statement::ForRange {
                    index_var,
                    start,
                    end,
                    body,
                } => {
                    self.expression(start, scope);
                    self.expression(end, scope);
                    let mut body_scope = scope.clone();
                    body_scope.insert(index_var.clone(), ArkType::Int);
                    self.statements(body, &mut body_scope);
                }
            }
        }
    }

    fn expression(&self, expression: &mut Expression, scope: &Scope) {
        for child in models::child_exprs_mut(expression) {
            self.expression(child, scope);
        }
        if let ExprKind::BinaryOp { left, op, right } = &mut expression.kind {
            self.type_compared_literal(left, *op, right);
        }
        if let Some(signatures) = self.signatures {
            if let ExprKind::Call {
                name,
                args,
                return_type,
            } = &mut expression.kind
            {
                let (parameters, result) = signatures.get(name).cloned().unzip();
                *return_type = result.flatten().map(Box::new);
                for (arg, parameter) in args.iter_mut().zip(parameters.unwrap_or_default()) {
                    self.expect(arg, &parameter.ark_type());
                }
            }
            resolve_length(expression, scope);
            resolve_group_member(expression, scope);
        }
        self.expect_operands(expression);
        expression.ty = match &expression.kind {
            ExprKind::Call { name, .. }
                if self
                    .signatures
                    .is_some_and(|known| !known.contains_key(name)) =>
            {
                ArkType::Unknown
            }
            // A field of a computed value, or of a path an out-of-range constant index leaves
            // unbound, has no entry in `scope`: bind the value's type under a placeholder name and
            // look the field up there.
            // TODO(ir): scopes key types by binding path, hence the made-up name `$`.
            ExprKind::FieldAccess { value, field }
                if expression
                    .binding_path()
                    .is_none_or(|path| !scope.contains_key(&path.key())) =>
            {
                let mut members = Scope::new();
                bind_local_type(&mut members, "$", None, value.ty.clone(), self.structs);
                let member = expression.with_kind(ExprKind::Name(Path::new("$").field(field)));
                infer_type(&member, &members)
            }
            _ => infer_type(expression, scope),
        };
        if matches!(
            expression.kind,
            ExprKind::StructLiteral { name: Some(_), .. }
        ) {
            self.expect(expression, &expression.ty.clone());
        }
    }

    fn expect_operands(&self, expression: &mut Expression) {
        match &mut expression.kind {
            ExprKind::Builtin { builtin, args } => {
                for (arg, (_, parameter)) in args.iter_mut().zip(builtin.params) {
                    // `T[]` accepts any length; `expect` replaces this 0 with the operand's length.
                    let ty = match parameter.strip_suffix("[]") {
                        Some(element) => ArkType::Array(Box::new(ArkType::parse(element)), 0),
                        None => ArkType::parse(parameter),
                    };
                    self.expect(arg, &ty);
                }
            }
            ExprKind::AssetLookup { asset_id, .. }
            | ExprKind::AssetHas { asset_id, .. }
            | ExprKind::AssetTryLookup { asset_id, .. }
            | ExprKind::GroupLookup { asset_id }
            | ExprKind::GroupHas { asset_id }
            | ExprKind::GroupControlIs { asset_id, .. } => {
                self.expect(asset_id, &ArkType::Struct("AssetId".to_string()))
            }
            _ => {}
        }
    }

    /// Gives an unnamed struct literal or an array literal `ty`, the type it is checked
    /// against, and the literals nested in it their field or element types; an array
    /// literal already typed from its first element keeps that type.
    fn expect(&self, value: &mut Expression, ty: &ArkType) {
        match (&mut value.kind, ty) {
            (ExprKind::ArrayLiteral(elements), ArkType::Array(element, _)) => {
                for value in elements.iter_mut() {
                    self.expect(value, element);
                }
                if !resolved(&value.ty) {
                    value.ty = ArkType::Array(element.clone(), elements.len());
                }
            }
            (ExprKind::StructLiteral { name, fields }, ArkType::Struct(_)) => {
                let own = name.as_ref().map(|name| ArkType::Struct(name.clone()));
                let mut members = Scope::new();
                let struct_type = own.unwrap_or_else(|| ty.clone());
                bind_local_type(&mut members, "$", None, struct_type, self.structs);
                for (field, value) in fields {
                    if let Some(ty) = members.get(&format!("$.{field}")) {
                        self.expect(value, ty);
                    }
                }
                if value.ty == ArkType::Unknown {
                    value.ty = ty.clone();
                }
            }
            _ => {}
        }
    }

    /// An unnamed struct literal or an array literal takes the resolved type of the
    /// value it is tested for equality with, as an initializer takes its declared
    /// type, while an array literal keeps its length; the validator checks the
    /// literal against that type. Two literals keep their own types, as typing one
    /// from the other would depend on operand order.
    fn type_compared_literal(
        &self,
        left: &mut Expression,
        op: BinaryOperator,
        right: &mut Expression,
    ) {
        if op.class() != OperatorClass::Equality {
            return;
        }
        let literal = |e: &Expression| {
            matches!(
                e.kind,
                ExprKind::ArrayLiteral(_) | ExprKind::StructLiteral { .. }
            )
        };
        let typed_by = |value: &Expression, peer: &Expression| match (&value.kind, &peer.ty) {
            _ if literal(peer) || !resolved(&peer.ty) => None,
            (ExprKind::ArrayLiteral(elements), ArkType::Array(element, _)) => {
                Some(ArkType::Array(element.clone(), elements.len()))
            }
            (ExprKind::StructLiteral { name: None, .. }, ArkType::Struct(_)) => {
                Some(peer.ty.clone())
            }
            _ => None,
        };
        if let Some(ty) = typed_by(left, right) {
            left.ty = ty.clone();
            self.expect(left, &ty);
        } else if let Some(ty) = typed_by(right, left) {
            right.ty = ty.clone();
            self.expect(right, &ty);
        }
    }
}

/// A member of an `AssetGroup` value is the group opcode that computes it;
/// every other value keeps its own fields.
fn resolve_group_member(expression: &mut Expression, scope: &Scope) {
    let resolved = match &expression.kind {
        // `g.delta`, `s.group.delta`
        ExprKind::Name(path) => path.split_last().and_then(|(base, property)| {
            Some(ExprKind::GroupProperty {
                group: Box::new(group_binding(base, expression, scope)?),
                property: GroupProperty::from_name(property)?,
            })
        }),
        // `g.inputs[j]`
        ExprKind::ArrayIndex { array, index } => array.split_last().and_then(|(base, source)| {
            Some(ExprKind::GroupIOAccess {
                group: Box::new(group_binding(base, expression, scope)?),
                io_index: index.clone(),
                source: group_io_source(source)?,
                property: None,
            })
        }),
        // `gs[i].inputs[j]`
        ExprKind::IndexAccess { value, index } => match &value.as_ref().kind {
            ExprKind::FieldAccess {
                value: group,
                field,
            } if group.ty == ArkType::AssetGroup => {
                group_io_source(field).map(|source| ExprKind::GroupIOAccess {
                    group: group.clone(),
                    io_index: index.clone(),
                    source,
                    property: None,
                })
            }
            _ => None,
        },
        // `g.inputs[j].amount`, `gs[i].delta`
        ExprKind::FieldAccess { value, field } => match &value.as_ref().kind {
            ExprKind::GroupIOAccess {
                group,
                io_index,
                source,
                property: None,
            } if GroupIoProperty::from_name(field).is_some() => Some(ExprKind::GroupIOAccess {
                group: group.clone(),
                io_index: io_index.clone(),
                source: source.clone(),
                property: GroupIoProperty::from_name(field),
            }),
            _ if value.ty == ArkType::AssetGroup => {
                GroupProperty::from_name(field).map(|property| ExprKind::GroupProperty {
                    group: value.clone(),
                    property,
                })
            }
            _ => None,
        },
        _ => None,
    };
    if let Some(resolved) = resolved {
        expression.kind = resolved;
    }
}

/// `.length` of a bytes-like value is `size(value)`, and of a group's `inputs` or
/// `outputs` its `numInputs` or `numOutputs`; an array's stays its static length.
fn resolve_length(expression: &mut Expression, scope: &Scope) {
    let value = match &expression.kind {
        ExprKind::Name(path) => match path.split_last() {
            Some((base, "length")) => {
                let mut value = expression.with_kind(ExprKind::Name(base));
                value.ty = infer_type(&value, scope);
                value
            }
            _ => return,
        },
        ExprKind::FieldAccess { value, field } if field == "length" => (**value).clone(),
        _ => return,
    };
    let count = |source: &str| match source {
        "inputs" => Some(GroupProperty::NumInputs),
        "outputs" => Some(GroupProperty::NumOutputs),
        _ => None,
    };
    let resolved = match value.kind {
        _ if value.ty.is_bytes_like() => Some(ExprKind::Builtin {
            builtin: builtins::find("size").expect("size is a builtin"),
            args: vec![value],
        }),
        // `g.inputs.length`
        ExprKind::Name(path) => path.split_last().and_then(|(base, source)| {
            Some(ExprKind::GroupProperty {
                group: Box::new(group_binding(base, expression, scope)?),
                property: count(source)?,
            })
        }),
        // `tx.assetGroups[k].inputs.length`
        ExprKind::FieldAccess {
            value: group,
            field,
        } if group.ty == ArkType::AssetGroup => {
            count(&field).map(|property| ExprKind::GroupProperty { group, property })
        }
        _ => None,
    };
    if let Some(resolved) = resolved {
        expression.kind = resolved;
    }
}

/// The binding named by `path`, when it is an `AssetGroup`; it takes the span
/// of the access `at`, which has none narrower for the binding alone.
fn group_binding(path: Path, at: &Expression, scope: &Scope) -> Option<Expression> {
    let mut binding = at.with_kind(ExprKind::Name(path));
    binding.ty = infer_type(&binding, scope);
    (binding.ty == ArkType::AssetGroup).then_some(binding)
}

pub(crate) fn group_io_source(name: &str) -> Option<GroupIOSource> {
    match name {
        "inputs" => Some(GroupIOSource::Inputs),
        "outputs" => Some(GroupIOSource::Outputs),
        _ => None,
    }
}

pub(crate) fn digest_accepts(hash_fn: &HashFn, t: &ArkType) -> bool {
    *t == ArkType::Bytes || *t == ArkType::parse(hash_fn.digest_type())
}

/// The type of `expr` from `scope` and the types already stored on its children.
fn infer_type(expr: &Expression, scope: &Scope) -> ArkType {
    match &expr.kind {
        ExprKind::Call { return_type, .. } => return_type
            .as_deref()
            .map_or(ArkType::Void, TypeName::ark_type),
        ExprKind::Literal(value) if matches!(value.as_str(), "true" | "false") => ArkType::Bool,
        ExprKind::Literal(value) if value.starts_with("0x") => {
            bytes_of_width(static_byte_width(expr))
        }
        ExprKind::Literal(_) => ArkType::Int,
        ExprKind::ArrayLiteral(elements) => ArkType::Array(
            Box::new(
                elements
                    .first()
                    .map(|element| element.ty.clone())
                    .unwrap_or(ArkType::Unknown),
            ),
            elements.len(),
        ),
        // An unnamed literal keeps the type it is checked against.
        ExprKind::StructLiteral { name, .. } => name
            .as_ref()
            .map_or_else(|| expr.ty.clone(), |name| ArkType::Struct(name.clone())),
        ExprKind::FieldAccess { .. } => expr
            .binding_path()
            .map(|path| infer_type(&expr.with_kind(ExprKind::Name(path)), scope))
            .unwrap_or(ArkType::Unknown),
        ExprKind::IndexAccess { value, .. } => match &value.ty {
            ArkType::Array(element, _) => (**element).clone(),
            _ => ArkType::Unknown,
        },
        ExprKind::ArrayIndex { array, .. } => match scope.get(&array.key()) {
            Some(ArkType::Array(element, _)) => (**element).clone(),
            _ => ArkType::Unknown,
        },
        ExprKind::Name(path) => scope
            .get(&path.key())
            .cloned()
            .or_else(|| {
                let (array, field) = path.split_last()?;
                (field == "length" && matches!(scope.get(&array.key())?, ArkType::Array(..)))
                    .then_some(ArkType::Int)
            })
            .unwrap_or(ArkType::Unknown),

        ExprKind::This(property) => ArkType::parse(property.value_type()),
        // Extraction keeps the extracted value's type on the node.
        ExprKind::Extracted(_) => expr.ty.clone(),
        ExprKind::TxIntrospection { property } => ArkType::parse(property.value_type()),
        ExprKind::InputIntrospection { property, .. } => ArkType::parse(property.value_type()),
        ExprKind::OutputIntrospection { property, .. } => ArkType::parse(property.value_type()),

        ExprKind::AssetLookup { .. } => ArkType::Int,
        ExprKind::AssetHas { .. } => ArkType::Bool,
        ExprKind::AssetCount { .. } => ArkType::Int,
        ExprKind::AssetTryLookup { .. } => ArkType::Struct("AssetLookup".to_string()),
        ExprKind::AssetAt { property, .. } => {
            ArkType::parse(property.map_or("AssetEntry", |p| p.value_type()))
        }

        ExprKind::GroupLookup { .. } | ExprKind::AssetGroupAt { .. } => ArkType::AssetGroup,
        ExprKind::GroupHas { .. } => ArkType::Bool,
        ExprKind::GroupControlIs { .. } => ArkType::Bool,
        ExprKind::AssetGroupsLength => ArkType::Int,
        ExprKind::GroupProperty { property, .. } => ArkType::parse(property.value_type()),
        ExprKind::GroupIOAccess {
            source, property, ..
        } => ArkType::parse(property.map_or(source.record_type(), |p| p.value_type())),

        ExprKind::Builtin { builtin, .. } => ArkType::parse(builtin.result),

        ExprKind::Unary {
            op: UnaryOperator::Invert,
            ..
        } => bytes_of_width(static_byte_width(expr)),
        ExprKind::Unary { op, .. } => ArkType::parse(op.operand_type()),
        ExprKind::Tunnel { .. } => ArkType::Bool,

        // Contract instantiation includes the Taproot witness version.
        ExprKind::ContractInstance { .. } => ArkType::Struct("ScriptPubKey".to_string()),

        ExprKind::Cast { target, .. } => ArkType::parse(target),

        ExprKind::PacketInspect { presence_only, .. }
        | ExprKind::InputPacketInspect { presence_only, .. } => {
            if *presence_only {
                ArkType::Bool
            } else {
                ArkType::Bytes
            }
        }
        ExprKind::IntentInspect { presence_only, .. } => {
            if *presence_only {
                ArkType::Bool
            } else {
                ArkType::Bytes
            }
        }

        ExprKind::BinaryOp { left, op, right } => {
            match op.class() {
                // Bytes-like `+` is concatenation.
                OperatorClass::Arithmetic
                    if *op == BinaryOperator::Add
                        && (left.ty.is_bytes_like() || right.ty.is_bytes_like()) =>
                {
                    ArkType::Bytes
                }
                OperatorClass::Arithmetic | OperatorClass::Shift => ArkType::Int,
                OperatorClass::Bytewise => bytes_of_width(static_byte_width(expr)),
                OperatorClass::Ordering | OperatorClass::Equality | OperatorClass::Logical => {
                    ArkType::Bool
                }
            }
        }
    }
}

pub(crate) fn static_byte_width(expr: &Expression) -> Option<usize> {
    match &expr.kind {
        ExprKind::Literal(value) if value.starts_with("0x") => Some((value.len() - 2) / 2),
        // Bytewise operands share one length, so either side's known width is the result's.
        ExprKind::BinaryOp { left, op, right } if op.class() == OperatorClass::Bytewise => {
            static_byte_width(left).or_else(|| static_byte_width(right))
        }
        ExprKind::Unary {
            op: UnaryOperator::Invert,
            value,
        } => static_byte_width(value),
        _ => match expr.ty {
            ArkType::Bytes20 => Some(20),
            ArkType::Bytes32 => Some(32),
            _ => None,
        },
    }
}

pub(crate) fn bytes_of_width(width: Option<usize>) -> ArkType {
    match width {
        Some(20) => ArkType::Bytes20,
        Some(32) => ArkType::Bytes32,
        _ => ArkType::Bytes,
    }
}

/// Whether the type is known down to its array elements.
pub(crate) fn resolved(ty: &ArkType) -> bool {
    match ty {
        ArkType::Array(element, _) => resolved(element),
        ty => *ty != ArkType::Unknown,
    }
}

impl TypeName {
    pub fn ark_type(&self) -> ArkType {
        match self {
            TypeName::Named(name) => ArkType::named(name),
            TypeName::Array(element, ArraySize::Fixed(length)) => {
                ArkType::Array(Box::new(element.ark_type()), *length)
            }
            TypeName::Array(_, ArraySize::Const(_)) => ArkType::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    #[test]
    fn only_asset_groups_have_group_members() {
        let mut contract = parser::parse(
            "struct S { int delta; }
            contract V(AssetGroup g, int x, S s, bytes b) {
                function spend() { let p = g.delta; let q = x.delta; let r = s.delta; let t = (b + b).delta; }
            }",
        )
        .expect("parses");
        annotate(&mut contract);
        let members: Vec<_> = contract.functions[0]
            .statements
            .iter()
            .map(|statement| match &statement.statement {
                Statement::LetBinding { value, .. } => {
                    matches!(value.kind, ExprKind::GroupProperty { .. })
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(members, [true, false, false, false]);
    }
}
