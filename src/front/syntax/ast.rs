//! The abstract syntax tree of an Arkade Language contract, as the parser builds it.
//! Constant folding and `legacy_ast::annotate` rewrite it in place before compilation.
use std::fmt;
use std::ops::Deref;
use std::vec;

pub use super::declarations::*;
use crate::diagnostics::Span;
use crate::language::builtins::Builtin;
use crate::language::operators::{BinaryOperator, UnaryOperator};
use crate::language::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};
use crate::language::types::ArkType;
use crate::vm::Opcode;

/// A binding and the struct fields and constant array elements read through it,
/// as in `s.inner.x` or `ps[0].x`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Path {
    pub root: String,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Segment {
    Field(String),
    Index(usize),
}

impl Path {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            segments: Vec::new(),
        }
    }

    /// The path a dotted name spells, field by field.
    pub fn from_key(key: &str) -> Self {
        let mut parts = key.split('.');
        Self {
            root: parts.next().unwrap_or_default().to_string(),
            segments: parts
                .map(|field| Segment::Field(field.to_string()))
                .collect(),
        }
    }

    /// The scope key and source spelling, such as `ps[0].x`.
    pub fn key(&self) -> String {
        let mut key = self.root.clone();
        for segment in &self.segments {
            match segment {
                Segment::Field(field) => {
                    key.push('.');
                    key.push_str(field);
                }
                Segment::Index(index) => key.push_str(&format!("[{index}]")),
            }
        }
        key
    }

    pub fn field(mut self, field: impl Into<String>) -> Self {
        self.segments.push(Segment::Field(field.into()));
        self
    }

    pub fn index(mut self, index: usize) -> Self {
        self.segments.push(Segment::Index(index));
        self
    }

    /// The path without its last field, and that field.
    pub fn split_last(&self) -> Option<(Path, &str)> {
        let (Segment::Field(last), segments) = self.segments.split_last()? else {
            return None;
        };
        Some((
            Path {
                root: self.root.clone(),
                segments: segments.to_vec(),
            },
            last,
        ))
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

impl From<&str> for Path {
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

/// A path equals a name when it is that bare binding.
impl PartialEq<str> for Path {
    fn eq(&self, name: &str) -> bool {
        self.segments.is_empty() && self.root == name
    }
}

/// Contract AST
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Contract {
    /// Contract or library name; empty for a source file containing only structs.
    pub name: String,
    /// Byte range of the name.
    pub span: Span,
    /// Whether this declaration is a library rather than an instantiable contract.
    pub is_library: bool,
    /// Whether this contract is abstract: only extended, never deployed or instantiated.
    pub is_abstract: bool,
    /// Whether this is a `test contract`: it holds tests and compiles only to a test artifact.
    pub is_test: bool,
    /// The contracts its `is` clause extends, in order.
    pub bases: Vec<Base>,
    /// Struct types available to this contract.
    pub structs: Vec<StructDefinition>,
    /// Contract parameters
    pub parameters: Vec<Parameter>,
    /// Contract functions
    pub functions: Vec<Function>,
    /// Tapscript (L1 leaf) declarations, parsed from `function … tapscript { }`.
    pub tapscripts: Vec<NamedTapscript>,
    /// Imported source file paths, from `import "path.ark";` and `import { ... } from "path.ark";`.
    pub imports: Vec<String>,
    /// Compile-time constants declared in the contract body.
    pub constants: Vec<Constant>,
    /// Byte range of the contract or library declaration, without its attributes.
    pub declaration: Span,
    pub attributes: Vec<Attribute>,
}

impl Contract {
    /// Whether `function` compiles to an Arkade Script of its own: always without a modifier, and
    /// as a private function that returns no value once a tapscript tweaks a key to it. A test
    /// never does: it compiles only into a test artifact.
    pub(crate) fn has_own_script(&self, function: &Function) -> bool {
        let tweaks =
            |key: &KeyExpr| matches!(key, KeyExpr::Tweak { func, .. } if *func == function.name);
        if function.is_test {
            return false;
        }
        !function.is_private
            || !function.is_static
                && function.return_type.is_none()
                && self.tapscripts.iter().flat_map(|ts| &ts.items).any(
                    |item| matches!(item, TapItem::Sig { keys, .. } if keys.iter().any(tweaks)),
                )
    }

    /// Each node of this file that has attributes, with the node's declaration span: the
    /// contract, its functions and tapscripts, and their statements.
    pub(crate) fn attributed(&self) -> Vec<(Span, &[Attribute])> {
        fn walk<'a>(statements: &'a [LocatedStatement], out: &mut Vec<(Span, &'a [Attribute])>) {
            for statement in statements {
                out.push((statement.span, &statement.attributes));
                match &statement.statement {
                    Statement::IfElse {
                        then_body,
                        else_body,
                        ..
                    } => {
                        walk(then_body, out);
                        walk(else_body.as_deref().unwrap_or_default(), out);
                    }
                    Statement::ForIn { body, .. }
                    | Statement::ForCount { body, .. }
                    | Statement::ForRange { body, .. } => walk(body, out),
                    _ => {}
                }
            }
        }
        let mut out = vec![(self.declaration, &self.attributes[..])];
        for function in self.functions.iter().filter(|f| !f.is_imported()) {
            out.push((function.declaration, &function.attributes));
            walk(&function.statements, &mut out);
        }
        for tapscript in &self.tapscripts {
            out.push((tapscript.declaration, &tapscript.attributes));
        }
        out.retain(|(_, attributes)| !attributes.is_empty());
        out
    }
}

/// An outer attribute, `@name(arg, ...)`, of the contract, function or statement it precedes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Attribute {
    pub name: String,
    pub name_span: Span,
    pub args: Vec<AttributeArg>,
    pub span: Span,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AttributeArg {
    /// A name, such as a lint id: `outputs-shared-across-inputs`.
    Name(String, Span),
    /// A string literal, such as a reason.
    Text(String, Span),
}

/// A compile-time constant, folded into every use site before validation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Constant {
    pub name: String,
    pub const_type: TypeName,
    pub value: Expression,
    pub span: Span,
}

/// An abstract contract a contract extends: `Base`, or `Base(args)` binding its parameters.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Base {
    pub name: String,
    /// Byte range of the name.
    pub span: Span,
    pub args: Option<Vec<Expression>>,
}

/// Function AST
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Function {
    /// Function name
    pub name: String,
    /// Function arguments
    pub parameters: Vec<Parameter>,
    /// Byte range of the function name.
    pub span: Span,
    /// Byte range of the whole declaration, through its closing brace.
    pub declaration: Span,
    /// Function body statements.
    pub statements: Vec<LocatedStatement>,
    /// Whether this is a callable helper, which is spent only through tapscripts that tweak a key
    /// to it.
    pub is_private: bool,
    /// Whether this helper cannot see constructor state.
    pub is_static: bool,
    /// Whether this helper can be called from a directly importing file.
    pub is_exported: bool,
    /// Whether this is a `test function`, which compiles only into a test artifact.
    pub is_test: bool,
    /// Explicit result type; None means the function returns no value.
    pub return_type: Option<TypeName>,
    pub attributes: Vec<Attribute>,
    /// Whether it has a body; an abstract contract declares a function without one.
    pub has_body: bool,
    /// Whether this body replaces one it inherits.
    pub is_override: bool,
    /// The bases `override(A, B)` names; empty for a bare `override`.
    pub override_list: Vec<Base>,
    /// Whether a contract extending this one may replace this body.
    pub is_virtual: bool,
    /// The file that wrote it, when the contract inherits it from an abstract contract there.
    // TODO(ir): only `instance::inherit`'s copies set it, so it and the code locating and
    // source-mapping by it go once emission reads the HIR.
    pub(crate) origin: Option<String>,
}

impl Function {
    // An imported helper is named `file.name` and was already checked in its defining file.
    pub(crate) fn is_imported(&self) -> bool {
        self.name.contains('.')
    }
}

/// A statement with the byte range of its source text.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LocatedStatement {
    pub span: Span,
    /// Byte ranges of the names the statement binds, in binding order, or of the identifiers
    /// in its assignment target's path.
    pub names: Vec<Span>,
    /// Byte ranges of an `if`'s then and else blocks.
    pub branches: Vec<Span>,
    /// A `require`'s message.
    pub message: Option<String>,
    pub statement: Statement,
    pub attributes: Vec<Attribute>,
}

/// A statement in a function body.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Statement {
    /// A void private function call.
    Call(Expression),
    /// Return from a private function.
    Return(Option<Expression>),
    /// require(expr, "message"); aborts unless the bool `expr` holds.
    Require(Expression),
    /// type name; — no value or stack slot until assignment.
    Declaration {
        name: String,
        declared_type: TypeName,
    },
    /// let name = expr; or type name = expr;
    LetBinding {
        name: String,
        declared_type: Option<TypeName>,
        value: Expression,
    },
    /// name = expr; or name[index] = expr; (variable reassignment)
    VarAssign {
        target: AssignmentTarget,
        value: Expression,
    },
    /// if (condition) { then_body } else { else_body }
    IfElse {
        condition: Expression,
        then_body: Vec<LocatedStatement>,
        else_body: Option<Vec<LocatedStatement>>,
    },
    /// for (index_var, value_var) in iterable { body }
    ForIn {
        index_var: String,
        value_var: String,
        iterable: Expression,
        body: Vec<LocatedStatement>,
    },
    /// for (count) { body }
    ForCount {
        count: Expression,
        body: Vec<LocatedStatement>,
    },
    /// for (index_var) in start..end { body }; `end` is exclusive.
    ForRange {
        index_var: String,
        start: Box<Expression>,
        end: Box<Expression>,
        body: Vec<LocatedStatement>,
    },
}

/// A binding or array element on the left-hand side of an assignment.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AssignmentTarget {
    Access(Box<Expression>),
    Binding(Path),
    ArrayIndex { array: Path, index: Box<Expression> },
}

impl Statement {
    /// The expressions the statement itself evaluates, in source order, not those of nested
    /// statements.
    pub(crate) fn expressions(&self) -> Vec<&Expression> {
        match self {
            Statement::Call(expression)
            | Statement::Return(Some(expression))
            | Statement::Require(expression) => vec![expression],
            Statement::LetBinding { value, .. } => vec![value],
            Statement::VarAssign {
                target: AssignmentTarget::ArrayIndex { index, .. } | AssignmentTarget::Access(index),
                value,
            } => vec![index, value],
            Statement::VarAssign { value, .. } => vec![value],
            Statement::IfElse { condition, .. } => vec![condition],
            Statement::ForIn { iterable, .. } => vec![iterable],
            Statement::ForCount { count, .. } => vec![count],
            Statement::ForRange { start, end, .. } => vec![&**start, &**end],
            Statement::Return(None) | Statement::Declaration { .. } => vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OperandDomainError {
    pub(crate) builtin: &'static str,
    pub(crate) operand: &'static str,
    pub(crate) ranges: &'static [(i128, i128)],
    pub(crate) value: String,
}

impl fmt::Display for OperandDomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} must be ", self.builtin, self.operand)?;
        for (index, range) in self.ranges.iter().enumerate() {
            if index > 0 {
                f.write_str(" or ")?;
            }
            match *range {
                (low, i128::MAX) => write!(f, "at least {low}")?,
                (low, high) if low == high => write!(f, "{low}")?,
                (low, high) => write!(f, "{low} to {high}")?,
            }
        }
        write!(f, ", got {}", self.value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoopRangeError {
    NotConstant,
    Reversed { start: usize, end: usize },
}

impl fmt::Display for LoopRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoopRangeError::NotConstant => {
                f.write_str("loop range bounds must be non-negative integer compile-time constants")
            }
            LoopRangeError::Reversed { start, end } => {
                write!(f, "loop range start {start} exceeds its end {end}")
            }
        }
    }
}

/// Why a type has no stack layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LayoutError {
    UnknownType { declared_type: TypeName },
    RecursiveStruct { declared_type: TypeName },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LayoutError::UnknownType { declared_type } => {
                write!(f, "unknown type '{declared_type}'")
            }
            LayoutError::RecursiveStruct { declared_type } => {
                write!(f, "recursive struct layout: {declared_type}")
            }
        }
    }
}

/// Hash function used in a tapscript condition prefix (`hashFn(x) == h`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum HashFn {
    Sha256,
    Hash160,
    Hash256,
    Ripemd160,
}

impl HashFn {
    /// The opcode this hash function emits.
    pub fn opcode(&self) -> Opcode {
        match self {
            HashFn::Sha256 => Opcode::Sha256,
            HashFn::Hash160 => Opcode::Hash160,
            HashFn::Hash256 => Opcode::Hash256,
            HashFn::Ripemd160 => Opcode::Ripemd160,
        }
    }

    /// Source name of the hash function, e.g. `hash160`.
    pub fn name(&self) -> &'static str {
        match self {
            HashFn::Sha256 => "sha256",
            HashFn::Hash160 => "hash160",
            HashFn::Hash256 => "hash256",
            HashFn::Ripemd160 => "ripemd160",
        }
    }

    /// Type name of the digest this hash function produces.
    pub fn digest_type(&self) -> &'static str {
        match self {
            HashFn::Sha256 | HashFn::Hash256 => "bytes32",
            HashFn::Hash160 | HashFn::Ripemd160 => "bytes20",
        }
    }

    /// Parse a hash function name; returns None for unknown names.
    pub fn parse(name: &str) -> Option<HashFn> {
        match name {
            "sha256" => Some(HashFn::Sha256),
            "hash160" => Some(HashFn::Hash160),
            "hash256" => Some(HashFn::Hash256),
            "ripemd160" => Some(HashFn::Ripemd160),
            _ => None,
        }
    }
}

/// A key operand in a tapscript `checkSig`/`checkMultisig`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum KeyExpr {
    /// A pubkey binding: the reserved `operatorKey` role or any pubkey in scope.
    Ident(Path),
    /// A key from a `pubkey` constant or a literal base argument, as `0x`-prefixed hex; a leaf
    /// takes only a 32-byte x-only one.
    Literal(String),
    /// `tweak(base, func)`: `base` tweaked by `func`'s Arkade Script hash.
    /// `base` is `operatorKey` or a constructor pubkey (a second enclave).
    Tweak { base: String, func: String },
}

/// Names the operator supplies; a contract cannot declare them.
pub(crate) const OPERATOR: &str = "operatorKey";
pub(crate) const OPERATOR_EXIT_DELAY: &str = "operatorExitDelay";
/// The operator key's name before 0.3.0, reserved so a leaf that still writes it is told to
/// write [`OPERATOR`].
pub(crate) const RENAMED_OPERATOR: &str = "operator";
pub(crate) const RESERVED_NAMES: [&str; 3] = [OPERATOR, OPERATOR_EXIT_DELAY, RENAMED_OPERATOR];
/// Artifact placeholders the SDK fills; reserved as source identifiers.
pub(crate) const RESERVED_PLACEHOLDERS: [&str; 2] = ["OPERATOR_KEY", "OPERATOR_EXIT_DELAY"];

impl KeyExpr {
    /// The operator key, bare or tweaked: the operator supplies its signature.
    pub fn is_operator(&self) -> bool {
        match self {
            KeyExpr::Ident(id) => id == OPERATOR,
            KeyExpr::Tweak { base, .. } => base == OPERATOR,
            KeyExpr::Literal(_) => false,
        }
    }
}

/// One ordered component of a tapscript leaf body. Source order must follow the
/// operator's closure template, `condition? · timelock? · multisig`, which the compiler enforces.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TapItem {
    /// `hashFn(preimage) == hash` → condition prefix.
    Hash {
        hash_fn: HashFn,
        preimage: Path,
        hash: TapOperand,
    },
    /// `older(n)` → CSV (relative timelock, exit class). `value` is a literal,
    /// constant, parameter, or `operatorExitDelay`; without a unit it is the raw
    /// BIP68 sequence.
    Older {
        value: TapOperand,
        unit: Option<TimeUnit>,
    },
    /// `after(n)` → CLTV (absolute timelock, forfeit class). Without a unit
    /// `value` is the raw nLockTime.
    After {
        value: TapOperand,
        unit: Option<TimeUnit>,
    },
    /// `checkSig`/`checkMultisig` → N-of-N multisig suffix.
    Sig { keys: Vec<KeyExpr>, sigs: Vec<Path> },
}

/// A hash value or timelock operand: a literal, with constants already folded in, or the
/// binding it reads.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum TapOperand {
    Literal(String),
    Name(Path),
}

impl TapOperand {
    pub fn path(&self) -> Option<&Path> {
        match self {
            TapOperand::Name(path) => Some(path),
            TapOperand::Literal(_) => None,
        }
    }
}

impl fmt::Display for TapOperand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TapOperand::Literal(text) => f.write_str(text),
            TapOperand::Name(path) => path.fmt(f),
        }
    }
}

/// The unit of a `blocks(n)` or `seconds(n)` timelock operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeUnit {
    Blocks,
    Seconds,
}

/// A tapscript `require` as written: its check, its message, and the check's byte range.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TapRequire {
    pub check: TapCheck,
    pub message: Option<String>,
    pub span: Span,
}

/// The check a tapscript `require` states, before constants and bindings are resolved.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TapCheck {
    /// `hashFn(preimage) == hash`, the hash a byte literal or a binding.
    Hash {
        hash_fn: HashFn,
        preimage: Expression,
        hash: Expression,
    },
    /// `older(value)` when `relative`, else `after(value)`, the value optionally wrapped in
    /// `blocks(...)` or `seconds(...)`.
    Timelock {
        relative: bool,
        value: Expression,
        unit: Option<TimeUnit>,
    },
    /// `checkSig(sig, key)` or `checkMultisig([keys], [sigs])`.
    Sig {
        keys: Vec<TapKey>,
        sigs: Vec<Expression>,
    },
}

/// A key in a tapscript signature check, as written.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TapKey {
    Binding(Expression),
    /// `tweak(base, func)`, with the spans of `base` and `func`.
    Tweak {
        base: String,
        func: String,
        names: Vec<Span>,
    },
}

/// A `tapscript`-modified function declaration: an L1 tapleaf source member.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NamedTapscript {
    /// Declared name (decides function-binding by exact match).
    pub name: String,
    pub span: Span,
    /// Byte range of the whole declaration through its closing brace, without its attributes.
    pub declaration: Span,
    pub attributes: Vec<Attribute>,
    /// Declared witness inputs (signatures, preimages, …), in source order.
    pub inputs: Vec<Parameter>,
    pub requires: Vec<TapRequire>,
    /// Ordered closure components, built from `requires` once constants are known.
    pub items: Vec<TapItem>,
    /// Whether it has a body; an abstract contract declares a tapscript without one.
    pub has_body: bool,
    /// Whether this body replaces one it inherits.
    pub is_override: bool,
    /// The bases `override(A, B)` names; empty for a bare `override`.
    pub override_list: Vec<Base>,
    /// Whether a contract extending this one may replace this body.
    pub is_virtual: bool,
    /// The file that wrote it, when the contract inherits it from an abstract contract there.
    // TODO(ir): only `instance::inherit`'s copies set it, so it and the code locating and
    // source-mapping by it go once emission reads the HIR.
    pub(crate) origin: Option<String>,
}

/// Source of an asset lookup (input or output)
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum AssetLookupSource {
    /// tx.inputs[i]
    Input,
    /// tx.outputs[o]
    Output,
}

/// Source for per-group input/output access
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum GroupIOSource {
    /// inputs (source=0)
    Inputs,
    /// outputs (source=1)
    Outputs,
}

impl GroupIOSource {
    /// The native struct of a record read without a property.
    pub fn record_type(&self) -> &'static str {
        match self {
            GroupIOSource::Inputs => "AssetGroupInput",
            GroupIOSource::Outputs => "AssetGroupOutput",
        }
    }
}

/// The byte ranges of the identifiers a node spells. Most nodes spell none, so the list is behind
/// one pointer to keep `Expression`, which the parser recurses on and emission clones, small.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::box_collection,
    reason = "a boxed slice is two words, this is one"
)]
pub(crate) struct Names(Option<Box<Vec<Span>>>);

impl Deref for Names {
    type Target = [Span];

    fn deref(&self) -> &[Span] {
        self.0.as_ref().map_or(&[], |names| names)
    }
}

impl From<Vec<Span>> for Names {
    fn from(names: Vec<Span>) -> Self {
        Self((!names.is_empty()).then(|| Box::new(names)))
    }
}

impl FromIterator<Span> for Names {
    fn from_iter<I: IntoIterator<Item = Span>>(spans: I) -> Self {
        Vec::from_iter(spans).into()
    }
}

impl IntoIterator for Names {
    type Item = Span;
    type IntoIter = vec::IntoIter<Span>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.map_or_else(Vec::new, |names| *names).into_iter()
    }
}

/// An expression with the byte range of the source text it came from.
/// Nodes the compiler builds in place of another keep that node's span.
#[derive(Debug, Clone)]
pub struct Expression {
    pub kind: ExprKind,
    pub span: Span,
    /// Byte ranges of the identifiers the node spells itself, in order: a name's root and
    /// fields, a callee and its owner, an instantiated contract or a struct literal's type.
    /// Empty for nodes the compiler builds.
    pub(crate) name_spans: Names,
    /// Set by `legacy_ast::annotate`; `Unknown` until then.
    pub(crate) ty: ArkType,
}

impl Expression {
    pub fn new(kind: ExprKind, span: Span) -> Self {
        Self {
            kind,
            span,
            name_spans: Names::default(),
            ty: ArkType::Unknown,
        }
    }

    pub(crate) fn named(mut self, names: Vec<Span>) -> Self {
        self.name_spans = names.into();
        self
    }

    pub(crate) fn with_kind(&self, kind: ExprKind) -> Self {
        Self::new(kind, self.span)
    }

    /// The type analysis gave this expression; `Unknown` before analysis.
    pub fn ty(&self) -> &ArkType {
        &self.ty
    }
}

#[cfg(test)]
impl From<ExprKind> for Expression {
    fn from(kind: ExprKind) -> Self {
        Self::new(kind, Span { start: 0, end: 0 })
    }
}

/// Expression AST
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ExprKind {
    /// A private function call; the declared result type is resolved before validation.
    Call {
        name: String,
        args: Vec<Expression>,
        return_type: Option<Box<TypeName>>,
    },
    /// A builtin function call; its arguments are in parameter order.
    Builtin {
        builtin: &'static Builtin,
        args: Vec<Expression>,
    },
    /// A binding, or a field of one: `x`, `s.field`, `s.inner.x`.
    Name(Path),
    /// Decimal integer, boolean, or 0x-prefixed byte data (including empty 0x).
    Literal(String),
    /// A value the Arkade Script generator takes out of an expression to emit itself.
    #[doc(hidden)]
    Extracted(usize),
    /// `tx.proof.field(path)` or `tx.proof.has(path)`, at a hex-encoded UTF-8 proof message path;
    /// presence-only queries return bool.
    IntentInspect {
        path: Box<Expression>,
        presence_only: bool,
    },
    /// Continue the current input at an output; policy order is script, value, assets.
    Tunnel {
        output_index: Box<Expression>,
        policy: Box<[Expression; 3]>,
        exceptions: Vec<Expression>,
    },
    /// Array literal; only valid as the initializer of an array declaration.
    ArrayLiteral(Vec<Expression>),
    /// Struct literal: `Point { x: 1, y: 2 }` names its type; `{ x: 1, y: 2 }` takes the
    /// type its position expects.
    StructLiteral {
        name: Option<String>,
        fields: Vec<(String, Expression)>,
    },
    /// A field of a statically laid-out value.
    FieldAccess {
        value: Box<Expression>,
        field: String,
    },
    /// An element of a nested or computed array.
    IndexAccess {
        value: Box<Expression>,
        index: Box<Expression>,
    },
    /// Array element selected by an integer expression.
    ArrayIndex { array: Path, index: Box<Expression> },
    /// `this.activeInputIndex`, `this.expiry`
    This(ThisProperty),
    /// Asset lookup: tx.inputs[i].assets.lookup(id) or
    /// tx.outputs[o].assets.lookup(id) with an `AssetId` id. Asserts the asset is present
    /// (consumes the opcode success flag with OP_VERIFY) and leaves its amount.
    AssetLookup {
        source: AssetLookupSource,
        index: Box<Expression>,
        asset_id: Box<Expression>,
    },
    /// Asset presence predicate: tx.inputs[i].assets.has(id) or
    /// tx.outputs[o].assets.has(id). Boolean — true when the asset is
    /// present, false when absent (keeps the opcode success flag, drops amount).
    AssetHas {
        source: AssetLookupSource,
        index: Box<Expression>,
        asset_id: Box<Expression>,
    },
    /// Non-aborting asset lookup: tx.inputs[i].assets.tryLookup(id) or
    /// tx.outputs[o].assets.tryLookup(id). An `AssetLookup` holding the
    /// amount and the opcode success flag.
    AssetTryLookup {
        source: AssetLookupSource,
        index: Box<Expression>,
        asset_id: Box<Expression>,
    },
    /// Asset count: tx.inputs[i].assets.length or tx.outputs[o].assets.length
    AssetCount {
        source: AssetLookupSource,
        index: Box<Expression>,
    },
    /// Indexed asset access: tx.inputs[i].assets[t].assetId or tx.outputs[o].assets[t].amount;
    /// without a property, the whole `AssetEntry`.
    AssetAt {
        source: AssetLookupSource,
        io_index: Box<Expression>,
        asset_index: Box<Expression>,
        property: Option<AssetProperty>,
    },
    /// Transaction introspection: tx.version, tx.locktime, tx.numInputs, tx.numOutputs, tx.weight
    TxIntrospection { property: TxProperty },
    /// Input introspection: tx.inputs[i].value, script, sequence, outpoint;
    /// tx.input.current.* indexes it with this.activeInputIndex
    InputIntrospection {
        index: Box<Expression>,
        property: InputProperty,
    },
    /// Output introspection: tx.outputs[o].value, script
    OutputIntrospection {
        index: Box<Expression>,
        property: OutputProperty,
    },
    /// Binary operation (e.g., a + b, x >= y)
    BinaryOp {
        left: Box<Expression>,
        op: BinaryOperator,
        right: Box<Expression>,
    },
    /// Asset group lookup: tx.assetGroups.lookup(id) → the `AssetGroup` with
    /// that Asset ID. Asserts existence (consumes the success flag with OP_VERIFY).
    GroupLookup { asset_id: Box<Expression> },
    /// Asset group presence predicate: tx.assetGroups.has(id). Boolean —
    /// true when a group with that Asset ID exists, false otherwise.
    GroupHas { asset_id: Box<Expression> },
    /// The `AssetGroup` at packet position k: tx.assetGroups[k].
    AssetGroupAt { index: Box<Expression> },
    /// Asset group property: group.sumInputs, group.delta, etc.
    GroupProperty {
        group: Box<Expression>,
        property: GroupProperty,
    },
    /// `group.controlIs(id)`: whether the group's control Asset ID equals `id`; false when
    /// the group has no control asset. Presence alone is `GroupProperty::HasControl`.
    GroupControlIs {
        group: Box<Expression>,
        asset_id: Box<Expression>,
    },
    /// Asset groups length: tx.assetGroups.length → csn
    AssetGroupsLength,
    /// Per-group input/output access: group.inputs[j] or group.outputs[j]
    GroupIOAccess {
        group: Box<Expression>,
        io_index: Box<Expression>,
        source: GroupIOSource,
        // None reads the whole `AssetGroupInput` or `AssetGroupOutput` record.
        property: Option<GroupIoProperty>,
    },
    /// Prefix operator: -value, !value or ~value
    Unary {
        op: UnaryOperator,
        value: Box<Expression>,
    },
    /// `new Foo(x)`: the Taproot program and witness version 1 of `Foo` built from the
    /// arguments, with the enclosing contract's operator key and exit delay, as in
    /// `tx.outputs[0].script == new Foo(x)`. A contract cannot instantiate itself; it
    /// compares against `tx.input.current.script` instead.
    ContractInstance {
        /// Name of the contract to instantiate.
        contract_name: String,
        /// Constructor arguments.
        args: Vec<Expression>,
    },
    /// Narrowing cast from bytes: pubkey(x), signature(x), bytes20(x), bytes32(x);
    /// or a scalar conversion: int(bool), bool(int), bytes(int), bytes(bool); bytes(bytes-like) widens.
    /// bytes20/bytes32 check the length at runtime; pubkey and signature are left to the VM,
    /// which validates them when consumed. bytes(int) is minimal Script-number bytes, and
    /// bytes(bool) is empty for false and 0x01 for true.
    Cast {
        target: String,
        data: Box<Expression>,
    },
    /// `tx.packet(packetType)`: the current transaction's packet bytes, asserting the packet is
    /// present. Compiles to `<packetType> OP_INSPECTPACKET OP_1 OP_EQUALVERIFY`, or to
    /// `<packetType> OP_INSPECTPACKET OP_NIP` for `presence_only`.
    PacketInspect {
        packet_type: Box<Expression>,
        /// `tx.packet.has(type)`: the presence flag instead of the bytes
        presence_only: bool,
    },
    /// `tx.inputs[i].packet(packetType)`: the packet of the Arkade transaction that created
    /// input `i`. Compiles to `<packetType> <i> OP_INSPECTINPUTPACKET OP_1 OP_EQUALVERIFY`, or to
    /// `<packetType> <i> OP_INSPECTINPUTPACKET OP_NIP` for `presence_only`.
    InputPacketInspect {
        index: Box<Expression>,
        packet_type: Box<Expression>,
        presence_only: bool,
    },
}

/// Native struct returned by a fixed-width multi-item expression.
pub fn expression_result_struct(expression: &Expression) -> Option<&'static str> {
    match &expression.kind {
        ExprKind::Builtin { builtin, .. } => Some(builtin.result),
        ExprKind::AssetAt { property, .. } => {
            Some(property.map_or("AssetEntry", |p| p.value_type()))
        }
        ExprKind::AssetTryLookup { .. } => Some("AssetLookup"),
        ExprKind::ContractInstance { .. } => Some("ScriptPubKey"),
        ExprKind::GroupProperty { property, .. } => Some(property.value_type()),
        ExprKind::GroupIOAccess {
            source,
            property: None,
            ..
        } => Some(source.record_type()),
        ExprKind::InputIntrospection { property, .. } => Some(property.value_type()),
        ExprKind::OutputIntrospection { property, .. } => Some(property.value_type()),
        _ => None,
    }
    .filter(|result| builtin_struct_fields(result).is_some())
}

/// Generates the shared and mutable traversals from one list of each variant's
/// direct sub-expressions, so the two cannot drift apart. The match has no `_`
/// arm: a new variant does not compile until its children are declared here.
macro_rules! expression_children {
    ($name:ident, $expr:ty, ($($borrow:tt)*), $iter:ident, $as_box:ident) => {
        pub(crate) fn $name(expr: $expr) -> Vec<$expr> {
            match $($borrow)* expr.kind {
                ExprKind::Name(_)
                | ExprKind::Literal(_)
                | ExprKind::This(_)
                | ExprKind::Extracted(_)
                | ExprKind::TxIntrospection { .. }
                | ExprKind::AssetGroupsLength => vec![],

                ExprKind::FieldAccess { value, .. } => vec![value],
                ExprKind::IndexAccess { value, index } => vec![value, index],
                ExprKind::ArrayIndex { index, .. } => vec![index],

                ExprKind::ArrayLiteral(elements)
                | ExprKind::Call { args: elements, .. }
                | ExprKind::Builtin { args: elements, .. } => elements.$iter().collect(),
                ExprKind::StructLiteral { fields, .. } => {
                    fields.$iter().map(|(_, value)| value).collect()
                }

                ExprKind::AssetLookup {
                    index, asset_id, ..
                }
                | ExprKind::AssetHas {
                    index, asset_id, ..
                }
                | ExprKind::AssetTryLookup {
                    index, asset_id, ..
                } => vec![index, asset_id],
                ExprKind::AssetCount { index, .. }
                | ExprKind::InputIntrospection { index, .. }
                | ExprKind::OutputIntrospection { index, .. }
                | ExprKind::AssetGroupAt { index }
                | ExprKind::GroupProperty { group: index, .. } => vec![index],
                ExprKind::AssetAt {
                    io_index,
                    asset_index,
                    ..
                } => vec![io_index, asset_index],
                ExprKind::BinaryOp { left, right, .. } => {
                    vec![left, right]
                }
                ExprKind::GroupLookup { asset_id } | ExprKind::GroupHas { asset_id } => {
                    vec![asset_id]
                }
                ExprKind::GroupControlIs { group, asset_id } => vec![group, asset_id],
                ExprKind::GroupIOAccess {
                    group, io_index, ..
                } => vec![group, io_index],
                ExprKind::Unary { value, .. } => vec![value],
                ExprKind::Tunnel {
                    output_index,
                    policy,
                    exceptions,
                } => std::iter::once(output_index.$as_box())
                    .chain(policy.$iter())
                    .chain(exceptions.$iter())
                    .collect(),
                ExprKind::ContractInstance { args, .. } => args.$iter().collect(),
                ExprKind::Cast { data, .. } => vec![data],
                ExprKind::PacketInspect { packet_type, .. } => vec![packet_type],
                ExprKind::IntentInspect { path, .. } => vec![path],
                ExprKind::InputPacketInspect {
                    index, packet_type, ..
                } => vec![index, packet_type],
            }
        }
    };
}

expression_children!(child_exprs, &Expression, (&), iter, as_ref);
expression_children!(child_exprs_mut, &mut Expression, (&mut), iter_mut, as_mut);

impl Expression {
    pub(crate) fn literal_index(&self) -> Option<usize> {
        match &self.kind {
            ExprKind::Literal(index) => index.parse().ok(),
            _ => None,
        }
    }

    /// Resolve the layout path, using element zero for runtime indexes.
    pub(crate) fn binding_path(&self) -> Option<Path> {
        self.layout_path(&|index| Some(index.literal_index().unwrap_or(0)))
    }

    fn layout_path(&self, layout_index: &dyn Fn(&Self) -> Option<usize>) -> Option<Path> {
        match &self.kind {
            ExprKind::Name(path) => Some(path.clone()),
            ExprKind::ArrayIndex { array, index } => {
                Some(array.clone().index(layout_index(index)?))
            }
            ExprKind::IndexAccess { value, index } => {
                Some(value.layout_path(layout_index)?.index(layout_index(index)?))
            }
            ExprKind::FieldAccess { value, field } => {
                Some(value.layout_path(layout_index)?.field(field))
            }
            _ => None,
        }
    }

    /// Spell an operand for diagnostics, using canonical names for aliases.
    pub(crate) fn source_text(&self) -> String {
        match &self.kind {
            ExprKind::Literal(value) => value.clone(),
            ExprKind::This(property) => format!("this.{}", property.name()),
            ExprKind::TxIntrospection { property } => format!("tx.{}", property.name()),
            ExprKind::InputIntrospection { index, property } => {
                format!("tx.inputs[{}].{}", index.source_text(), property.name())
            }
            ExprKind::BinaryOp { left, op, right } => {
                // LIMITATION: every nested operation is parenthesized (`(a + b) + c`); print by
                // precedence if the extra parentheses hurt diagnostics.
                let operand = |e: &Self| match e.kind {
                    ExprKind::BinaryOp { .. } => format!("({})", e.source_text()),
                    _ => e.source_text(),
                };
                format!("{} {op} {}", operand(left), operand(right))
            }
            ExprKind::StructLiteral { name, fields } => {
                let fields: Vec<String> = fields
                    .iter()
                    .map(|(field, value)| format!("{field}: {}", value.source_text()))
                    .collect();
                let name = name
                    .as_ref()
                    .map_or(String::new(), |name| format!("{name} "));
                format!("{name}{{ {} }}", fields.join(", "))
            }
            _ => self
                .access_path(&Self::source_text)
                .unwrap_or_else(|| "<expr>".to_string()),
        }
    }

    fn access_path(&self, index_text: &dyn Fn(&Self) -> String) -> Option<String> {
        match &self.kind {
            ExprKind::Name(path) => Some(path.key()),
            ExprKind::ArrayIndex { array, index } => {
                Some(format!("{array}[{}]", index_text(index)))
            }
            ExprKind::IndexAccess { value, index } => Some(format!(
                "{}[{}]",
                value.access_path(index_text)?,
                index_text(index)
            )),
            ExprKind::FieldAccess { value, field } => {
                Some(format!("{}.{field}", value.access_path(index_text)?))
            }
            _ => None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::Expression;

    #[test]
    fn an_expression_stays_small() {
        // The parser recurses on it and emission clones it, so growth costs stack and time.
        assert!(size_of::<Expression>() <= 120);
    }
}
