//! Function bodies and constant values: the AST's statements and expressions in arenas, with
//! every name resolved. Spans live apart, in a [`BodySourceMap`], so equal code compares equal.

use std::collections::HashMap;

use super::DefId;
use crate::diagnostics::Span;
use crate::front::syntax::ast::{
    AssetLookupSource, GroupIOSource, HashFn, Path, Segment, TimeUnit,
};
use crate::language::builtins::Builtin;
use crate::language::operators::{BinaryOperator, UnaryOperator};
use crate::language::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};
use crate::language::types::TypeName;
use crate::support::arena::{Arena, Idx};

pub(crate) type ExprId = Idx<Expr>;
pub(crate) type StmtId = Idx<Stmt>;
pub(crate) type LocalId = Idx<Local>;

pub(crate) struct Body {
    pub(crate) exprs: Arena<Expr>,
    pub(crate) stmts: Arena<Stmt>,
    pub(crate) locals: Arena<Local>,
    /// A function's parameters, the first of its locals.
    pub(crate) params: Vec<LocalId>,
    pub(crate) root: Root,
}

pub(crate) enum Root {
    /// A function's statements.
    Statements(Vec<StmtId>),
    /// A constant's value.
    Value(ExprId),
}

#[derive(Default)]
pub(crate) struct BodySourceMap {
    pub(crate) exprs: HashMap<ExprId, Span>,
    pub(crate) stmts: HashMap<StmtId, Span>,
    /// Each local's name.
    pub(crate) locals: HashMap<LocalId, Span>,
    /// Each local's declared type, as written.
    pub(crate) types: HashMap<LocalId, TypeName>,
    /// Each name the body spells, in source order, and what it names.
    pub(crate) names: Vec<(Span, Res)>,
    /// The whole declaration of the function or tapscript the body belongs to.
    pub(crate) declaration: Span,
    /// Each `if`'s arms.
    pub(crate) branches: HashMap<StmtId, Vec<Span>>,
    /// The check of each of a tapscript's requires.
    pub(crate) requires: Vec<Span>,
}

pub(crate) struct Local {
    pub(crate) name: String,
    pub(crate) ty: Option<TypeRef>,
}

/// What a name stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Res {
    Local(LocalId),
    Def(DefId),
    /// A value the operator supplies.
    Operator(Operator),
    /// A name that names nothing in scope.
    Err,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    /// `operator`, the operator's key.
    Key,
    /// `operatorExitDelay`.
    ExitDelay,
}

impl From<Option<DefId>> for Res {
    fn from(def: Option<DefId>) -> Self {
        def.map_or(Res::Err, Res::Def)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeRef {
    /// A builtin type or struct, such as `int` or `ScriptPubKey`.
    Builtin(String),
    Struct(Res),
    Array(Box<TypeRef>, ArrayLen),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ArrayLen {
    Fixed(usize),
    Const(Res),
}

/// A binding and the fields and constant indexes read through it, as in `ps[0].x`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) res: Res,
    /// The path as written, such as `Lib.C` for a library's constant, which diagnostics spell.
    pub(crate) written: Path,
    pub(crate) segments: Vec<Segment>,
}

pub(crate) enum Stmt {
    Call(ExprId),
    Return(Option<ExprId>),
    Require {
        condition: ExprId,
        message: Option<String>,
        /// Written `assume(...)`.
        assume: bool,
    },
    Declare {
        local: LocalId,
        ty: TypeRef,
    },
    Let {
        local: LocalId,
        ty: Option<TypeRef>,
        value: ExprId,
    },
    Assign {
        target: Target,
        value: ExprId,
    },
    If {
        condition: ExprId,
        then: Vec<StmtId>,
        otherwise: Option<Vec<StmtId>>,
    },
    ForIn {
        index: LocalId,
        value: LocalId,
        iterable: ExprId,
        body: Vec<StmtId>,
    },
    ForCount {
        count: ExprId,
        body: Vec<StmtId>,
    },
    ForRange {
        index: LocalId,
        start: ExprId,
        end: ExprId,
        body: Vec<StmtId>,
    },
}

pub(crate) enum Target {
    Place(Place),
    ArrayIndex { array: Place, index: ExprId },
    Access(ExprId),
}

/// The AST's expressions, each name resolved; see [`crate::front::syntax::ast::ExprKind`] for each one's
/// meaning.
#[derive(Debug)]
pub(crate) enum Expr {
    Path(Place),
    Literal(String),
    Call {
        function: Res,
        /// The callee as written, such as `S.mk`.
        name: String,
        args: Vec<ExprId>,
    },
    Builtin {
        builtin: &'static Builtin,
        args: Vec<ExprId>,
    },
    IntentInspect {
        path: ExprId,
        presence_only: bool,
    },
    Tunnel {
        output_index: ExprId,
        policy: [ExprId; 3],
        exceptions: Vec<ExprId>,
    },
    ArrayLiteral(Vec<ExprId>),
    StructLiteral {
        /// The struct a named literal names, as written.
        name: Option<String>,
        ty: Option<TypeRef>,
        fields: Vec<(String, ExprId)>,
    },
    FieldAccess {
        value: ExprId,
        field: String,
    },
    IndexAccess {
        value: ExprId,
        index: ExprId,
    },
    ArrayIndex {
        array: Place,
        index: ExprId,
    },
    This(ThisProperty),
    AssetLookup {
        source: AssetLookupSource,
        index: ExprId,
        asset_id: ExprId,
    },
    AssetHas {
        source: AssetLookupSource,
        index: ExprId,
        asset_id: ExprId,
    },
    AssetTryLookup {
        source: AssetLookupSource,
        index: ExprId,
        asset_id: ExprId,
    },
    AssetCount {
        source: AssetLookupSource,
        index: ExprId,
    },
    AssetAt {
        source: AssetLookupSource,
        io_index: ExprId,
        asset_index: ExprId,
        property: Option<AssetProperty>,
    },
    TxIntrospection(TxProperty),
    InputIntrospection {
        index: ExprId,
        property: InputProperty,
    },
    OutputIntrospection {
        index: ExprId,
        property: OutputProperty,
    },
    BinaryOp {
        left: ExprId,
        op: BinaryOperator,
        right: ExprId,
    },
    GroupLookup {
        asset_id: ExprId,
    },
    GroupHas {
        asset_id: ExprId,
    },
    AssetGroupAt {
        index: ExprId,
    },
    GroupProperty {
        group: ExprId,
        property: GroupProperty,
    },
    GroupControlIs {
        group: ExprId,
        asset_id: ExprId,
    },
    AssetGroupsLength,
    GroupIoAccess {
        group: ExprId,
        io_index: ExprId,
        source: GroupIOSource,
        property: Option<GroupIoProperty>,
    },
    Unary {
        op: UnaryOperator,
        value: ExprId,
    },
    ContractInstance {
        contract: Res,
        /// The contract as written.
        name: String,
        args: Vec<ExprId>,
    },
    Cast {
        target: String,
        data: ExprId,
    },
    PacketInspect {
        packet_type: ExprId,
        presence_only: bool,
    },
    InputPacketInspect {
        index: ExprId,
        packet_type: ExprId,
        presence_only: bool,
    },
}

/// A tapscript's witness inputs and the `require`s its leaf checks, in source order.
pub(crate) struct TapBody {
    pub(crate) exprs: Arena<Expr>,
    pub(crate) locals: Arena<Local>,
    pub(crate) inputs: Vec<LocalId>,
    pub(crate) requires: Vec<TapRequire>,
}

pub(crate) struct TapRequire {
    pub(crate) check: TapCheck,
    pub(crate) message: Option<String>,
}

/// See [`crate::front::syntax::ast::TapCheck`].
pub(crate) enum TapCheck {
    Hash {
        hash_fn: HashFn,
        preimage: ExprId,
        hash: ExprId,
    },
    Timelock {
        relative: bool,
        value: ExprId,
        unit: Option<TimeUnit>,
    },
    Sig {
        keys: Vec<Key>,
        sigs: Vec<ExprId>,
    },
}

pub(crate) enum Key {
    Expr(ExprId),
    /// `tweak(base, function)`: `base` tweaked by `function`'s Arkade Script hash.
    Tweak {
        base: Place,
        /// The function's name, as written.
        name: String,
        function: Res,
    },
}

impl Body {
    /// The expressions `statement` evaluates itself, in source order.
    pub(crate) fn statement_exprs(&self, statement: StmtId) -> Vec<ExprId> {
        match &self.stmts[statement] {
            Stmt::Call(expr) | Stmt::Return(Some(expr)) => vec![*expr],
            Stmt::Require { condition, .. } => vec![*condition],
            Stmt::Let { value, .. } => vec![*value],
            Stmt::Assign { target, value } => match target {
                Target::ArrayIndex { index, .. } | Target::Access(index) => vec![*index, *value],
                Target::Place(_) => vec![*value],
            },
            Stmt::If { condition, .. } => vec![*condition],
            Stmt::ForIn { iterable, .. } => vec![*iterable],
            Stmt::ForCount { count, .. } => vec![*count],
            Stmt::ForRange { start, end, .. } => vec![*start, *end],
            Stmt::Return(None) | Stmt::Declare { .. } => Vec::new(),
        }
    }

    /// The blocks nested in `statement`: an `if`'s arms or a loop's body.
    pub(crate) fn blocks(&self, statement: StmtId) -> Vec<&[StmtId]> {
        match &self.stmts[statement] {
            Stmt::If {
                then, otherwise, ..
            } => vec![then, otherwise.as_deref().unwrap_or_default()],
            Stmt::ForIn { body, .. }
            | Stmt::ForCount { body, .. }
            | Stmt::ForRange { body, .. } => {
                vec![body]
            }
            _ => Vec::new(),
        }
    }
    /// Whether `a` and `b` are the same expression: the same names, operators and literals. Two
    /// expressions `value` gives a constant for are the same when their constants are, and two
    /// names are the same when `res` resolves them to one.
    pub(crate) fn same(
        &self,
        a: ExprId,
        b: ExprId,
        value: &dyn Fn(ExprId) -> Option<String>,
        res: &dyn Fn(Res) -> Res,
    ) -> bool {
        use Expr as E;
        if let (Some(a), Some(b)) = (value(a), value(b)) {
            return a == b;
        }
        let place = |p: &Place, q: &Place| res(p.res) == res(q.res) && p.segments == q.segments;
        let node = match (&self.exprs[a], &self.exprs[b]) {
            (E::Path(p), E::Path(q))
            | (E::ArrayIndex { array: p, .. }, E::ArrayIndex { array: q, .. }) => place(p, q),
            (E::Literal(p), E::Literal(q)) => p == q,
            (E::Call { function: f, .. }, E::Call { function: g, .. }) => f == g,
            (E::ContractInstance { contract: f, .. }, E::ContractInstance { contract: g, .. }) => {
                f == g
            }
            (E::Builtin { builtin: f, .. }, E::Builtin { builtin: g, .. }) => f.name == g.name,
            (
                E::StructLiteral {
                    ty: t, fields: f, ..
                },
                E::StructLiteral {
                    ty: u, fields: g, ..
                },
            ) => t == u && f.iter().map(|f| &f.0).eq(g.iter().map(|g| &g.0)),
            (E::FieldAccess { field: f, .. }, E::FieldAccess { field: g, .. }) => f == g,
            (E::This(p), E::This(q)) => p == q,
            (E::TxIntrospection(p), E::TxIntrospection(q)) => p == q,
            (
                E::InputIntrospection { property: p, .. },
                E::InputIntrospection { property: q, .. },
            ) => p == q,
            (
                E::OutputIntrospection { property: p, .. },
                E::OutputIntrospection { property: q, .. },
            ) => p == q,
            (E::AssetLookup { source: p, .. }, E::AssetLookup { source: q, .. })
            | (E::AssetHas { source: p, .. }, E::AssetHas { source: q, .. })
            | (E::AssetTryLookup { source: p, .. }, E::AssetTryLookup { source: q, .. })
            | (E::AssetCount { source: p, .. }, E::AssetCount { source: q, .. }) => p == q,
            (
                E::AssetAt {
                    source: p,
                    property: x,
                    ..
                },
                E::AssetAt {
                    source: q,
                    property: y,
                    ..
                },
            ) => p == q && x == y,
            (E::GroupProperty { property: p, .. }, E::GroupProperty { property: q, .. }) => p == q,
            (
                E::GroupIoAccess {
                    source: p,
                    property: x,
                    ..
                },
                E::GroupIoAccess {
                    source: q,
                    property: y,
                    ..
                },
            ) => p == q && x == y,
            (E::BinaryOp { op: p, .. }, E::BinaryOp { op: q, .. }) => p == q,
            (E::Unary { op: p, .. }, E::Unary { op: q, .. }) => p == q,
            (E::Cast { target: p, .. }, E::Cast { target: q, .. }) => p == q,
            (
                E::IntentInspect {
                    presence_only: p, ..
                },
                E::IntentInspect {
                    presence_only: q, ..
                },
            )
            | (
                E::PacketInspect {
                    presence_only: p, ..
                },
                E::PacketInspect {
                    presence_only: q, ..
                },
            )
            | (
                E::InputPacketInspect {
                    presence_only: p, ..
                },
                E::InputPacketInspect {
                    presence_only: q, ..
                },
            ) => p == q,
            (E::Tunnel { .. }, E::Tunnel { .. })
            | (E::ArrayLiteral(_), E::ArrayLiteral(_))
            | (E::IndexAccess { .. }, E::IndexAccess { .. })
            | (E::GroupLookup { .. }, E::GroupLookup { .. })
            | (E::GroupHas { .. }, E::GroupHas { .. })
            | (E::AssetGroupAt { .. }, E::AssetGroupAt { .. })
            | (E::GroupControlIs { .. }, E::GroupControlIs { .. })
            | (E::AssetGroupsLength, E::AssetGroupsLength) => true,
            _ => false,
        };
        let (left, right) = (self.exprs[a].children(), self.exprs[b].children());
        node && left.len() == right.len()
            && left
                .iter()
                .zip(&right)
                .all(|(&a, &b)| self.same(a, b, value, res))
    }
}

/// The place an access such as `ps[0].x` starts from, `ps`.
pub(crate) fn access_root(exprs: &Arena<Expr>, expr: ExprId) -> Option<&Place> {
    match &exprs[expr] {
        Expr::Path(place) | Expr::ArrayIndex { array: place, .. } => Some(place),
        Expr::IndexAccess { value, .. } | Expr::FieldAccess { value, .. } => {
            access_root(exprs, *value)
        }
        _ => None,
    }
}

/// `expr` as diagnostics spell it, with each path `value` knows as its value.
pub(crate) fn text(
    exprs: &Arena<Expr>,
    expr: ExprId,
    value: &dyn Fn(ExprId, &Place) -> Option<String>,
) -> String {
    let text = |expr| text(exprs, expr, value);
    let access = |expr| match &exprs[expr] {
        Expr::Path(_)
        | Expr::ArrayIndex { .. }
        | Expr::IndexAccess { .. }
        | Expr::FieldAccess { .. } => Some(text(expr)).filter(|text| text != "<expr>"),
        _ => None,
    };
    let unspelled = || "<expr>".to_string();
    match &exprs[expr] {
        Expr::Literal(value) => value.clone(),
        Expr::This(property) => format!("this.{}", property.name()),
        Expr::TxIntrospection(property) => format!("tx.{}", property.name()),
        Expr::InputIntrospection { index, property } => {
            format!("tx.inputs[{}].{}", text(*index), property.name())
        }
        Expr::BinaryOp { left, op, right } => {
            let operand = |e: ExprId| match &exprs[e] {
                Expr::BinaryOp { .. } => format!("({})", text(e)),
                _ => text(e),
            };
            format!("{} {op} {}", operand(*left), operand(*right))
        }
        Expr::StructLiteral { name, fields, .. } => {
            let fields: Vec<String> = (fields.iter())
                .map(|(field, value)| format!("{field}: {}", text(*value)))
                .collect();
            let name = name.as_ref().map_or(String::new(), |n| format!("{n} "));
            format!("{name}{{ {} }}", fields.join(", "))
        }
        Expr::Path(place) => value(expr, place).unwrap_or_else(|| place.written.key()),
        Expr::ArrayIndex { array, index } => format!("{}[{}]", array.written, text(*index)),
        Expr::IndexAccess { value, index } => {
            access(*value).map_or_else(unspelled, |value| format!("{value}[{}]", text(*index)))
        }
        Expr::FieldAccess { value, field } => {
            access(*value).map_or_else(unspelled, |value| format!("{value}.{field}"))
        }
        _ => unspelled(),
    }
}

impl Expr {
    /// The expressions this one evaluates directly, in source order.
    pub(crate) fn children(&self) -> Vec<ExprId> {
        match self {
            Expr::Path(_)
            | Expr::Literal(_)
            | Expr::This(_)
            | Expr::TxIntrospection(_)
            | Expr::AssetGroupsLength => Vec::new(),
            Expr::Call { args, .. }
            | Expr::Builtin { args, .. }
            | Expr::ArrayLiteral(args)
            | Expr::ContractInstance { args, .. } => args.clone(),
            Expr::StructLiteral { fields, .. } => fields.iter().map(|(_, value)| *value).collect(),
            Expr::Tunnel {
                output_index,
                policy,
                exceptions,
            } => [*output_index]
                .into_iter()
                .chain(*policy)
                .chain(exceptions.iter().copied())
                .collect(),
            Expr::IntentInspect { path: value, .. }
            | Expr::FieldAccess { value, .. }
            | Expr::ArrayIndex { index: value, .. }
            | Expr::AssetCount { index: value, .. }
            | Expr::InputIntrospection { index: value, .. }
            | Expr::OutputIntrospection { index: value, .. }
            | Expr::GroupLookup { asset_id: value }
            | Expr::GroupHas { asset_id: value }
            | Expr::AssetGroupAt { index: value }
            | Expr::GroupProperty { group: value, .. }
            | Expr::Unary { value, .. }
            | Expr::Cast { data: value, .. }
            | Expr::PacketInspect {
                packet_type: value, ..
            } => vec![*value],
            Expr::IndexAccess { value, index } => vec![*value, *index],
            Expr::AssetLookup {
                index, asset_id, ..
            }
            | Expr::AssetHas {
                index, asset_id, ..
            }
            | Expr::AssetTryLookup {
                index, asset_id, ..
            } => vec![*index, *asset_id],
            Expr::AssetAt {
                io_index,
                asset_index,
                ..
            } => vec![*io_index, *asset_index],
            Expr::BinaryOp { left, right, .. } => vec![*left, *right],
            Expr::GroupControlIs { group, asset_id } => vec![*group, *asset_id],
            Expr::GroupIoAccess {
                group, io_index, ..
            } => vec![*group, *io_index],
            Expr::InputPacketInspect {
                index, packet_type, ..
            } => vec![*index, *packet_type],
        }
    }
}
