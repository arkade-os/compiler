//! Function bodies and constant values: the AST's statements and expressions in arenas, with
//! every name resolved. Spans live apart, in a [`BodySourceMap`], so equal code compares equal.

use std::collections::HashMap;

use super::{Arena, DefId, Idx};
use crate::builtins::Builtin;
use crate::diagnostics::Span;
use crate::models::{AssetLookupSource, GroupIOSource, HashFn, Segment, TimeUnit};
use crate::operators::{BinaryOperator, UnaryOperator};
use crate::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};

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
    /// Each name the body spells, in source order, and what it names.
    pub(crate) names: Vec<(Span, Res)>,
}

pub(crate) struct Local {
    pub(crate) name: String,
    pub(crate) ty: Option<Type>,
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
pub(crate) enum Type {
    /// A builtin type or struct, such as `int` or `ScriptPubKey`.
    Builtin(String),
    Struct(Res),
    Array(Box<Type>, ArrayLen),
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
    pub(crate) segments: Vec<Segment>,
}

pub(crate) enum Stmt {
    Call(ExprId),
    Return(Option<ExprId>),
    Require {
        condition: ExprId,
        message: Option<String>,
    },
    Declare {
        local: LocalId,
        ty: Type,
    },
    Let {
        local: LocalId,
        ty: Option<Type>,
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

/// The AST's expressions, each name resolved; see [`crate::models::ExprKind`] for each one's
/// meaning.
pub(crate) enum Expr {
    Path(Place),
    Literal(String),
    Call {
        function: Res,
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
        ty: Option<Type>,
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

/// A tapscript's witness inputs and the conditions its leaf checks, in source order.
// LIMITATION: built from the parser's `TapItem`s, which fold constants into literals and keep no
// spans, so a constant operand reads as its value and names have no positions; resolve both here
// once the parser keeps each `require`'s expression.
pub(crate) struct TapBody {
    pub(crate) locals: Arena<Local>,
    pub(crate) inputs: Vec<LocalId>,
    pub(crate) conditions: Vec<TapCondition>,
}

impl TapBody {
    /// What each name in the conditions resolves to.
    pub(crate) fn resolutions(&self) -> Vec<Res> {
        let place = |place: &Place| place.res;
        let operand = |operand: &TapOperand| match operand {
            TapOperand::Place(read) => Some(place(read)),
            TapOperand::Literal(_) => None,
        };
        let mut resolutions = Vec::new();
        for condition in &self.conditions {
            match condition {
                TapCondition::Hash { preimage, hash, .. } => {
                    resolutions.push(place(preimage));
                    resolutions.extend(operand(hash));
                }
                TapCondition::Older { value, .. } | TapCondition::After { value, .. } => {
                    resolutions.extend(operand(value));
                }
                TapCondition::Sig { keys, sigs } => {
                    for key in keys {
                        match key {
                            Key::Place(read) => resolutions.push(place(read)),
                            Key::Literal(_) => {}
                            Key::Tweak { base, function } => resolutions.extend([*base, *function]),
                        }
                    }
                    resolutions.extend(sigs.iter().map(place));
                }
            }
        }
        resolutions
    }
}

pub(crate) enum TapCondition {
    /// `hashFn(preimage) == hash`.
    Hash {
        hash_fn: HashFn,
        preimage: Place,
        hash: TapOperand,
    },
    Older {
        value: TapOperand,
        unit: Option<TimeUnit>,
    },
    After {
        value: TapOperand,
        unit: Option<TimeUnit>,
    },
    /// `checkSig` or `checkMultisig`.
    Sig { keys: Vec<Key>, sigs: Vec<Place> },
}

pub(crate) enum TapOperand {
    Literal(String),
    Place(Place),
}

pub(crate) enum Key {
    Place(Place),
    /// A 32-byte x-only key, as `0x`-prefixed hex.
    Literal(String),
    /// `tweak(base, function)`: `base` tweaked by `function`'s Arkade Script hash.
    Tweak {
        base: Res,
        function: Res,
    },
}
