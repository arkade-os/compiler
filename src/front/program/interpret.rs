//! A reference semantics for Arkade Language: runs an Arkade Script function's HIR on concrete
//! values and says whether the spend is accepted. It shares no code with lowering or the IR, so
//! tests can check a compiled script against it. What it does not model it reports as
//! unsupported instead of guessing.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use super::body::{Body, Expr, ExprId, LocalId, Place, Res, Stmt, StmtId, Target};
use super::ty::Ty;
use super::typeck::Types;
use super::{DefId, DefKind, Program};
use crate::front::syntax::ast;
use crate::front::syntax::ast::Segment;
use crate::language::builtins::{Builtin, BuiltinId};
use crate::language::operators::{BinaryOperator, UnaryOperator};
use crate::language::properties::{InputProperty, OutputProperty, ThisProperty, TxProperty};

const MAX_ELEMENT: usize = 520;
/// Unix times the operator's clock is past and not yet at, 2023 and 2100.
const CLOCK_PAST: i128 = 1_700_000_000;
const CLOCK_FUTURE: i128 = 4_102_444_800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Int(i128),
    Bool(bool),
    Bytes(Vec<u8>),
    /// The x-only key of test key `n`, whose bytes only the VM side derives.
    Key(u8),
    Sig(Sig),
    Array(Vec<Value>),
    /// Fields in declaration order.
    Struct(Vec<(String, Value)>),
    Unit,
    /// A witness number that is not minimally encoded: comparing it fails the spend.
    Unnormalized(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sig {
    Empty,
    /// A valid signature by test key `key` over what its check verifies; `slot` is its witness
    /// item.
    By {
        key: u8,
        slot: usize,
    },
}

/// One stack item of a witness or constructor argument.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Item {
    Bytes(Vec<u8>),
    Key(u8),
    /// A signature by the test key, or the empty signature.
    Sig(Option<u8>),
}

/// What a signature slot signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Signed {
    Transaction,
    Message(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accept,
    Reject(String),
    Unsupported(String),
}

/// The spending transaction: version 2, the one input being spent, which has sequence 0 and a
/// taproot coin, then `outputs`, each to a taproot script, and last the extension output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Tx {
    pub(crate) locktime: i128,
    pub(crate) input_value: i128,
    pub(crate) outputs: Vec<i128>,
}

pub(crate) struct Run {
    pub(crate) verdict: Verdict,
    pub(crate) signed: HashMap<usize, Signed>,
    /// Each `require` reached, in the body of the function it names, and whether it held.
    pub(crate) requires: Vec<(DefId, StmtId, bool)>,
    /// For each comparison evaluated, replacements of a scalar by another that would decide it
    /// the other way, which a generator can apply to its inputs.
    pub(crate) hints: Vec<Vec<(Value, Value)>>,
}

enum Stop {
    Reject(String),
    Unsupported(String),
    Return(Value),
}

type Flow<T> = Result<T, Stop>;

fn reject<T>(why: impl Into<String>) -> Flow<T> {
    Err(Stop::Reject(why.into()))
}

fn unsupported<T>(what: impl Into<String>) -> Flow<T> {
    Err(Stop::Unsupported(what.into()))
}

/// The scalar leaves of a value of type `ty`, in witness order, each with its name suffix such as
/// `.0.x`; `None` for a type with no witness form here.
pub(crate) fn leaves(program: &Program, ty: &Ty) -> Option<Vec<(String, Ty)>> {
    match ty {
        Ty::Int | Ty::Bool | Ty::Bytes | Ty::Bytes20 | Ty::Bytes32 | Ty::Pubkey | Ty::Signature => {
            Some(vec![(String::new(), ty.clone())])
        }
        Ty::Array(element, len) => {
            let inner = leaves(program, element)?;
            let indexed = (0..*len).flat_map(|index| {
                let inner = inner.iter().cloned();
                inner.map(move |(suffix, ty)| (format!(".{index}{suffix}"), ty))
            });
            Some(indexed.collect())
        }
        Ty::Struct(_) | Ty::Builtin(_) => {
            let mut all = Vec::new();
            for (field, field_ty) in fields(program, ty)? {
                let inner = leaves(program, &field_ty)?;
                all.extend(inner.into_iter().map(|(s, t)| (format!(".{field}{s}"), t)));
            }
            Some(all)
        }
        _ => None,
    }
}

fn fields(program: &Program, ty: &Ty) -> Option<Vec<(String, Ty)>> {
    match ty {
        Ty::Struct(def) => {
            let fields = program.children(*def, DefKind::Field);
            let fields = fields.map(|f| (program.defs[f].name.clone(), program.def_ty(f)));
            Some(fields.collect())
        }
        Ty::Builtin(name) => {
            let fields = ast::builtin_struct_fields(name)?.iter();
            Some(fields.map(|(n, t)| (n.to_string(), Ty::parse(t))).collect())
        }
        _ => None,
    }
}

/// Run `function`, an Arkade Script function, with its constructor's and its own parameters
/// given as stack items in witness order.
pub(crate) fn run(
    program: &Program,
    function: DefId,
    constructor: &HashMap<DefId, Vec<Item>>,
    witness: &[Item],
    tx: &Tx,
) -> Run {
    let mut interpreter = Interpreter {
        program,
        tx,
        constructor: HashMap::new(),
        signed: HashMap::new(),
        requires: Vec::new(),
        hints: Vec::new(),
        depth: 0,
    };
    let verdict = match interpreter.enter(function, constructor, witness) {
        Ok(()) | Err(Stop::Return(_)) => Verdict::Accept,
        Err(Stop::Reject(why)) => Verdict::Reject(why),
        Err(Stop::Unsupported(what)) => Verdict::Unsupported(what),
    };
    Run {
        verdict,
        signed: interpreter.signed,
        requires: interpreter.requires,
        hints: interpreter.hints,
    }
}

struct Frame<'p> {
    def: DefId,
    body: &'p Body,
    types: &'p Types,
    locals: HashMap<LocalId, Value>,
    /// A `for (i, item) in arr` item, which reads `arr[i]` as it is when read.
    aliases: HashMap<LocalId, (Place, usize)>,
}

struct Interpreter<'p> {
    program: &'p Program,
    tx: &'p Tx,
    constructor: HashMap<DefId, Value>,
    signed: HashMap<usize, Signed>,
    requires: Vec<(DefId, StmtId, bool)>,
    hints: Vec<Vec<(Value, Value)>>,
    depth: usize,
}

impl<'p> Interpreter<'p> {
    fn enter(
        &mut self,
        function: DefId,
        constructor: &HashMap<DefId, Vec<Item>>,
        witness: &[Item],
    ) -> Flow<()> {
        let program = self.program;
        for (&parameter, items) in constructor {
            let ty = program.def_ty(parameter);
            let mut items = items.iter();
            let value = self.decode(&ty, &mut items, None)?;
            self.constructor.insert(parameter, value);
        }
        let Some((body, _, _)) = program.function_body(function) else {
            return unsupported("a function without a body");
        };
        let mut items = witness.iter();
        let mut slot = 0;
        let mut frame = self.frame(function)?;
        for &param in &body.params {
            let ty = frame
                .types
                .locals
                .get(&param)
                .cloned()
                .unwrap_or(Ty::Unknown);
            let value = self.decode(&ty, &mut items, Some(&mut slot))?;
            frame.locals.insert(param, value);
        }
        if items.next().is_some() {
            return unsupported("more witness items than parameters");
        }
        self.function_body(&mut frame)
    }

    fn frame(&self, def: DefId) -> Flow<Frame<'p>> {
        let program = self.program;
        let (Some((body, _, _)), Some(types)) =
            (program.function_body(def), program.body_types.get(&def))
        else {
            return unsupported("a function without a body");
        };
        Ok(Frame {
            def,
            body,
            types,
            locals: HashMap::new(),
            aliases: HashMap::new(),
        })
    }

    fn function_body(&mut self, frame: &mut Frame<'p>) -> Flow<()> {
        let Some((_, _, statements)) = self.program.function_body(frame.def) else {
            return unsupported("a function without a body");
        };
        self.block(frame, statements)
    }

    /// The value of type `ty` the next items spell. `slot` counts a witness's items, whose
    /// encodings the spend checks; constructor values are taken as given.
    fn decode<'i>(
        &mut self,
        ty: &Ty,
        items: &mut impl Iterator<Item = &'i Item>,
        mut slot: Option<&mut usize>,
    ) -> Flow<Value> {
        match ty {
            Ty::Array(element, len) => {
                let mut values = Vec::new();
                for _ in 0..*len {
                    values.push(self.decode(element, items, slot.as_deref_mut())?);
                }
                return Ok(Value::Array(values));
            }
            Ty::Struct(_) | Ty::Builtin(_) => {
                let Some(fields) = fields(self.program, ty) else {
                    return unsupported(format!("a {ty:?} argument"));
                };
                let mut values = Vec::new();
                for (name, field_ty) in fields {
                    values.push((name, self.decode(&field_ty, items, slot.as_deref_mut())?));
                }
                return Ok(Value::Struct(values));
            }
            _ => {}
        }
        let Some(item) = items.next() else {
            return unsupported("fewer items than parameters");
        };
        let witness = slot.is_some();
        let index = slot.map(|slot| {
            *slot += 1;
            *slot - 1
        });
        match (ty, item) {
            (Ty::Signature, Item::Sig(None)) => Ok(Value::Sig(Sig::Empty)),
            (Ty::Signature, Item::Sig(Some(key))) => match index {
                Some(slot) => Ok(Value::Sig(Sig::By { key: *key, slot })),
                None => unsupported("a constructor signature"),
            },
            (Ty::Pubkey, Item::Key(key)) => Ok(Value::Key(*key)),
            (Ty::Pubkey | Ty::Bytes, Item::Bytes(bytes)) => Ok(Value::Bytes(bytes.clone())),
            (Ty::Bytes20 | Ty::Bytes32, Item::Bytes(bytes)) => {
                if witness && Some(bytes.len()) != ty.width() {
                    return reject("a sized witness of another length");
                }
                Ok(Value::Bytes(bytes.clone()))
            }
            (Ty::Bool, Item::Bytes(bytes)) => match bytes.as_slice() {
                [] => Ok(Value::Bool(false)),
                [1] => Ok(Value::Bool(true)),
                _ if witness => reject("a bool witness other than empty or 0x01"),
                _ => unsupported("a non-canonical bool"),
            },
            (Ty::Int, Item::Bytes(bytes)) if witness && !minimal(bytes) => {
                Ok(Value::Unnormalized(bytes.clone()))
            }
            (Ty::Int, Item::Bytes(bytes)) if minimal(bytes) => match decode_number(bytes) {
                Some(n) => Ok(Value::Int(n)),
                None => unsupported("an int outside i128"),
            },
            _ => unsupported(format!("a {ty:?} argument {item:?}")),
        }
    }

    fn block(&mut self, frame: &mut Frame<'p>, statements: &[StmtId]) -> Flow<()> {
        for &statement in statements {
            self.statement(frame, statement)?;
        }
        Ok(())
    }

    fn statement(&mut self, frame: &mut Frame<'p>, statement: StmtId) -> Flow<()> {
        let body = frame.body;
        match &body.stmts[statement] {
            Stmt::Call(value) => {
                self.expr(frame, *value)?;
            }
            Stmt::Return(value) => {
                let value = match value {
                    Some(value) => self.expr(frame, *value)?,
                    None => Value::Unit,
                };
                return Err(Stop::Return(value));
            }
            Stmt::Require { condition, .. } => {
                let held = self.boolean(frame, *condition)?;
                self.requires.push((frame.def, statement, held));
                if !held {
                    let name = &self.program.defs[frame.def].name;
                    return reject(format!("require {} in {name}", statement.index()));
                }
            }
            Stmt::Declare { .. } => {}
            Stmt::Let { local, value, .. } => {
                let value = self.expr(frame, *value)?;
                frame.locals.insert(*local, value);
            }
            Stmt::Assign { target, value } => self.assign(frame, target, *value)?,
            Stmt::If {
                condition,
                then,
                otherwise,
            } => {
                if self.boolean(frame, *condition)? {
                    self.block(frame, then)?;
                } else if let Some(otherwise) = otherwise {
                    self.block(frame, otherwise)?;
                }
            }
            Stmt::ForIn {
                index,
                value,
                iterable,
                body: block,
            } => {
                let place = match &body.exprs[*iterable] {
                    Expr::Path(place) if matches!(place.res, Res::Local(_)) => Some(place.clone()),
                    _ => None,
                };
                let array = self.expr(frame, *iterable)?;
                let Value::Array(elements) = array else {
                    return unsupported("a loop over a non-array");
                };
                for (position, element) in elements.into_iter().enumerate() {
                    frame.locals.insert(*index, Value::Int(int(position)?));
                    match &place {
                        Some(place) => {
                            frame.aliases.insert(*value, (place.clone(), position));
                        }
                        None => {
                            frame.locals.insert(*value, element);
                        }
                    }
                    self.block(frame, block)?;
                }
                frame.aliases.remove(value);
            }
            Stmt::ForCount { count, body: block } => {
                let count = self.integer(frame, *count)?;
                for _ in 0..count {
                    self.block(frame, block)?;
                }
            }
            Stmt::ForRange {
                index,
                start,
                end,
                body: block,
            } => {
                let start = self.integer(frame, *start)?;
                let end = self.integer(frame, *end)?;
                for position in start..end {
                    frame.locals.insert(*index, Value::Int(position));
                    self.block(frame, block)?;
                }
            }
        }
        Ok(())
    }

    fn assign(&mut self, frame: &mut Frame<'p>, target: &Target, value: ExprId) -> Flow<()> {
        let (local, steps) = match target {
            Target::Place(place) => {
                let Res::Local(local) = place.res else {
                    return unsupported("an assignment to a non-local");
                };
                (local, place.segments.iter().map(Step::from).collect())
            }
            Target::ArrayIndex { array, index } => {
                let Res::Local(local) = array.res else {
                    return unsupported("an assignment to a non-local");
                };
                let index = self.integer(frame, *index)?;
                let mut steps: Vec<Step> = array.segments.iter().map(Step::from).collect();
                steps.push(Step::Index(index));
                (local, steps)
            }
            Target::Access(access) => self.access_path(frame, *access)?,
        };
        let value = self.expr(frame, value)?;
        let Some(mut slot) = frame.locals.get_mut(&local) else {
            return unsupported("an assignment into an unset local");
        };
        for (depth, step) in steps.into_iter().enumerate() {
            slot = match (step, slot) {
                (Step::Field(field), Value::Struct(fields)) => {
                    match fields.iter_mut().find(|(name, _)| *name == field) {
                        Some((_, value)) => value,
                        None => return unsupported(format!("no field {field}")),
                    }
                }
                (Step::Index(index), Value::Array(elements)) => {
                    let last = int(elements.len())? - 1;
                    match usize::try_from(index)
                        .ok()
                        .and_then(|i| elements.get_mut(i))
                    {
                        Some(element) => element,
                        None => {
                            let fits =
                                [0, last].map(|fit| vec![(Value::Int(index), Value::Int(fit))]);
                            self.hints.extend(fits);
                            return reject(format!("an index out of range at step {depth}"));
                        }
                    }
                }
                _ => return unsupported("an assignment through a scalar"),
            };
        }
        *slot = value;
        Ok(())
    }

    /// The local an access such as `ps[i].x` starts from, and the steps it takes from there.
    fn access_path(&mut self, frame: &mut Frame<'p>, expr: ExprId) -> Flow<(LocalId, Vec<Step>)> {
        let body = frame.body;
        match &body.exprs[expr] {
            Expr::Path(place) => match place.res {
                Res::Local(local) => Ok((local, place.segments.iter().map(Step::from).collect())),
                _ => unsupported("an assignment to a non-local"),
            },
            Expr::ArrayIndex { array, index } => {
                let Res::Local(local) = array.res else {
                    return unsupported("an assignment to a non-local");
                };
                let mut steps: Vec<Step> = array.segments.iter().map(Step::from).collect();
                steps.push(Step::Index(self.integer(frame, *index)?));
                Ok((local, steps))
            }
            Expr::IndexAccess { value, index } => {
                let (local, mut steps) = self.access_path(frame, *value)?;
                steps.push(Step::Index(self.integer(frame, *index)?));
                Ok((local, steps))
            }
            Expr::FieldAccess { value, field } => {
                let (local, mut steps) = self.access_path(frame, *value)?;
                steps.push(Step::Field(field.clone()));
                Ok((local, steps))
            }
            _ => unsupported("an assignment target"),
        }
    }

    fn boolean(&mut self, frame: &mut Frame<'p>, expr: ExprId) -> Flow<bool> {
        match self.expr(frame, expr)? {
            Value::Bool(value) => Ok(value),
            value => unsupported(format!("a condition {value:?}")),
        }
    }

    fn integer(&mut self, frame: &mut Frame<'p>, expr: ExprId) -> Flow<i128> {
        match self.expr(frame, expr)? {
            Value::Int(value) => Ok(value),
            value => unsupported(format!("an int {value:?}")),
        }
    }

    fn read_place(&mut self, frame: &mut Frame<'p>, place: &Place) -> Flow<Value> {
        let root = match place.res {
            Res::Local(local) => match frame.aliases.get(&local).cloned() {
                Some((array, index)) => {
                    let array = self.read_place(frame, &array)?;
                    element(array, index)?
                }
                None => match frame.locals.get(&local) {
                    Some(value) => value.clone(),
                    None => return unsupported("a read of an unset local"),
                },
            },
            Res::Def(def) => match self.program.defs[def].kind {
                DefKind::Parameter => match self.constructor.get(&def) {
                    Some(value) => value.clone(),
                    None => return unsupported("a constructor parameter without a value"),
                },
                DefKind::Constant => self.constant(def)?,
                kind => return unsupported(format!("a read of a {kind:?}")),
            },
            Res::Operator(_) | Res::Err => return unsupported("a read of the operator"),
        };
        let mut value = root;
        for segment in &place.segments {
            value = match segment {
                Segment::Index(index) => element(value, *index)?,
                Segment::Field(field) => member(value, field)?,
            };
        }
        Ok(value)
    }

    fn constant(&self, def: DefId) -> Flow<Value> {
        let Some(Ok(text)) = self.program.constants.get(&def) else {
            return unsupported("a constant without a value");
        };
        literal(text, &self.program.constant_ty(def))
    }

    fn expr(&mut self, frame: &mut Frame<'p>, expr: ExprId) -> Flow<Value> {
        let body = frame.body;
        match &body.exprs[expr] {
            Expr::Path(place) => self.read_place(frame, place),
            Expr::Literal(text) => {
                let ty = frame.types.exprs.get(&expr).cloned().unwrap_or(Ty::Unknown);
                literal(text, &ty)
            }
            Expr::Call {
                function: Res::Def(def),
                args,
                ..
            } => {
                let mut values = Vec::new();
                for &arg in args {
                    values.push(self.expr(frame, arg)?);
                }
                self.call(*def, values)
            }
            Expr::Builtin { builtin, args } => self.builtin(frame, builtin, args),
            Expr::ArrayLiteral(elements) => {
                let mut values = Vec::new();
                for &element in elements {
                    values.push(self.expr(frame, element)?);
                }
                Ok(Value::Array(values))
            }
            Expr::StructLiteral { fields: given, .. } => {
                let ty = frame.types.exprs.get(&expr).cloned().unwrap_or(Ty::Unknown);
                let Some(declared) = fields(self.program, &ty) else {
                    return unsupported(format!("a struct literal of type {ty:?}"));
                };
                let mut values = HashMap::new();
                for (name, value) in given {
                    values.insert(name.clone(), self.expr(frame, *value)?);
                }
                let mut ordered = Vec::new();
                for (name, _) in declared {
                    let Some(value) = values.remove(&name) else {
                        return unsupported(format!("a struct literal without {name}"));
                    };
                    ordered.push((name, value));
                }
                Ok(Value::Struct(ordered))
            }
            Expr::FieldAccess { value, field } => {
                let value = self.expr(frame, *value)?;
                member(value, field)
            }
            Expr::IndexAccess { value, index } => {
                let value = self.expr(frame, *value)?;
                let index = self.integer(frame, *index)?;
                self.runtime_element(value, index, expr)
            }
            Expr::ArrayIndex { array, index } => {
                let array = self.read_place(frame, array)?;
                let index = self.integer(frame, *index)?;
                self.runtime_element(array, index, expr)
            }
            Expr::BinaryOp { left, op, right } => self.binary(frame, *left, *op, *right),
            Expr::Unary { op, value } => match (op, self.expr(frame, *value)?) {
                (UnaryOperator::Neg, Value::Int(n)) => checked(n.checked_neg()),
                (UnaryOperator::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
                (UnaryOperator::Invert, Value::Bytes(bytes)) => {
                    Ok(Value::Bytes(bytes.iter().map(|byte| !byte).collect()))
                }
                (op, value) => unsupported(format!("{op:?} of {value:?}")),
            },
            Expr::Cast { target, data } => self.cast(frame, target, *data),
            Expr::This(ThisProperty::ActiveInputIndex) => Ok(Value::Int(0)),
            Expr::TxIntrospection(property) => match property {
                TxProperty::Version => Ok(Value::Int(2)),
                TxProperty::Locktime => Ok(Value::Int(self.tx.locktime)),
                TxProperty::NumInputs => Ok(Value::Int(1)),
                TxProperty::NumOutputs => Ok(Value::Int(int(self.tx.outputs.len())? + 1)),
                property => unsupported(format!("tx.{property:?}")),
            },
            Expr::InputIntrospection { index, property } => {
                if self.integer(frame, *index)? != 0 {
                    return reject("an input index out of range");
                }
                match property {
                    InputProperty::Value => Ok(Value::Int(self.tx.input_value)),
                    InputProperty::Sequence => Ok(Value::Int(0)),
                    InputProperty::WitnessVersion => Ok(Value::Int(1)),
                    property => unsupported(format!("input {property:?}")),
                }
            }
            Expr::OutputIntrospection { index, property } => {
                let index = self.integer(frame, *index)?;
                let count = int(self.tx.outputs.len())?;
                let output = usize::try_from(index)
                    .ok()
                    .and_then(|i| self.tx.outputs.get(i));
                let (value, version) = match output {
                    Some(value) => (*value, 1),
                    None if index == count => (0, -1),
                    None => return reject("an output index out of range"),
                };
                match property {
                    OutputProperty::Value => Ok(Value::Int(value)),
                    OutputProperty::WitnessVersion => Ok(Value::Int(version)),
                    property => unsupported(format!("output {property:?}")),
                }
            }
            other => unsupported(variant(other)),
        }
    }

    fn call(&mut self, def: DefId, args: Vec<Value>) -> Flow<Value> {
        if self.depth >= 64 {
            return unsupported("calls nested deeper than 64");
        }
        let mut frame = self.frame(def)?;
        if frame.body.params.len() != args.len() {
            return unsupported("a call with another number of arguments");
        }
        for (&param, value) in frame.body.params.iter().zip(args) {
            frame.locals.insert(param, value);
        }
        self.depth += 1;
        let result = self.function_body(&mut frame);
        self.depth -= 1;
        match result {
            Ok(()) => Ok(Value::Unit),
            Err(Stop::Return(value)) => Ok(value),
            Err(stop) => Err(stop),
        }
    }

    fn binary(
        &mut self,
        frame: &mut Frame<'p>,
        left: ExprId,
        op: BinaryOperator,
        right: ExprId,
    ) -> Flow<Value> {
        use BinaryOperator as B;
        let left = self.expr(frame, left)?;
        match (op, &left) {
            (B::And, Value::Bool(false)) => return Ok(Value::Bool(false)),
            (B::Or, Value::Bool(true)) => return Ok(Value::Bool(true)),
            (B::And | B::Or, Value::Bool(_)) => {
                return match self.expr(frame, right)? {
                    Value::Bool(value) => Ok(Value::Bool(value)),
                    value => unsupported(format!("a logical operand {value:?}")),
                }
            }
            _ => {}
        }
        let right = self.expr(frame, right)?;
        if matches!(op, B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge) {
            self.hint(&left, &right);
        }
        match (op, left, right) {
            (B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge, Value::Unnormalized(_), _)
            | (B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge, _, Value::Unnormalized(_)) => {
                reject("a comparison of a number that is not minimally encoded")
            }
            (B::Eq, a, b) => Ok(Value::Bool(equal(&a, &b)?)),
            (B::Ne, a, b) => Ok(Value::Bool(!equal(&a, &b)?)),
            (B::Add, Value::Bytes(mut a), Value::Bytes(b)) => {
                a.extend(b);
                match a.len() <= MAX_ELEMENT {
                    true => Ok(Value::Bytes(a)),
                    false => reject("a concatenation over 520 bytes"),
                }
            }
            (B::BitAnd | B::BitOr | B::BitXor, Value::Bytes(a), Value::Bytes(b)) => {
                if a.len() != b.len() {
                    return reject("bytewise operands of unequal length");
                }
                let apply = |(x, y): (&u8, &u8)| match op {
                    B::BitAnd => x & y,
                    B::BitOr => x | y,
                    _ => x ^ y,
                };
                Ok(Value::Bytes(a.iter().zip(&b).map(apply).collect()))
            }
            (op, Value::Int(a), Value::Int(b)) => match op {
                B::Add => checked(a.checked_add(b)),
                B::Sub => checked(a.checked_sub(b)),
                B::Mul => checked(a.checked_mul(b)),
                B::Div | B::Rem if b == 0 => reject("division by zero"),
                B::Div => checked(a.checked_div(b)),
                B::Rem => checked(a.checked_rem(b)),
                B::Shl | B::Shr if b < 0 => reject("a negative shift count"),
                B::Shl if a == 0 => Ok(Value::Int(0)),
                B::Shl => {
                    let shifted = u32::try_from(b).ok().and_then(|b| a.checked_shl(b));
                    match shifted.filter(|s| s >> b == a) {
                        Some(shifted) => Ok(Value::Int(shifted)),
                        None => unsupported("a shift outside i128"),
                    }
                }
                B::Shr => Ok(Value::Int(a >> b.min(127))),
                B::Lt => Ok(Value::Bool(a < b)),
                B::Le => Ok(Value::Bool(a <= b)),
                B::Gt => Ok(Value::Bool(a > b)),
                B::Ge => Ok(Value::Bool(a >= b)),
                op => unsupported(format!("{op:?} on ints")),
            },
            (op, a, b) => unsupported(format!("{op:?} of {a:?} and {b:?}")),
        }
    }

    fn runtime_element(&mut self, value: Value, index: i128, expr: ExprId) -> Flow<Value> {
        if let Value::Array(elements) = &value {
            let last = int(elements.len())? - 1;
            if !(0..=last).contains(&index) {
                let fits = [0, last].map(|fit| vec![(Value::Int(index), Value::Int(fit))]);
                self.hints.extend(fits);
            }
        }
        match (usize::try_from(index), value) {
            (Ok(index), Value::Array(elements)) if index < elements.len() => {
                element(Value::Array(elements), index)
            }
            (_, Value::Array(_)) => reject(format!("an index out of range at {expr:?}")),
            (_, value) => unsupported(format!("an index into {value:?}")),
        }
    }

    fn hint(&mut self, left: &Value, right: &Value) {
        let mut pairs = Vec::new();
        scalar_pairs(left, right, &mut pairs);
        let backward = pairs.iter().map(|(a, b)| (b.clone(), a.clone())).collect();
        if let [(Value::Int(a), Value::Int(b))] = pairs.as_slice() {
            let near = [b.checked_add(1), b.checked_sub(1)].into_iter().flatten();
            self.hints
                .extend(near.map(|b| vec![(Value::Int(*a), Value::Int(b))]));
            let near = [a.checked_add(1), a.checked_sub(1)].into_iter().flatten();
            self.hints
                .extend(near.map(|a| vec![(Value::Int(*b), Value::Int(a))]));
        }
        self.hints.push(pairs);
        self.hints.push(backward);
    }

    fn cast(&mut self, frame: &mut Frame<'p>, target: &str, data: ExprId) -> Flow<Value> {
        let from = frame.types.exprs.get(&data).cloned().unwrap_or(Ty::Unknown);
        if let (Expr::Literal(text), "int") = (&frame.body.exprs[data], target) {
            if let Some(hex) = text.strip_prefix("0x") {
                let bytes = decode_hex(hex)?;
                let mut n: i128 = 0;
                for byte in bytes {
                    let shifted = n
                        .checked_mul(256)
                        .and_then(|n| n.checked_add(i128::from(byte)));
                    n = checked_int(shifted)?;
                }
                return Ok(Value::Int(n));
            }
        }
        let value = self.expr(frame, data)?;
        if from == Ty::parse(target) {
            return Ok(value);
        }
        match (target, value) {
            ("int", Value::Bool(b)) => Ok(Value::Int(i128::from(b))),
            ("bool", Value::Int(n)) => Ok(Value::Bool(n != 0)),
            ("bytes", Value::Int(n)) => Ok(Value::Bytes(encode_number(n))),
            ("bytes", Value::Unnormalized(bytes)) => match decode_number(&bytes) {
                Some(n) => Ok(Value::Bytes(encode_number(n))),
                None => unsupported("an int outside i128"),
            },
            ("bytes", Value::Bool(b)) => Ok(Value::Bytes(if b { vec![1] } else { Vec::new() })),
            ("bytes" | "pubkey" | "signature", value @ (Value::Bytes(_) | Value::Key(_))) => {
                Ok(value)
            }
            ("bytes", value @ Value::Sig(_)) => Ok(value),
            ("bytes20" | "bytes32", Value::Bytes(bytes)) => {
                let width = if target == "bytes20" { 20 } else { 32 };
                match bytes.len() == width {
                    true => Ok(Value::Bytes(bytes)),
                    false => reject(format!("{target} of {} bytes", bytes.len())),
                }
            }
            (target, value) => unsupported(format!("a cast to {target} of {value:?}")),
        }
    }

    fn builtin(
        &mut self,
        frame: &mut Frame<'p>,
        builtin: &Builtin,
        args: &[ExprId],
    ) -> Flow<Value> {
        let mut values = Vec::new();
        for &arg in args {
            values.push(self.expr(frame, arg)?);
        }
        use Value::{Bytes, Int};
        let length = |bytes: &[u8]| int(bytes.len());
        match (builtin.id, values.as_slice()) {
            (BuiltinId::Substr, [Bytes(data), Int(offset), Int(size)]) => {
                let end = offset.checked_add(*size);
                match (*offset >= 0 && *size >= 0, end) {
                    (true, Some(end)) if end <= length(data)? => {
                        Ok(Bytes(data[index(*offset)?..index(end)?].to_vec()))
                    }
                    _ => reject("substr out of range"),
                }
            }
            (BuiltinId::Left, [Bytes(data), Int(count)]) if (0..=length(data)?).contains(count) => {
                Ok(Bytes(data[..index(*count)?].to_vec()))
            }
            (BuiltinId::Right, [Bytes(data), Int(count)])
                if (0..=length(data)?).contains(count) =>
            {
                Ok(Bytes(data[data.len() - index(*count)?..].to_vec()))
            }
            (BuiltinId::Left | BuiltinId::Right, [Bytes(_), Int(_)]) => {
                reject("a count out of range")
            }
            (BuiltinId::Cat, [Bytes(a), Bytes(b)]) => match a.len() + b.len() <= MAX_ELEMENT {
                true => Ok(Bytes([a.as_slice(), b].concat())),
                false => reject("a concatenation over 520 bytes"),
            },
            (BuiltinId::Bytes2Int, [Bytes(data)]) => match data.len() <= MAX_ELEMENT {
                true => checked_int(decode_number(data)).map(Int),
                false => reject("bytes2int of over 520 bytes"),
            },
            (BuiltinId::Bytes2Uint, [Bytes(data)]) => {
                if data.len() >= MAX_ELEMENT {
                    return reject("bytes2uint of over 519 bytes");
                }
                checked_int(decode_number(&[data.as_slice(), &[0]].concat())).map(Int)
            }
            (BuiltinId::Int2Bytes, [Int(value), Int(size)]) => {
                let size = match usize::try_from(*size) {
                    Ok(size) if size <= MAX_ELEMENT => size,
                    _ => return reject("an int2bytes size out of range"),
                };
                let mut bytes = encode_number(*value);
                if bytes.len() > size {
                    return reject("int2bytes of a value that does not fit");
                }
                let negative = bytes.last().is_some_and(|last| last & 0x80 != 0);
                if let Some(last) = bytes.last_mut() {
                    *last &= 0x7f;
                }
                bytes.resize(size, 0);
                if let (true, Some(last)) = (negative, bytes.last_mut()) {
                    *last |= 0x80;
                }
                Ok(Bytes(bytes))
            }
            (BuiltinId::ReverseBytes, [Bytes(data)]) => {
                Ok(Bytes(data.iter().rev().copied().collect()))
            }
            (BuiltinId::Size, [Bytes(data)]) => Ok(Int(length(data)?)),
            (BuiltinId::Sha256, [Bytes(data)]) | (BuiltinId::Digest, [Bytes(data), Int(1)]) => {
                Ok(Bytes(Sha256::digest(data).to_vec()))
            }
            (BuiltinId::Digest, [Bytes(_), Int(hash_type)]) if !(1..=5).contains(hash_type) => {
                reject("an unknown hash type")
            }
            (BuiltinId::Hash256, [Bytes(data)]) => {
                Ok(Bytes(Sha256::digest(Sha256::digest(data)).to_vec()))
            }
            (BuiltinId::Abs, [Int(n)]) => checked(n.checked_abs()),
            (BuiltinId::Min, [Int(a), Int(b)]) => Ok(Int(*a.min(b))),
            (BuiltinId::Max, [Int(a), Int(b)]) => Ok(Int(*a.max(b))),
            (BuiltinId::Within, [Int(n), Int(low), Int(high)]) => {
                Ok(Value::Bool(low <= n && n < high))
            }
            (BuiltinId::CheckTime, [Int(time)]) => match *time {
                time if time < 0 => reject("a negative timestamp"),
                // The operator's clock is the time the VM runs at.
                ..=CLOCK_PAST => Ok(Value::Bool(true)),
                CLOCK_FUTURE.. => Ok(Value::Bool(false)),
                _ => unsupported("a timestamp near now"),
            },
            (BuiltinId::CheckSig, [signature, pubkey]) => self.check_sig(signature, pubkey, None),
            (BuiltinId::CheckSigFromStack, [signature, pubkey, Bytes(message)]) => {
                self.check_sig(signature, pubkey, Some(message))
            }
            (BuiltinId::CheckSigFromStackVerify, [signature, pubkey, Bytes(message)]) => {
                match self.check_sig(signature, pubkey, Some(message))? {
                    Value::Bool(true) => Ok(Value::Bool(true)),
                    _ => reject("checkSigFromStackVerify of an empty signature"),
                }
            }
            (BuiltinId::CheckMultisig, [Value::Array(keys), Value::Array(sigs), rest @ ..]) => {
                if keys.len() != sigs.len() || keys.is_empty() {
                    return unsupported("checkMultisig of unequal arrays");
                }
                let count = int(keys.len())?;
                let threshold = match rest {
                    [] => count,
                    [Int(threshold)] if (1..=count).contains(threshold) => *threshold,
                    [Int(_)] => return reject("a multisig threshold out of range"),
                    _ => return unsupported("a multisig threshold"),
                };
                let mut valid = 0;
                for (signature, pubkey) in sigs.iter().zip(keys) {
                    if self.check_sig(signature, pubkey, None)? == Value::Bool(true) {
                        valid += 1;
                    }
                }
                Ok(Value::Bool(valid >= threshold))
            }
            (_, values) => unsupported(format!("{} of {values:?}", builtin.name)),
        }
    }

    /// A signature check over the transaction, or over `message`, as the VM runs it: an empty
    /// signature is false, and a non-empty one that is not valid fails the spend.
    fn check_sig(
        &mut self,
        signature: &Value,
        pubkey: &Value,
        message: Option<&[u8]>,
    ) -> Flow<Value> {
        self.hints.push(vec![(signature.clone(), pubkey.clone())]);
        if message.is_none() && *pubkey == Value::Bytes(Vec::new()) {
            return reject("an empty pubkey");
        }
        let (key, slot) = match signature {
            Value::Sig(Sig::Empty) => return Ok(Value::Bool(false)),
            Value::Bytes(bytes) if bytes.is_empty() => return Ok(Value::Bool(false)),
            Value::Sig(Sig::By { key, slot }) => (*key, *slot),
            value => return unsupported(format!("a signature {value:?}")),
        };
        let signs = match message {
            None => Signed::Transaction,
            Some(message) if message.len() == 32 => Signed::Message(message.to_vec()),
            Some(_) => return reject("a signed message that is not 32 bytes"),
        };
        match pubkey {
            Value::Key(owner) if *owner == key => {}
            Value::Key(_) | Value::Bytes(_) => return reject("a signature by another key"),
            value => return unsupported(format!("a pubkey {value:?}")),
        }
        match self.signed.get(&slot) {
            Some(signed) if *signed != signs => {
                unsupported("a signature checked over two messages")
            }
            _ => {
                self.signed.insert(slot, signs);
                Ok(Value::Bool(true))
            }
        }
    }
}

enum Step {
    Field(String),
    Index(i128),
}

impl From<&Segment> for Step {
    fn from(segment: &Segment) -> Self {
        match segment {
            Segment::Field(field) => Step::Field(field.clone()),
            Segment::Index(index) => Step::Index(i128::try_from(*index).unwrap_or(i128::MAX)),
        }
    }
}

fn scalar_pairs(a: &Value, b: &Value, pairs: &mut Vec<(Value, Value)>) {
    match (a, b) {
        (Value::Array(a), Value::Array(b)) => {
            a.iter().zip(b).for_each(|(a, b)| scalar_pairs(a, b, pairs));
        }
        (Value::Struct(a), Value::Struct(b)) => {
            a.iter()
                .zip(b)
                .for_each(|((_, a), (_, b))| scalar_pairs(a, b, pairs));
        }
        (a, b) if a != b => pairs.push((a.clone(), b.clone())),
        _ => {}
    }
}

fn element(value: Value, index: usize) -> Flow<Value> {
    match value {
        Value::Array(mut elements) if index < elements.len() => Ok(elements.swap_remove(index)),
        Value::Array(_) => reject("an index out of range"),
        value => unsupported(format!("an index into {value:?}")),
    }
}

fn member(value: Value, field: &str) -> Flow<Value> {
    match (value, field) {
        (Value::Struct(fields), _) => match fields.into_iter().find(|(name, _)| name == field) {
            Some((_, value)) => Ok(value),
            None => unsupported(format!("no field {field}")),
        },
        (Value::Array(elements), "length") => Ok(Value::Int(int(elements.len())?)),
        (Value::Bytes(bytes), "length") => Ok(Value::Int(int(bytes.len())?)),
        (value, field) => unsupported(format!("{field} of {value:?}")),
    }
}

fn equal(a: &Value, b: &Value) -> Flow<bool> {
    match (a, b) {
        (Value::Unnormalized(_), _) | (_, Value::Unnormalized(_)) => {
            reject("a comparison of a number that is not minimally encoded")
        }
        (Value::Int(a), Value::Int(b)) => Ok(a == b),
        (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
        (Value::Bytes(a), Value::Bytes(b)) => Ok(a == b),
        (Value::Key(a), Value::Key(b)) => Ok(a == b),
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            let mut all = true;
            for (a, b) in a.iter().zip(b) {
                all &= equal(a, b)?;
            }
            Ok(all)
        }
        (Value::Struct(a), Value::Struct(b)) if a.len() == b.len() => {
            let mut all = true;
            for ((_, a), (_, b)) in a.iter().zip(b) {
                all &= equal(a, b)?;
            }
            Ok(all)
        }
        (a, b) => unsupported(format!("a comparison of {a:?} and {b:?}")),
    }
}

fn literal(text: &str, ty: &Ty) -> Flow<Value> {
    match (ty, text) {
        (Ty::Bool, "true") => Ok(Value::Bool(true)),
        (Ty::Bool, "false") => Ok(Value::Bool(false)),
        (Ty::Int, text) => match text.parse() {
            Ok(n) => Ok(Value::Int(n)),
            Err(_) => unsupported(format!("the int literal {text}")),
        },
        (ty, text) if ty.is_bytes_like() => match text.strip_prefix("0x") {
            Some(hex) => Ok(Value::Bytes(decode_hex(hex)?)),
            None => unsupported(format!("the bytes literal {text}")),
        },
        (ty, text) => unsupported(format!("the literal {text} of type {ty:?}")),
    }
}

fn decode_hex(hex: &str) -> Flow<Vec<u8>> {
    let digits: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect();
    match digits {
        Some(bytes) if hex.len().is_multiple_of(2) => Ok(bytes),
        _ => unsupported(format!("the hex 0x{hex}")),
    }
}

/// `n` in the VM's minimal sign-magnitude little-endian encoding.
pub(crate) fn encode_number(n: i128) -> Vec<u8> {
    let mut bytes = n.unsigned_abs().to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    let sign = if n < 0 { 0x80 } else { 0 };
    match bytes.last_mut() {
        None => {}
        Some(last) if *last & 0x80 == 0 => *last |= sign,
        Some(_) => bytes.push(sign),
    }
    bytes
}

/// The number sign-magnitude little-endian `bytes` encode, minimal or not, when it fits.
fn decode_number(bytes: &[u8]) -> Option<i128> {
    let Some((&last, _)) = bytes.split_last() else {
        return Some(0);
    };
    let mut magnitude: u128 = 0;
    for (position, &byte) in bytes.iter().enumerate().rev() {
        let byte = if position + 1 == bytes.len() {
            byte & 0x7f
        } else {
            byte
        };
        if magnitude.leading_zeros() < 8 {
            return None;
        }
        magnitude = (magnitude << 8) | u128::from(byte);
    }
    let magnitude = i128::try_from(magnitude).ok()?;
    Some(if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}

fn minimal(bytes: &[u8]) -> bool {
    match bytes {
        [] => true,
        [.., last] if last & 0x7f != 0 => true,
        [.., before, _] => before & 0x80 != 0,
        [_] => false,
    }
}

fn checked(n: Option<i128>) -> Flow<Value> {
    checked_int(n).map(Value::Int)
}

fn checked_int(n: Option<i128>) -> Flow<i128> {
    n.map_or_else(|| unsupported("an int outside i128"), Ok)
}

fn int(n: usize) -> Flow<i128> {
    i128::try_from(n).map_or_else(|_| unsupported("a length outside i128"), Ok)
}

fn index(n: i128) -> Flow<usize> {
    usize::try_from(n).map_or_else(|_| unsupported("an index outside usize"), Ok)
}

fn variant(expr: &Expr) -> String {
    let debug = format!("{expr:?}");
    let end = debug.find([' ', '(', '{']).unwrap_or(debug.len());
    debug[..end].to_string()
}

#[cfg(test)]
mod tests;
