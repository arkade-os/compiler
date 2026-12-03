//! Typing a function body: the type of each expression and local, in a table beside the body.
//! An array or unnamed struct literal takes the type its position expects.

use std::collections::HashMap;

use super::body::{Body, Expr, ExprId, LocalId, Place, Res, Root, Stmt, StmtId, Target};
use super::ty::Ty;
use super::{DefId, DefKind, Program};
use crate::models::Segment;
use crate::operators::{BinaryOperator, OperatorClass, UnaryOperator};
use crate::properties::GroupProperty;
use crate::types;

#[derive(Default)]
pub(crate) struct Types {
    pub(crate) exprs: HashMap<ExprId, Ty>,
    pub(crate) locals: HashMap<LocalId, Ty>,
}

/// The types in `body`, the body of the function `function`.
pub(crate) fn function(program: &Program, function: DefId, body: &Body) -> Types {
    let mut typeck = Typeck {
        program,
        body,
        result: program.types.get(&function).map(|ty| program.ty(ty)),
        types: Types::default(),
    };
    for &param in &body.params {
        let ty = body.locals[param].ty.as_ref();
        let ty = ty.map_or(Ty::Unknown, |ty| program.ty(ty));
        typeck.types.locals.insert(param, ty);
    }
    if let Root::Statements(statements) = &body.root {
        typeck.statements(statements);
    }
    typeck.types
}

struct Typeck<'a> {
    program: &'a Program,
    body: &'a Body,
    /// The type the function returns.
    result: Option<Ty>,
    types: Types,
}

impl Typeck<'_> {
    fn ty(&self, expr: ExprId) -> Ty {
        self.types.exprs.get(&expr).cloned().unwrap_or(Ty::Unknown)
    }

    fn declared(&self, local: LocalId) -> Option<Ty> {
        let ty = self.body.locals[local].ty.as_ref()?;
        Some(self.program.ty(ty))
    }

    fn statements(&mut self, statements: &[StmtId]) {
        for &statement in statements {
            self.statement(statement);
        }
    }

    fn statement(&mut self, statement: StmtId) {
        let body = self.body;
        match &body.stmts[statement] {
            Stmt::Call(value) => self.expr(*value),
            Stmt::Require { condition, .. } => self.expr(*condition),
            Stmt::Return(value) => {
                if let Some(value) = *value {
                    self.expr(value);
                    if let Some(result) = self.result.clone() {
                        self.expect(value, &result);
                    }
                }
            }
            Stmt::Declare { local, .. } => {
                let ty = self.declared(*local).unwrap_or(Ty::Unknown);
                self.types.locals.insert(*local, ty);
            }
            Stmt::Let { local, value, .. } => {
                self.expr(*value);
                let ty = match self.declared(*local) {
                    Some(declared) => {
                        self.expect(*value, &declared);
                        declared
                    }
                    // A void initializer leaves no stack value to bind.
                    None => match self.ty(*value) {
                        Ty::Void => Ty::Unknown,
                        ty => ty,
                    },
                };
                self.types.locals.insert(*local, ty);
            }
            Stmt::Assign { target, value } => {
                let target = match target {
                    Target::Place(place) => self.place(place),
                    Target::ArrayIndex { array, index } => {
                        self.expr(*index);
                        self.place(array).element()
                    }
                    Target::Access(access) => {
                        self.expr(*access);
                        self.ty(*access)
                    }
                };
                self.expr(*value);
                self.expect(*value, &target);
            }
            Stmt::If {
                condition,
                then,
                otherwise,
            } => {
                self.expr(*condition);
                self.statements(then);
                self.statements(otherwise.as_deref().unwrap_or_default());
            }
            Stmt::ForIn {
                index,
                value,
                iterable,
                body,
            } => {
                self.expr(*iterable);
                // Expecting its own type gives a literal's later elements the first one's type.
                self.expect(*iterable, &self.ty(*iterable));
                self.types.locals.insert(*index, Ty::Int);
                let element = self.ty(*iterable).element();
                self.types.locals.insert(*value, element);
                self.statements(body);
            }
            Stmt::ForCount { count, body } => {
                self.expr(*count);
                self.statements(body);
            }
            Stmt::ForRange {
                index,
                start,
                end,
                body,
            } => {
                self.expr(*start);
                self.expr(*end);
                self.types.locals.insert(*index, Ty::Int);
                self.statements(body);
            }
        }
    }

    fn expr(&mut self, expr: ExprId) {
        let body = self.body;
        for child in body.exprs[expr].children() {
            self.expr(child);
        }
        let node = &body.exprs[expr];
        if let Expr::BinaryOp { left, op, right } = node {
            self.type_compared_literal(*left, *op, *right);
        }
        self.expect_operands(node);
        let ty = self.infer(node, expr);
        self.types.exprs.insert(expr, ty.clone());
        if matches!(node, Expr::StructLiteral { ty: Some(_), .. }) {
            self.expect(expr, &ty);
        }
    }

    fn expect_operands(&mut self, node: &Expr) {
        match node {
            Expr::Call {
                function: Res::Def(function),
                args,
            } => {
                let params = self.program.bodies.get(function).map(|(body, _)| body);
                let params = params.into_iter().flat_map(|body| {
                    let ty = |&param: &LocalId| body.locals[param].ty.as_ref();
                    body.params.iter().map(ty)
                });
                for (&arg, param) in args.iter().zip(params) {
                    if let Some(param) = param {
                        self.expect(arg, &self.program.ty(param));
                    }
                }
            }
            Expr::Builtin { builtin, args } => {
                for (&arg, (_, param)) in args.iter().zip(builtin.params) {
                    // `T[]` accepts any length; `expect` replaces this 0 with the operand's length.
                    let ty = match param.strip_suffix("[]") {
                        Some(element) => Ty::Array(Box::new(Ty::parse(element)), 0),
                        None => Ty::parse(param),
                    };
                    self.expect(arg, &ty);
                }
            }
            Expr::AssetLookup { asset_id, .. }
            | Expr::AssetHas { asset_id, .. }
            | Expr::AssetTryLookup { asset_id, .. }
            | Expr::GroupLookup { asset_id }
            | Expr::GroupHas { asset_id }
            | Expr::GroupControlIs { asset_id, .. } => {
                self.expect(*asset_id, &Ty::Builtin("AssetId".to_string()))
            }
            _ => {}
        }
    }

    /// Give an unnamed struct literal or an array literal `ty`, the type it is checked against,
    /// and the literals nested in it their field or element types; an array literal already
    /// typed from its first element keeps that type.
    fn expect(&mut self, value: ExprId, ty: &Ty) {
        let body = self.body;
        match (&body.exprs[value], ty) {
            (Expr::ArrayLiteral(elements), Ty::Array(element, _)) => {
                for &value in elements {
                    self.expect(value, element);
                }
                if !self.ty(value).is_resolved() {
                    let array = Ty::Array(element.clone(), elements.len());
                    self.types.exprs.insert(value, array);
                }
            }
            (Expr::StructLiteral { ty: own, fields }, Ty::Struct(_) | Ty::Builtin(_)) => {
                let own = own.as_ref().map(|own| self.program.ty(own));
                let struct_ty = own.unwrap_or_else(|| ty.clone());
                for (field, value) in fields {
                    let field_ty = self.program.field_ty(&struct_ty, field);
                    if field_ty != Ty::Unknown {
                        self.expect(*value, &field_ty);
                    }
                }
                if self.ty(value) == Ty::Unknown {
                    self.types.exprs.insert(value, ty.clone());
                }
            }
            _ => {}
        }
    }

    /// An unnamed struct literal or an array literal takes the resolved type of the value it is
    /// tested for equality with; two literals keep their own types.
    fn type_compared_literal(&mut self, left: ExprId, op: BinaryOperator, right: ExprId) {
        if op.class() != OperatorClass::Equality {
            return;
        }
        let literal = |e: ExprId| {
            matches!(
                self.body.exprs[e],
                Expr::ArrayLiteral(_) | Expr::StructLiteral { .. }
            )
        };
        let typed_by = |value: ExprId, peer: ExprId| {
            let peer_ty = self.ty(peer);
            match (&self.body.exprs[value], &peer_ty) {
                _ if literal(peer) || !peer_ty.is_resolved() => None,
                (Expr::ArrayLiteral(elements), Ty::Array(element, _)) => {
                    Some(Ty::Array(element.clone(), elements.len()))
                }
                (Expr::StructLiteral { ty: None, .. }, Ty::Struct(_) | Ty::Builtin(_)) => {
                    Some(peer_ty.clone())
                }
                _ => None,
            }
        };
        let typed = match typed_by(left, right) {
            Some(ty) => Some((left, ty)),
            None => typed_by(right, left).map(|ty| (right, ty)),
        };
        if let Some((value, ty)) = typed {
            self.types.exprs.insert(value, ty.clone());
            self.expect(value, &ty);
        }
    }

    /// The type of the value `place` reads.
    fn place(&self, place: &Place) -> Ty {
        let mut ty = match place.res {
            Res::Local(local) => self.types.locals.get(&local).cloned(),
            // A constant reads as its value, so a sized literal keeps its width.
            Res::Def(def) if self.program.defs[def].kind == DefKind::Constant => {
                Some(self.program.constant_ty(def))
            }
            Res::Def(def) if self.program.defs[def].kind == DefKind::Parameter => {
                Some(self.program.def_ty(def))
            }
            Res::Operator(super::body::Operator::Key) => Some(Ty::Pubkey),
            Res::Operator(super::body::Operator::ExitDelay) => Some(Ty::Int),
            _ => None,
        }
        .unwrap_or(Ty::Unknown);
        let mut segments = place.segments.iter().peekable();
        while let Some(segment) = segments.next() {
            ty = match (segment, &ty) {
                (Segment::Index(_), _) => ty.element(),
                // `g.inputs.length`
                (Segment::Field(io), Ty::AssetGroup) if types::group_io_source(io).is_some() => {
                    match segments.next() {
                        Some(Segment::Field(length)) if length == "length" => Ty::Int,
                        _ => Ty::Unknown,
                    }
                }
                (Segment::Field(field), _) => self.member(&ty, field),
            };
        }
        ty
    }

    /// The type of `field` read from a value of type `ty`: a struct's field, an asset group's
    /// property, or the length of an array or bytes.
    fn member(&self, ty: &Ty, field: &str) -> Ty {
        match ty {
            Ty::AssetGroup => GroupProperty::from_name(field)
                .map_or(Ty::Unknown, |property| Ty::parse(property.value_type())),
            Ty::Array(..) if field == "length" => Ty::Int,
            ty if ty.is_bytes_like() && field == "length" => Ty::Int,
            ty => self.program.field_ty(ty, field),
        }
    }

    fn infer(&self, node: &Expr, expr: ExprId) -> Ty {
        match node {
            Expr::Path(place) => self.place(place),
            Expr::Literal(value) if matches!(value.as_str(), "true" | "false") => Ty::Bool,
            Expr::Literal(value) if value.starts_with("0x") => Ty::of_width(self.width(expr)),
            Expr::Literal(_) => Ty::Int,
            Expr::Call { function, .. } => match function {
                Res::Def(function) if self.program.types.contains_key(function) => {
                    self.program.def_ty(*function)
                }
                Res::Def(_) => Ty::Void,
                _ => Ty::Unknown,
            },
            Expr::Builtin { builtin, .. } => Ty::parse(builtin.result),
            Expr::ArrayLiteral(elements) => {
                let first = elements.first().map_or(Ty::Unknown, |&e| self.ty(e));
                Ty::Array(Box::new(first), elements.len())
            }
            // An unnamed literal keeps the type it is checked against.
            Expr::StructLiteral { ty, .. } => match ty {
                Some(ty) => self.program.ty(ty),
                None => self.ty(expr),
            },
            Expr::FieldAccess { value, field } => match &self.body.exprs[*value] {
                // `tx.assetGroups[k].inputs.length`
                Expr::FieldAccess {
                    value: group,
                    field: io,
                } if field == "length"
                    && self.ty(*group) == Ty::AssetGroup
                    && types::group_io_source(io).is_some() =>
                {
                    Ty::Int
                }
                _ => self.member(&self.ty(*value), field),
            },
            Expr::IndexAccess { value, .. } => match &self.body.exprs[*value] {
                // `gs[i].inputs[j]`
                Expr::FieldAccess {
                    value: group,
                    field,
                } if self.ty(*group) == Ty::AssetGroup => types::group_io_source(field)
                    .map_or(Ty::Unknown, |io| Ty::parse(io.record_type())),
                _ => self.ty(*value).element(),
            },
            Expr::ArrayIndex { array, .. } => {
                // `g.inputs[j]`
                let (last, base) = array.segments.split_last().unzip();
                let base = base.map(|base| Place {
                    res: array.res,
                    segments: base.to_vec(),
                });
                match (last, base) {
                    (Some(Segment::Field(io)), Some(base))
                        if types::group_io_source(io).is_some()
                            && self.place(&base) == Ty::AssetGroup =>
                    {
                        types::group_io_source(io)
                            .map_or(Ty::Unknown, |io| Ty::parse(io.record_type()))
                    }
                    _ => self.place(array).element(),
                }
            }
            Expr::This(property) => Ty::parse(property.value_type()),
            Expr::TxIntrospection(property) => Ty::parse(property.value_type()),
            Expr::InputIntrospection { property, .. } => Ty::parse(property.value_type()),
            Expr::OutputIntrospection { property, .. } => Ty::parse(property.value_type()),
            Expr::AssetLookup { .. } | Expr::AssetCount { .. } | Expr::AssetGroupsLength => Ty::Int,
            Expr::AssetHas { .. } | Expr::GroupHas { .. } | Expr::GroupControlIs { .. } => Ty::Bool,
            Expr::AssetTryLookup { .. } => Ty::Builtin("AssetLookup".to_string()),
            Expr::AssetAt { property, .. } => {
                Ty::parse(property.map_or("AssetEntry", |p| p.value_type()))
            }
            Expr::GroupLookup { .. } | Expr::AssetGroupAt { .. } => Ty::AssetGroup,
            Expr::GroupProperty { property, .. } => Ty::parse(property.value_type()),
            Expr::GroupIoAccess {
                source, property, ..
            } => Ty::parse(property.map_or(source.record_type(), |p| p.value_type())),
            Expr::Unary {
                op: UnaryOperator::Invert,
                ..
            } => Ty::of_width(self.width(expr)),
            Expr::Unary { op, .. } => Ty::parse(op.operand_type()),
            Expr::Tunnel { .. } => Ty::Bool,
            Expr::ContractInstance { .. } => Ty::Builtin("ScriptPubKey".to_string()),
            Expr::Cast { target, .. } => Ty::parse(target),
            Expr::PacketInspect { presence_only, .. }
            | Expr::InputPacketInspect { presence_only, .. }
            | Expr::IntentInspect { presence_only, .. } => match presence_only {
                true => Ty::Bool,
                false => Ty::Bytes,
            },
            Expr::BinaryOp { left, op, right } => match op.class() {
                // Bytes-like `+` is concatenation.
                OperatorClass::Arithmetic
                    if *op == BinaryOperator::Add
                        && (self.ty(*left).is_bytes_like() || self.ty(*right).is_bytes_like()) =>
                {
                    Ty::Bytes
                }
                OperatorClass::Arithmetic | OperatorClass::Shift => Ty::Int,
                OperatorClass::Bytewise => Ty::of_width(self.width(expr)),
                OperatorClass::Ordering | OperatorClass::Equality | OperatorClass::Logical => {
                    Ty::Bool
                }
            },
        }
    }

    /// The width `expr` has in bytes when it is known statically.
    fn width(&self, expr: ExprId) -> Option<usize> {
        match &self.body.exprs[expr] {
            Expr::Literal(value) if value.starts_with("0x") => Some((value.len() - 2) / 2),
            // Bytewise operands share one length, so either side's known width is the result's.
            Expr::BinaryOp { left, op, right } if op.class() == OperatorClass::Bytewise => {
                self.width(*left).or_else(|| self.width(*right))
            }
            Expr::Unary {
                op: UnaryOperator::Invert,
                value,
            } => self.width(*value),
            _ => self.ty(expr).width(),
        }
    }
}
