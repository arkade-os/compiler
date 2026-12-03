//! Lowering a function's or constant's AST into a [`Body`], resolving each name where it is
//! written: a local, then a constructor parameter, then a constant, then a file-level name.

use std::collections::HashMap;

use super::body::{
    ArrayLen, Body, BodySourceMap, Expr, ExprId, Key, Local, LocalId, Operator, Place, Res, Root,
    Stmt, StmtId, TapBody, TapCondition, TapOperand, Target, Type,
};
use super::{Arena, DefId, DefKind, FileId, Program};
use crate::diagnostics::Span;
use crate::models::{
    self, ArraySize, AssignmentTarget, ExprKind, Expression, Function, KeyExpr, LocatedStatement,
    NamedTapscript, Parameter, Path, Segment, Statement, TapItem, TypeName, OPERATOR,
    OPERATOR_EXIT_DELAY,
};
use crate::symbols;

/// The body of `function`, a member of `owner` in `file`, whose text is `source`.
pub(super) fn function(
    program: &Program,
    file: FileId,
    source: &str,
    owner: DefId,
    function: &Function,
) -> (Body, BodySourceMap) {
    let mut lowerer = Lowerer::new(program, file, source, owner, !function.is_static);
    let params = lowerer.parameters(&function.parameters);
    let statements = lowerer.statements(&function.statements);
    lowerer.finish(params, Root::Statements(statements))
}

/// The body of a constant of `owner` in `file` whose value is `value`.
pub(super) fn constant(
    program: &Program,
    file: FileId,
    source: &str,
    owner: DefId,
    value: &Expression,
) -> (Body, BodySourceMap) {
    let mut lowerer = Lowerer::new(program, file, source, owner, false);
    let value = lowerer.expr(value);
    lowerer.finish(Vec::new(), Root::Value(value))
}

/// The body of `tapscript`, a member of `owner` in `file`, whose text is `source`.
pub(super) fn tapscript(
    program: &Program,
    file: FileId,
    source: &str,
    owner: DefId,
    tapscript: &NamedTapscript,
) -> TapBody {
    let mut lowerer = Lowerer::new(program, file, source, owner, true);
    let inputs = lowerer.parameters(&tapscript.inputs);
    let conditions = tapscript.items.iter().map(|item| lowerer.condition(item));
    let conditions = conditions.collect();
    TapBody {
        locals: lowerer.locals,
        inputs,
        conditions,
    }
}

struct Lowerer<'a> {
    program: &'a Program,
    file: FileId,
    source: &'a str,
    /// The contract or library the body belongs to.
    owner: DefId,
    /// Whether the body reads constructor parameters, which a static helper cannot.
    stateful: bool,
    /// One frame per enclosing block, the parameters' first.
    scopes: Vec<HashMap<String, LocalId>>,
    exprs: Arena<Expr>,
    stmts: Arena<Stmt>,
    locals: Arena<Local>,
    map: BodySourceMap,
}

impl<'a> Lowerer<'a> {
    fn new(
        program: &'a Program,
        file: FileId,
        source: &'a str,
        owner: DefId,
        stateful: bool,
    ) -> Self {
        Lowerer {
            program,
            file,
            source,
            owner,
            stateful,
            scopes: vec![HashMap::new()],
            exprs: Arena::default(),
            stmts: Arena::default(),
            locals: Arena::default(),
            map: BodySourceMap::default(),
        }
    }

    fn finish(self, params: Vec<LocalId>, root: Root) -> (Body, BodySourceMap) {
        let body = Body {
            exprs: self.exprs,
            stmts: self.stmts,
            locals: self.locals,
            params,
            root,
        };
        (body, self.map)
    }

    fn bind(&mut self, name: &str, ty: Option<Type>, span: Span) -> LocalId {
        let local = self.locals.alloc(Local {
            name: name.to_string(),
            ty,
        });
        self.map.locals.insert(local, span);
        let frame = self.scopes.last_mut().expect("a block frame");
        frame.insert(name.to_string(), local);
        local
    }

    fn parameters(&mut self, parameters: &[Parameter]) -> Vec<LocalId> {
        let bind = |p: &Parameter| {
            let ty = self.ty(&p.param_type);
            self.bind(&p.name, Some(ty), p.span)
        };
        parameters.iter().map(bind).collect()
    }

    fn statements(&mut self, statements: &[LocatedStatement]) -> Vec<StmtId> {
        statements.iter().map(|s| self.statement(s)).collect()
    }

    fn block(&mut self, statements: &[LocatedStatement]) -> Vec<StmtId> {
        self.scopes.push(HashMap::new());
        let block = self.statements(statements);
        self.scopes.pop();
        block
    }

    fn statement(&mut self, located: &LocatedStatement) -> StmtId {
        let int = || Some(Type::Builtin("int".to_string()));
        let stmt = match &located.statement {
            Statement::Call(call) => Stmt::Call(self.expr(call)),
            Statement::Return(value) => Stmt::Return(value.as_ref().map(|v| self.expr(v))),
            Statement::Require(condition) => Stmt::Require {
                condition: self.expr(condition),
                message: located.message.clone(),
            },
            Statement::Declaration {
                name,
                declared_type,
            } => {
                let ty = self.ty(declared_type);
                let local = self.bind(name, Some(ty.clone()), located.names[0]);
                Stmt::Declare { local, ty }
            }
            Statement::LetBinding {
                name,
                declared_type,
                value,
            } => {
                let value = self.expr(value);
                let ty = declared_type.as_ref().map(|ty| self.ty(ty));
                let local = self.bind(name, ty.clone(), located.names[0]);
                Stmt::Let { local, ty, value }
            }
            Statement::VarAssign { target, value } => {
                let start = symbols::name_start(self.source, located.span.start);
                let target = match target {
                    AssignmentTarget::Binding(path) => Target::Place(self.place(path, start)),
                    AssignmentTarget::ArrayIndex { array, index } => Target::ArrayIndex {
                        array: self.place(array, start),
                        index: self.expr(index),
                    },
                    AssignmentTarget::Access(access) => Target::Access(self.expr(access)),
                };
                let value = self.expr(value);
                Stmt::Assign { target, value }
            }
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => Stmt::If {
                condition: self.expr(condition),
                then: self.block(then_body),
                otherwise: else_body.as_ref().map(|body| self.block(body)),
            },
            Statement::ForIn {
                index_var,
                value_var,
                iterable,
                body,
            } => {
                let iterable = self.expr(iterable);
                self.scopes.push(HashMap::new());
                let index = self.bind(index_var, int(), located.names[0]);
                let value = self.bind(value_var, None, located.names[1]);
                let body = self.statements(body);
                self.scopes.pop();
                Stmt::ForIn {
                    index,
                    value,
                    iterable,
                    body,
                }
            }
            Statement::ForCount { count, body } => Stmt::ForCount {
                count: self.expr(count),
                body: self.block(body),
            },
            Statement::ForRange {
                index_var,
                start,
                end,
                body,
            } => {
                let (start, end) = (self.expr(start), self.expr(end));
                self.scopes.push(HashMap::new());
                let index = self.bind(index_var, int(), located.names[0]);
                let body = self.statements(body);
                self.scopes.pop();
                Stmt::ForRange {
                    index,
                    start,
                    end,
                    body,
                }
            }
        };
        let id = self.stmts.alloc(stmt);
        self.map.stmts.insert(id, located.span);
        id
    }

    fn exprs(&mut self, expressions: &[Expression]) -> Vec<ExprId> {
        expressions.iter().map(|e| self.expr(e)).collect()
    }

    fn expr(&mut self, expression: &Expression) -> ExprId {
        let start = symbols::name_start(self.source, expression.span.start);
        let expr = match &expression.kind {
            ExprKind::Name(path) => Expr::Path(self.place(path, start)),
            ExprKind::Literal(value) => Expr::Literal(value.clone()),
            ExprKind::Extracted(_) => unreachable!("only code generation extracts operands"),
            ExprKind::Call { name, args, .. } => Expr::Call {
                function: self.callee(name, start),
                args: self.exprs(args),
            },
            ExprKind::Builtin { builtin, args } => Expr::Builtin {
                builtin,
                args: self.exprs(args),
            },
            ExprKind::IntentInspect {
                path,
                presence_only,
            } => Expr::IntentInspect {
                path: self.expr(path),
                presence_only: *presence_only,
            },
            ExprKind::Tunnel {
                output_index,
                policy,
                exceptions,
            } => Expr::Tunnel {
                output_index: self.expr(output_index),
                policy: policy.each_ref().map(|p| self.expr(p)),
                exceptions: self.exprs(exceptions),
            },
            ExprKind::ArrayLiteral(elements) => Expr::ArrayLiteral(self.exprs(elements)),
            ExprKind::StructLiteral { name, fields } => Expr::StructLiteral {
                ty: name.as_ref().map(|name| {
                    let ty = self.ty(&TypeName::Named(name.clone()));
                    if let Type::Struct(res) = ty {
                        self.record(start, name, res);
                    }
                    ty
                }),
                fields: fields
                    .iter()
                    .map(|(field, value)| (field.clone(), self.expr(value)))
                    .collect(),
            },
            ExprKind::FieldAccess { value, field } => Expr::FieldAccess {
                value: self.expr(value),
                field: field.clone(),
            },
            ExprKind::IndexAccess { value, index } => Expr::IndexAccess {
                value: self.expr(value),
                index: self.expr(index),
            },
            ExprKind::ArrayIndex { array, index } => Expr::ArrayIndex {
                array: self.place(array, start),
                index: self.expr(index),
            },
            ExprKind::This(property) => Expr::This(*property),
            ExprKind::AssetLookup {
                source,
                index,
                asset_id,
            } => Expr::AssetLookup {
                source: source.clone(),
                index: self.expr(index),
                asset_id: self.expr(asset_id),
            },
            ExprKind::AssetHas {
                source,
                index,
                asset_id,
            } => Expr::AssetHas {
                source: source.clone(),
                index: self.expr(index),
                asset_id: self.expr(asset_id),
            },
            ExprKind::AssetTryLookup {
                source,
                index,
                asset_id,
            } => Expr::AssetTryLookup {
                source: source.clone(),
                index: self.expr(index),
                asset_id: self.expr(asset_id),
            },
            ExprKind::AssetCount { source, index } => Expr::AssetCount {
                source: source.clone(),
                index: self.expr(index),
            },
            ExprKind::AssetAt {
                source,
                io_index,
                asset_index,
                property,
            } => Expr::AssetAt {
                source: source.clone(),
                io_index: self.expr(io_index),
                asset_index: self.expr(asset_index),
                property: *property,
            },
            ExprKind::TxIntrospection { property } => Expr::TxIntrospection(*property),
            ExprKind::InputIntrospection { index, property } => Expr::InputIntrospection {
                index: self.expr(index),
                property: *property,
            },
            ExprKind::OutputIntrospection { index, property } => Expr::OutputIntrospection {
                index: self.expr(index),
                property: *property,
            },
            ExprKind::BinaryOp { left, op, right } => Expr::BinaryOp {
                left: self.expr(left),
                op: *op,
                right: self.expr(right),
            },
            ExprKind::GroupLookup { asset_id } => Expr::GroupLookup {
                asset_id: self.expr(asset_id),
            },
            ExprKind::GroupHas { asset_id } => Expr::GroupHas {
                asset_id: self.expr(asset_id),
            },
            ExprKind::AssetGroupAt { index } => Expr::AssetGroupAt {
                index: self.expr(index),
            },
            ExprKind::GroupProperty { group, property } => Expr::GroupProperty {
                group: self.expr(group),
                property: *property,
            },
            // `Lib.controlIs(id)` calls a library's `controlIs`, not an asset group's.
            ExprKind::GroupControlIs { group, asset_id } => match self.declaration(group) {
                Some(_) => Expr::Call {
                    function: self.callee(symbols::spelled(self.source, start), start),
                    args: vec![self.expr(asset_id)],
                },
                None => Expr::GroupControlIs {
                    group: self.expr(group),
                    asset_id: self.expr(asset_id),
                },
            },
            ExprKind::AssetGroupsLength => Expr::AssetGroupsLength,
            ExprKind::GroupIOAccess {
                group,
                io_index,
                source,
                property,
            } => Expr::GroupIoAccess {
                group: self.expr(group),
                io_index: self.expr(io_index),
                source: source.clone(),
                property: *property,
            },
            ExprKind::Unary { op, value } => Expr::Unary {
                op: *op,
                value: self.expr(value),
            },
            ExprKind::ContractInstance {
                contract_name,
                args,
            } => {
                let contract = self.global(contract_name);
                let name_start = symbols::name_start(self.source, start + "new".len());
                self.record(name_start, contract_name, contract);
                Expr::ContractInstance {
                    contract,
                    args: self.exprs(args),
                }
            }
            ExprKind::Cast { target, data } => Expr::Cast {
                target: target.clone(),
                data: self.expr(data),
            },
            ExprKind::PacketInspect {
                packet_type,
                presence_only,
            } => Expr::PacketInspect {
                packet_type: self.expr(packet_type),
                presence_only: *presence_only,
            },
            ExprKind::InputPacketInspect {
                index,
                packet_type,
                presence_only,
            } => Expr::InputPacketInspect {
                index: self.expr(index),
                packet_type: self.expr(packet_type),
                presence_only: *presence_only,
            },
        };
        let id = self.exprs.alloc(expr);
        self.map.exprs.insert(id, expression.span);
        id
    }

    fn ty(&mut self, ty: &TypeName) -> Type {
        match ty {
            TypeName::Named(name)
                if models::is_builtin_type(name) || models::is_builtin_struct(name) =>
            {
                Type::Builtin(name.clone())
            }
            TypeName::Named(name) => Type::Struct(self.global(name)),
            TypeName::Array(element, size) => {
                let len = match size {
                    ArraySize::Fixed(len) => ArrayLen::Fixed(*len),
                    ArraySize::Const(name) => {
                        let path = Path::from_key(name);
                        let root = self.value(&path.root);
                        let constant = self.constant_of(root, &path);
                        ArrayLen::Const(constant.map_or(root, |(_, constant)| constant))
                    }
                };
                Type::Array(Box::new(self.ty(element)), len)
            }
        }
    }

    /// The place `path`, spelled at `start`, reads, recording the names it spells.
    fn place(&mut self, path: &Path, start: usize) -> Place {
        let root = self.value(&path.root);
        self.record(start, &path.root, root);
        match self.constant_of(root, path) {
            Some((member, constant)) => {
                self.record(start + path.root.len() + 1, member, constant);
                let segments = path.segments[1..].to_vec();
                Place {
                    res: constant,
                    segments,
                }
            }
            None => Place {
                res: root,
                segments: path.segments.clone(),
            },
        }
    }

    /// For `Lib.C`, whose `root` is a contract or library, the member `C` and the constant it
    /// names.
    fn constant_of<'p>(&self, root: Res, path: &'p Path) -> Option<(&'p str, Res)> {
        let (Res::Def(owner), Some(Segment::Field(member))) = (root, path.segments.first()) else {
            return None;
        };
        if !self.is_contract(owner) {
            return None;
        }
        let constant = self.program.member(owner, DefKind::Constant, member);
        Some((member.as_str(), constant.into()))
    }

    fn value(&self, name: &str) -> Res {
        if let Some(&local) = self.scopes.iter().rev().find_map(|frame| frame.get(name)) {
            return Res::Local(local);
        }
        let member = |kind| self.program.member(self.owner, kind, name);
        let parameter = self.stateful.then(|| member(DefKind::Parameter)).flatten();
        match (parameter.or_else(|| member(DefKind::Constant)), name) {
            (Some(def), _) => Res::Def(def),
            (None, OPERATOR) => Res::Operator(Operator::Key),
            (None, OPERATOR_EXIT_DELAY) => Res::Operator(Operator::ExitDelay),
            (None, _) => self.global(name),
        }
    }

    fn condition(&self, item: &TapItem) -> TapCondition {
        match item {
            TapItem::Hash {
                hash_fn,
                preimage,
                hash,
            } => TapCondition::Hash {
                hash_fn: hash_fn.clone(),
                preimage: self.tap_place(preimage),
                hash: self.operand(hash),
            },
            TapItem::Older { value, unit } => TapCondition::Older {
                value: self.operand(value),
                unit: *unit,
            },
            TapItem::After { value, unit } => TapCondition::After {
                value: self.operand(value),
                unit: *unit,
            },
            TapItem::Sig { keys, sigs } => TapCondition::Sig {
                keys: keys.iter().map(|key| self.key(key)).collect(),
                sigs: sigs.iter().map(|sig| self.tap_place(sig)).collect(),
            },
        }
    }

    fn operand(&self, operand: &models::TapOperand) -> TapOperand {
        match operand {
            models::TapOperand::Literal(value) => TapOperand::Literal(value.clone()),
            models::TapOperand::Name(path) => TapOperand::Place(self.tap_place(path)),
        }
    }

    fn key(&self, key: &KeyExpr) -> Key {
        match key {
            KeyExpr::Ident(path) => Key::Place(self.tap_place(path)),
            KeyExpr::Literal(key) => Key::Literal(key.clone()),
            KeyExpr::Tweak { base, func } => Key::Tweak {
                base: self.value(base),
                function: self
                    .program
                    .member(self.owner, DefKind::Function, func)
                    .into(),
            },
        }
    }

    /// The place a tapscript operand reads; operands have no spans, so no names are recorded.
    fn tap_place(&self, path: &Path) -> Place {
        Place {
            res: self.value(&path.root),
            segments: path.segments.clone(),
        }
    }

    fn global(&self, name: &str) -> Res {
        let scope = &self.program.files[self.file].scope;
        scope.get(name).copied().into()
    }

    fn is_contract(&self, def: DefId) -> bool {
        matches!(
            self.program.defs[def].kind,
            DefKind::Contract | DefKind::Library
        )
    }

    /// The contract or library a bare name `expression` names.
    fn declaration(&self, expression: &Expression) -> Option<DefId> {
        match &expression.kind {
            ExprKind::Name(path) if path.segments.is_empty() => match self.value(&path.root) {
                Res::Def(def) if self.is_contract(def) => Some(def),
                _ => None,
            },
            _ => None,
        }
    }

    /// The function `name`, as `f` or `Owner.f`, spelled at `start`, recording each name.
    fn callee(&mut self, name: &str, start: usize) -> Res {
        let (owner, member, member_start) = match name.split_once('.') {
            Some((owner, member)) => {
                let res = self.global(owner);
                self.record(start, owner, res);
                (res, member, start + owner.len() + 1)
            }
            None => (Res::Def(self.owner), name, start),
        };
        let function = match owner {
            Res::Def(owner) => self.program.member(owner, DefKind::Function, member).into(),
            _ => Res::Err,
        };
        self.record(member_start, member, function);
        function
    }

    fn record(&mut self, start: usize, name: &str, res: Res) {
        let end = start + name.len();
        self.map.names.push((Span { start, end }, res));
    }
}
