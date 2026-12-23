//! Lowering a function's or constant's AST into a [`Body`], resolving each name where it is
//! written: a local, then a constructor parameter, then a constant, then a file-level name.

use std::collections::HashMap;

use super::body::{
    ArrayLen, Body, BodySourceMap, Expr, ExprId, Key, Local, LocalId, Operator, Place, Res, Root,
    Stmt, StmtId, TapBody, TapCheck, TapRequire, Target, TypeRef,
};
use super::{DefId, DefKind, FileId, Program, SuperTarget};
use crate::diagnostics::Span;
use crate::front::syntax::ast;
use crate::front::syntax::ast::{
    AssignmentTarget, ExprKind, Expression, Function, LocatedStatement, NamedTapscript, Parameter,
    Path, Segment, Statement, TapKey,
};
use crate::language::builtins::{OPERATOR, OPERATOR_EXIT_DELAY};
use crate::language::types::{ArraySize, TypeName};
use crate::support::arena::Arena;

/// The body of `function`, defined as `def` in `owner` of `file`.
pub(super) fn function(
    program: &Program,
    file: FileId,
    owner: DefId,
    def: DefId,
    function: &Function,
) -> (Body, BodySourceMap) {
    let mut lowerer = Lowerer::new(program, file, Some(owner), Some(def), !function.is_static);
    let params = lowerer.parameters(&function.parameters);
    let statements = lowerer.statements(&function.statements);
    lowerer.map.declaration = function.declaration;
    lowerer.finish(params, Root::Statements(statements))
}

/// The body of `value`, a constant's value or a base argument in `owner` of `file`, which reads
/// constructor parameters when `stateful`.
pub(super) fn value(
    program: &Program,
    file: FileId,
    owner: DefId,
    value: &Expression,
    stateful: bool,
) -> (Body, BodySourceMap) {
    let mut lowerer = Lowerer::new(program, file, Some(owner), None, stateful);
    let value = lowerer.expr(value);
    lowerer.finish(Vec::new(), Root::Value(value))
}

/// The type `ty` declares in `file`, whose contract or library, if any, is `owner`.
pub(super) fn declared_type(
    program: &Program,
    file: FileId,
    owner: Option<DefId>,
    ty: &TypeName,
) -> TypeRef {
    Lowerer::new(program, file, owner, None, false).ty(ty)
}

/// The body of `tapscript`, a member of `owner` in `file`.
pub(super) fn tapscript(
    program: &Program,
    file: FileId,
    owner: DefId,
    tapscript: &NamedTapscript,
) -> (TapBody, BodySourceMap) {
    let mut lowerer = Lowerer::new(program, file, Some(owner), None, true);
    let inputs = lowerer.parameters(&tapscript.inputs);
    let requires = tapscript.requires.iter().map(|require| TapRequire {
        check: lowerer.check(&require.check),
        message: require.message.clone(),
    });
    let requires = requires.collect();
    lowerer.map.requires = tapscript.requires.iter().map(|r| r.span).collect();
    lowerer.map.declaration = tapscript.declaration;
    let body = TapBody {
        exprs: lowerer.exprs,
        locals: lowerer.locals,
        inputs,
        requires,
    };
    (body, lowerer.map)
}

struct Lowerer<'a> {
    program: &'a Program,
    file: FileId,
    /// The contract or library the body belongs to; a file of structs alone has none.
    owner: Option<DefId>,
    /// The enclosing function, for resolving `super.<fn>(...)`.
    function: Option<DefId>,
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
        owner: Option<DefId>,
        function: Option<DefId>,
        stateful: bool,
    ) -> Self {
        Lowerer {
            program,
            file,
            owner,
            function,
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

    fn bind(&mut self, name: &str, ty: Option<TypeRef>, span: Span) -> LocalId {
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
            let local = self.bind(&p.name, Some(ty), p.span);
            self.map.types.insert(local, p.param_type.clone());
            local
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
        let int = || Some(TypeRef::Builtin("int".to_string()));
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
                self.map.types.insert(local, declared_type.clone());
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
                self.map
                    .types
                    .extend(declared_type.clone().map(|written| (local, written)));
                Stmt::Let { local, ty, value }
            }
            Statement::VarAssign { target, value } => {
                let target = match target {
                    AssignmentTarget::Binding(path) => {
                        Target::Place(self.place(path, &located.names))
                    }
                    AssignmentTarget::ArrayIndex { array, index } => Target::ArrayIndex {
                        array: self.place(array, &located.names),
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
        if !located.branches.is_empty() {
            self.map.branches.insert(id, located.branches.clone());
        }
        id
    }

    fn exprs(&mut self, expressions: &[Expression]) -> Vec<ExprId> {
        expressions.iter().map(|e| self.expr(e)).collect()
    }

    fn expr(&mut self, expression: &Expression) -> ExprId {
        let names = &expression.name_spans[..];
        let expr = match &expression.kind {
            ExprKind::Name(path) => Expr::Path(self.place(path, names)),
            ExprKind::Literal(value) => Expr::Literal(value.clone()),
            ExprKind::Extracted(_) => unreachable!("only code generation extracts operands"),
            ExprKind::Call { name, args, .. } => Expr::Call {
                function: self.callee(name, names),
                name: name.clone(),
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
                name: name.clone(),
                ty: name.as_ref().map(|name| {
                    let ty = self.ty(&TypeName::Named(name.clone()));
                    if let TypeRef::Struct(res) = ty {
                        self.record(names.first(), res);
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
                array: self.place(array, names),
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
                Some(_) => {
                    let name = format!("{}.controlIs", group.source_text());
                    let names = [&group.name_spans[..], names].concat();
                    Expr::Call {
                        function: self.callee(&name, &names),
                        name,
                        args: vec![self.expr(asset_id)],
                    }
                }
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
                self.record(names.first(), contract);
                Expr::ContractInstance {
                    contract,
                    name: contract_name.clone(),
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

    fn ty(&mut self, ty: &TypeName) -> TypeRef {
        match ty {
            TypeName::Named(name) if ast::is_builtin_type(name) || ast::is_builtin_struct(name) => {
                TypeRef::Builtin(name.clone())
            }
            TypeName::Named(name) => TypeRef::Struct(self.global(name)),
            TypeName::Array(element, size) => {
                let len = match size {
                    ArraySize::Fixed(len) => ArrayLen::Fixed(*len),
                    ArraySize::Const(name) => {
                        let path = Path::from_key(name);
                        let root = self.value(&path.root);
                        ArrayLen::Const(self.constant_of(root, &path).unwrap_or(root))
                    }
                };
                TypeRef::Array(Box::new(self.ty(element)), len)
            }
        }
    }

    /// The place `path`, whose identifiers are at `names`, reads, recording what they name.
    fn place(&mut self, path: &Path, names: &[Span]) -> Place {
        let root = self.value(&path.root);
        self.record(names.first(), root);
        match self.constant_of(root, path) {
            Some(constant) => {
                self.record(names.get(1), constant);
                let segments = path.segments[1..].to_vec();
                Place {
                    res: constant,
                    written: path.clone(),
                    segments,
                }
            }
            None => Place {
                res: root,
                written: path.clone(),
                segments: path.segments.clone(),
            },
        }
    }

    /// For `Lib.C`, whose `root` is a contract or library, the constant `C` names.
    fn constant_of(&self, root: Res, path: &Path) -> Option<Res> {
        let (Res::Def(owner), Some(Segment::Field(member))) = (root, path.segments.first()) else {
            return None;
        };
        if !self.is_contract(owner) {
            return None;
        }
        let constant = self.program.member(owner, DefKind::Constant, member);
        Some(constant.into())
    }

    fn value(&self, name: &str) -> Res {
        if let Some(&local) = self.scopes.iter().rev().find_map(|frame| frame.get(name)) {
            return Res::Local(local);
        }
        let member = |kind| self.member(kind, name);
        let parameter = self.stateful.then(|| member(DefKind::Parameter)).flatten();
        // No constructor parameter or constant may take the operator's names.
        match (name, parameter.or_else(|| member(DefKind::Constant))) {
            (OPERATOR, _) => Res::Operator(Operator::Key),
            (OPERATOR_EXIT_DELAY, _) => Res::Operator(Operator::ExitDelay),
            (_, Some(def)) => Res::Def(def),
            (_, None) => self.global(name),
        }
    }

    fn check(&mut self, check: &ast::TapCheck) -> TapCheck {
        match check {
            ast::TapCheck::Hash {
                hash_fn,
                preimage,
                hash,
            } => TapCheck::Hash {
                hash_fn: hash_fn.clone(),
                preimage: self.expr(preimage),
                hash: self.expr(hash),
            },
            ast::TapCheck::Timelock {
                relative,
                value,
                unit,
            } => TapCheck::Timelock {
                relative: *relative,
                value: self.expr(value),
                unit: *unit,
            },
            ast::TapCheck::Sig { keys, sigs } => TapCheck::Sig {
                keys: keys.iter().map(|key| self.key(key)).collect(),
                sigs: self.exprs(sigs),
            },
        }
    }

    fn key(&mut self, key: &TapKey) -> Key {
        match key {
            TapKey::Binding(binding) => Key::Expr(self.expr(binding)),
            TapKey::Tweak { base, func, names } => {
                let base = self.place(&Path::new(base), names);
                let function = self.member(DefKind::Function, func);
                let function = function.into();
                self.record(names.get(1), function);
                Key::Tweak {
                    base,
                    name: func.clone(),
                    function,
                }
            }
        }
    }

    /// `kind` named `name` in the owner: its own member, else one it inherits.
    fn member(&self, kind: DefKind, name: &str) -> Option<DefId> {
        let owner = self.owner?;
        let own = self.program.member(owner, kind, name);
        own.or_else(|| self.program.inherited_member(owner, kind, name))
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

    /// The function `name`, as `f`, `Owner.f` or `super.f` with identifiers at `names`, recording
    /// what each names.
    fn callee(&mut self, name: &str, names: &[Span]) -> Res {
        let function = match name.split_once('.') {
            Some(("super", member)) => {
                let target = self.function.and_then(|caller| {
                    match self.program.resolve_super(caller, member) {
                        SuperTarget::Resolved(def) => Some(def),
                        _ => None,
                    }
                });
                if let Some(def) = target {
                    self.record(names.first(), Res::Def(self.program.owner(def)));
                }
                target
            }
            Some((owner, member)) => {
                let res = self.global(owner);
                self.record(names.first(), res);
                match res {
                    Res::Def(owner) => self.program.member(owner, DefKind::Function, member),
                    _ => None,
                }
            }
            // A test contract also calls by name the helpers of its bases it does not inherit.
            // ponytail: of two with one name, the later in its ancestry wins silently; report the
            // clash if tests trip over it.
            None => self.member(DefKind::Function, name).or_else(|| {
                let owner = self.owner?;
                let bases = self.program.ancestry(owner).into_iter().rev();
                bases
                    .filter_map(|base| self.program.member(base, DefKind::Function, name))
                    .find(|&helper| self.program.test_reaches(owner, helper))
            }),
        };
        let function = function.into();
        self.record(names.last(), function);
        function
    }

    /// Record that the identifier at `span`, if the parser kept it, names `res`.
    fn record(&mut self, span: Option<&Span>, res: Res) {
        self.map.names.extend(span.map(|&span| (span, res)));
    }
}
