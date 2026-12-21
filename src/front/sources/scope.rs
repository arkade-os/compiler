//! The names a file uses that its imports cannot give it: unknown types, contracts and
//! constants, helpers a library does not lend, and bindings that take a contract's name.

use std::collections::{HashMap, HashSet};
use std::result;

use super::{LoadError, Unlisted};
use crate::diagnostics::Span;
use crate::front::program::body::{
    ArrayLen, Body, BodySourceMap, Expr, ExprId, Res, Stmt, StmtId, TypeRef,
};
use crate::front::program::{DefId, DefKind, FileId, Program, SuperTarget};
use crate::front::syntax::ast;
use crate::front::types::typeck::Types;
use crate::front::Error;
use crate::language::constants::ConstantError;
use crate::language::types::{ArkType, ArraySize, TypeName};

type Result<T = (), E = Error> = result::Result<T, E>;

pub(super) fn check(
    program: &Program,
    file: FileId,
    unlisted: &HashMap<String, Unlisted>,
) -> Result {
    let owner = program.files[file].contract;
    let mut scope = Scope {
        program,
        file,
        owner,
        unlisted,
        bound: HashSet::new(),
    };
    let def = |def: DefId| (&program.defs[def].name, program.defs[def].span);
    let members = |kind| {
        owner
            .into_iter()
            .flat_map(move |o| program.children(o, kind))
    };
    for constant in members(DefKind::Constant) {
        let (name, span) = def(constant);
        scope.binding(name, span)?;
    }
    let parameters: Vec<_> = members(DefKind::Parameter).collect();
    let fields = program.files[file]
        .structs
        .iter()
        .flat_map(|&s| program.children(s, DefKind::Field));
    for def in parameters.iter().copied().chain(fields) {
        if let Some(written) = program.written_types.get(&def) {
            let declared = &program.declared_types[&def];
            scope.ty(written, declared, program.defs[def].span)?;
        }
    }
    let Some(owner) = owner else {
        return Ok(());
    };
    let functions: Vec<_> = program.children(owner, DefKind::Function).collect();
    let bodies = functions.iter().filter_map(|f| program.bodies.get(f));
    let tapscripts = program
        .children(owner, DefKind::Tapscript)
        .filter_map(|t| program.tapscripts.get(&t));
    let inputs: Vec<_> =
        bodies
            .flat_map(|(body, map)| body.params.iter().map(move |&p| (&body.locals[p], map, p)))
            .chain(tapscripts.flat_map(|(body, map)| {
                body.inputs.iter().map(move |&p| (&body.locals[p], map, p))
            }))
            .collect();
    for &(input, map, local) in &inputs {
        if let (Some(written), Some(declared)) = (map.types.get(&local), &input.ty) {
            scope.ty(written, declared, map.locals[&local])?;
        }
    }
    for &parameter in &parameters {
        let (name, span) = def(parameter);
        scope.binding(name, span)?;
    }
    for &(input, map, local) in &inputs {
        scope.binding(&input.name, map.locals[&local])?;
    }
    for function in functions {
        if let Some(written) = program.written_types.get(&function) {
            let declared = &program.declared_types[&function];
            scope.ty(written, declared, program.defs[function].span)?;
        }
        let Some((body, map, statements)) = program.function_body(function) else {
            continue;
        };
        scope.locals(body, map, statements)?;
        let at = At {
            function,
            body,
            map,
            types: program.body_types.get(&function),
        };
        scope.statements(&at, statements)?;
    }
    Ok(())
}

/// A function body being checked, with its spans and types.
struct At<'a> {
    function: DefId,
    body: &'a Body,
    map: &'a BodySourceMap,
    types: Option<&'a Types>,
}

struct Scope<'a> {
    program: &'a Program,
    file: FileId,
    owner: Option<DefId>,
    unlisted: &'a HashMap<String, Unlisted>,
    /// Every name bound so far, so a binding that takes an unlisted name is not reported as one.
    // LIMITATION: locals of other blocks and earlier functions, and every function's parameters,
    // count too, so their unlisted names keep the undefined-binding error; track scopes here if
    // that hides a real mistake.
    bound: HashSet<String>,
}

impl Scope<'_> {
    /// The declaration `name` names in this file.
    fn named(&self, name: &str) -> Option<DefId> {
        self.program.files[self.file].scope.get(name).copied()
    }

    /// The contract or library `name` names in this file.
    fn contract(&self, name: &str) -> Option<DefId> {
        let def = self.named(name)?;
        matches!(
            self.program.defs[def].kind,
            DefKind::Contract | DefKind::Library
        )
        .then_some(def)
    }

    fn unknown_contract(&self, name: &str) -> LoadError {
        let import = self.unlisted.get(name).cloned();
        LoadError::UnknownContract {
            name: name.to_string(),
            import,
        }
    }

    fn binding(&mut self, name: &str, span: Span) -> Result {
        self.bound.insert(name.to_string());
        match self.contract(name) {
            Some(_) => Err(Error::from(LoadError::ShadowsContract {
                name: name.to_string(),
            })
            .at(span)),
            None => Ok(()),
        }
    }

    /// Check `written`, a type at `span` that resolves to `ty`.
    fn ty(&self, written: &TypeName, ty: &TypeRef, span: Span) -> Result {
        self.sizes(written, ty)
            .map_err(|error| Error::from(error).at(span))?;
        self.known_type(written)
            .map_err(|error| Error::from(error).at(span))
    }

    /// Check that each array size in a type is a positive integer.
    fn sizes(&self, written: &TypeName, ty: &TypeRef) -> Result<(), ConstantError> {
        let (TypeName::Array(element, size), TypeRef::Array(element_ty, len)) = (written, ty)
        else {
            return Ok(());
        };
        let value = match len {
            ArrayLen::Fixed(len) => Some(*len),
            ArrayLen::Const(Res::Def(def)) => match self.program.constants.get(def) {
                // The rules report a constant without a value at its declaration.
                Some(Err(_)) => return Ok(()),
                value => value.and_then(|value| value.as_ref().ok()?.parse().ok()),
            },
            ArrayLen::Const(_) => None,
        };
        if value.is_none_or(|len: usize| len == 0) {
            let written = match size {
                ArraySize::Fixed(len) => len.to_string(),
                ArraySize::Const(name) => name.clone(),
            };
            return Err(ConstantError::ArraySizeNotPositive { written });
        }
        self.sizes(element, element_ty)
    }

    fn known_type(&self, ty: &TypeName) -> Result<(), LoadError> {
        let base = ty.base_name();
        let declared = self
            .named(base)
            .is_some_and(|def| self.program.defs[def].kind == DefKind::Struct);
        if ast::is_builtin_type(base) || ast::is_builtin_struct(base) || declared {
            return Ok(());
        }
        let import = self.unlisted.get(base).cloned();
        Err(LoadError::UnknownType {
            name: base.to_string(),
            import,
        })
    }

    /// The names and types the locals of `statements` declare.
    fn locals(&mut self, body: &Body, map: &BodySourceMap, statements: &[StmtId]) -> Result {
        for &statement in statements {
            let span = map.stmts[&statement];
            let name = |local| body.locals[local].name.as_str();
            match &body.stmts[statement] {
                Stmt::Declare { local, .. } | Stmt::Let { local, .. } => {
                    self.binding(name(*local), span)?;
                    let declared = &body.locals[*local].ty;
                    if let (Some(written), Some(declared)) = (map.types.get(local), declared) {
                        self.ty(written, declared, span)?;
                    }
                }
                Stmt::ForIn { index, value, .. } => {
                    self.binding(name(*index), span)?;
                    self.binding(name(*value), span)?;
                }
                Stmt::ForRange { index, .. } => self.binding(name(*index), span)?,
                _ => {}
            }
            for block in body.blocks(statement) {
                self.locals(body, map, block)?;
            }
        }
        Ok(())
    }

    fn statements(&self, at: &At, statements: &[StmtId]) -> Result {
        for &statement in statements {
            for expr in at.body.statement_exprs(statement) {
                self.expr(at, expr)?;
            }
            for block in at.body.blocks(statement) {
                self.statements(at, block)?;
            }
        }
        Ok(())
    }

    /// Check `expr` after its operands, as the loader reads them.
    fn expr(&self, at: &At, expr: ExprId) -> Result {
        for child in at.body.exprs[expr].children() {
            self.expr(at, child)?;
        }
        self.node(at, expr)
            .map_err(|error| Error::from(error).at(at.map.exprs[&expr]))
    }

    fn node(&self, at: &At, expr: ExprId) -> Result<(), LoadError> {
        let program = self.program;
        match &at.body.exprs[expr] {
            Expr::Call { name, .. } if name.contains('.') => {
                let (owner, member) = name.split_once('.').expect("qualified name");
                if owner == "super" {
                    return match program.resolve_super(at.function, member) {
                        SuperTarget::Resolved(_) => Ok(()),
                        SuperTarget::NotOverride => {
                            Err(LoadError::SuperOutsideOverride { name: name.clone() })
                        }
                        SuperTarget::WrongMember { expected } => Err(LoadError::SuperWrongMember {
                            name: name.clone(),
                            expected,
                        }),
                        SuperTarget::NoBody { bases } => Err(LoadError::SuperWithoutBody {
                            name: name.clone(),
                            member: member.to_string(),
                            bases: program.base_names(self.file, &bases),
                        }),
                        SuperTarget::Ambiguous { bases } => Err(LoadError::SuperAmbiguous {
                            name: name.clone(),
                            member: member.to_string(),
                            bases: program.base_names(self.file, &bases).join(", "),
                        }),
                    };
                }
                let target = self
                    .contract(owner)
                    .ok_or_else(|| self.unknown_contract(owner))?;
                let function = program.member(target, DefKind::Function, member);
                let function =
                    function.ok_or_else(|| LoadError::UnknownFunction { name: name.clone() })?;
                // A test contract reaches the helpers of the contracts it extends and of libraries.
                let tested = self
                    .owner
                    .is_some_and(|o| program.test_reaches(o, function));
                if !program.statics.contains(&function) && !tested {
                    return Err(LoadError::NotStaticFunction { name: name.clone() });
                }
                // Within its own contract, a qualified call would name a body that a contract
                // extending it may replace.
                if Some(target) == self.owner && program.virtuals.contains(&function) {
                    let (name, member) = (name.clone(), member.to_string());
                    return Err(LoadError::QualifiedVirtualCall { name, member });
                }
                // Static but unexported is reachable only for a library's private helpers.
                if !program.exported.contains(&function) && Some(target) != self.owner && !tested {
                    return Err(LoadError::PrivateLibraryFunction { name: name.clone() });
                }
            }
            Expr::Path(place) => {
                let path = &place.written;
                let constant = matches!(place.res, Res::Def(def) if program.defs[def].kind == DefKind::Constant);
                if !path.segments.is_empty() && self.contract(&path.root).is_some() && !constant {
                    return Err(LoadError::UnknownConstant { name: path.key() });
                }
                if self.unlisted.contains_key(&path.root) && !self.bound.contains(&path.root) {
                    return Err(self.unknown_contract(&path.root));
                }
            }
            Expr::StructLiteral {
                name: Some(name), ..
            } => {
                self.known_type(&TypeName::Named(name.clone()))?;
                if ast::is_builtin_type(name) {
                    return Err(LoadError::NotStructType { name: name.clone() });
                }
            }
            Expr::ContractInstance { name, args, .. } => {
                let target = self
                    .contract(name)
                    .ok_or_else(|| self.unknown_contract(name))?;
                if program.defs[target].kind == DefKind::Library {
                    return Err(LoadError::LibraryInstantiated { name: name.clone() });
                }
                if program.abstracts.contains(&target) {
                    return Err(LoadError::AbstractInstantiated { name: name.clone() });
                }
                if program.test_contracts.contains(&target) {
                    return Err(LoadError::TestContractInstantiated { name: name.clone() });
                }
                if Some(target) == self.owner {
                    return Err(LoadError::SelfInstantiation { name: name.clone() });
                }
                let parameters: Vec<_> = program.children(target, DefKind::Parameter).collect();
                if args.len() != parameters.len() {
                    return Err(LoadError::ConstructorArgumentCount {
                        contract: name.clone(),
                        expected: parameters.len(),
                        got: args.len(),
                    });
                }
                for (&arg, &parameter) in args.iter().zip(&parameters) {
                    let actual = self.argument_type(at, arg);
                    let ty = program.def_ty(parameter);
                    let Some(written) = program.written_types.get(&parameter) else {
                        continue;
                    };
                    let expected = program.ark_type(self.file, &ty);
                    if actual != ArkType::Unknown && !expected.accepts(&actual) {
                        return Err(LoadError::ConstructorArgumentType {
                            contract: name.clone(),
                            parameter: program.defs[parameter].name.clone(),
                            expected: program.spelled(self.file, written, &ty),
                            got: actual.as_str(),
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The type of a constructor argument, as the loader types it: from the constructor's and
    /// the function's parameters alone, so an argument that reads a local is not known.
    fn argument_type(&self, at: &At, expr: ExprId) -> ArkType {
        fn reads_local(body: &Body, expr: ExprId) -> bool {
            let local =
                |res: Res| matches!(res, Res::Local(local) if !body.params.contains(&local));
            match &body.exprs[expr] {
                Expr::Path(place) | Expr::ArrayIndex { array: place, .. } if local(place.res) => {
                    true
                }
                node => node
                    .children()
                    .into_iter()
                    .any(|child| reads_local(body, child)),
            }
        }
        match at.types.and_then(|types| types.exprs.get(&expr)) {
            Some(ty) if !reads_local(at.body, expr) => self.program.ark_type(self.file, ty),
            _ => ArkType::Unknown,
        }
    }
}
