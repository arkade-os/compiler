//! The checks on what a file declares: names that are reserved or taken twice, struct
//! definitions, and types that name nothing. They read the HIR, where each declaration is its own
//! definition, so a duplicate is still there to report.

use std::collections::HashSet;

use super::error::Declared;
use super::{default_span, validate_source_identifier, ValidationError, ValidationIssue};
use crate::diagnostics::Span;
use crate::front::program::body::{
    ArrayLen, Body, BodySourceMap, Local, LocalId, Res, Root, Stmt, StmtId, TypeRef,
};
use crate::front::program::{DefId, DefKind, FileId, Program};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{RESERVED_NAMES, RESERVED_PLACEHOLDERS};
use crate::front::syntax::parser;
use crate::language::constants::ConstantError;
use crate::language::types::TypeName;
use crate::support::arena::Arena;

pub(super) struct Declarations<'a> {
    program: &'a Program,
    file: FileId,
    /// The file's contract or library.
    owner: Option<DefId>,
}

impl<'a> Declarations<'a> {
    pub(super) fn new(program: &'a Program, file: FileId) -> Self {
        let owner = program.files[file].contract;
        Declarations {
            program,
            file,
            owner,
        }
    }

    fn members(&self, kind: DefKind) -> impl Iterator<Item = DefId> + 'a {
        let program = self.program;
        let members = self.owner.map(|owner| program.children(owner, kind));
        members.into_iter().flatten()
    }

    fn name(&self, def: DefId) -> &'a String {
        &self.program.defs[def].name
    }

    fn span(&self, def: DefId) -> Span {
        self.program.defs[def].span
    }

    /// Each function with its body.
    fn functions(&self) -> impl Iterator<Item = (DefId, &'a Body, &'a BodySourceMap)> + 'a {
        let bodies = &self.program.bodies;
        let functions = self.members(DefKind::Function);
        functions.filter_map(move |def| bodies.get(&def).map(|(body, map)| (def, body, map)))
    }

    /// Each tapscript with its witness inputs, as locals of its body.
    fn tapscripts(&self) -> impl Iterator<Item = (DefId, Vec<Input<'a>>)> + 'a {
        let tapscripts = &self.program.tapscripts;
        self.members(DefKind::Tapscript).filter_map(move |def| {
            let (body, map) = tapscripts.get(&def)?;
            let inputs = body
                .inputs
                .iter()
                .map(|&local| Input::of(&body.locals, map, local));
            Some((def, inputs.collect()))
        })
    }

    /// The constants: their names and types, then their values. An error that several constants
    /// read is reported once, at the constant whose value fails.
    pub(super) fn constants(&self, issues: &mut Vec<ValidationIssue>) {
        let callable = self.members(DefKind::Function);
        let callable = callable.chain(self.members(DefKind::Tapscript));
        let callable: HashSet<_> = callable.map(|def| self.name(def)).collect();
        let parameters = self.members(DefKind::Parameter);
        let parameters: HashSet<_> = parameters.map(|def| self.name(def)).collect();
        let mut seen = HashSet::new();
        let mut unsupported = HashSet::new();
        for constant in self.members(DefKind::Constant) {
            let name = self.name(constant);
            let ty = &self.program.written_types[&constant];
            let mut report = |error: ConstantError| {
                issues.push(ValidationError::Constant(error).at(self.span(constant)));
            };
            if reserved_constant(name) {
                report(ConstantError::ReservedName { name: name.clone() });
            } else if !seen.insert(name) {
                report(ConstantError::Duplicate { name: name.clone() });
            } else if parameters.contains(name) {
                report(ConstantError::CollidesWithParameter { name: name.clone() });
            } else if callable.contains(name) {
                report(ConstantError::CollidesWithFunction { name: name.clone() });
            }
            if !matches!(
                ty.name(),
                Some("int" | "bool" | "bytes" | "bytes20" | "bytes32" | "pubkey")
            ) {
                unsupported.insert(name);
                report(ConstantError::UnsupportedType { name: name.clone() });
            }
        }
        let mut reported = Vec::new();
        for constant in self.members(DefKind::Constant) {
            let Err(error) = &self.program.constants[&constant] else {
                continue;
            };
            // A constant of a type no constant may have has no value to check.
            let subject = match error {
                ConstantError::InConstant { name, .. }
                | ConstantError::InvalidLiteral { name, .. } => name,
                _ => self.name(constant),
            };
            if !unsupported.contains(subject) && !reported.contains(&error) {
                reported.push(error);
                let failing = self.members(DefKind::Constant).find(|c| {
                    self.name(*c) == subject && self.program.constants[c].as_ref() == Err(error)
                });
                let at = self.span(failing.unwrap_or(constant));
                issues.push(ValidationError::Constant(error.clone()).at(at));
            }
        }
    }

    /// Whether an array type the file declares takes its size from a constant without a value.
    pub(super) fn reads_failed_size(&self) -> bool {
        let structs = self.program.files[self.file].structs.iter();
        let fields = structs.flat_map(|&s| self.program.children(s, DefKind::Field));
        let members = fields.chain(self.members(DefKind::Parameter));
        let members = members.chain(self.members(DefKind::Function));
        let mut declared = members.filter_map(|def| self.program.declared_types.get(&def));
        let locals = self.functions().map(|(_, body, _)| &body.locals);
        let mut locals = locals.flat_map(|locals| locals.iter());
        declared.any(|ty| self.size_failed(ty))
            || locals.any(|(_, local)| local.ty.as_ref().is_some_and(|ty| self.size_failed(ty)))
    }

    fn size_failed(&self, ty: &TypeRef) -> bool {
        let TypeRef::Array(element, len) = ty else {
            return false;
        };
        let failed = matches!(len, ArrayLen::Const(Res::Def(constant))
            if matches!(self.program.constants.get(constant), Some(Err(_))));
        failed || self.size_failed(element)
    }

    /// The struct definitions, then the declared types of parameters, inputs and locals.
    pub(super) fn structs(&self, issues: &mut Vec<ValidationIssue>) {
        let structs = &self.program.files[self.file].structs;
        let mut names = HashSet::new();
        for &definition in structs {
            let name = self.name(definition);
            if ast::is_builtin_type(name) || ast::is_builtin_struct(name) {
                let name = name.clone();
                let span = self.span(definition);
                issues.push(ValidationError::StructCollidesWithBuiltin { name }.at(span));
            } else {
                let first = issues.len();
                validate_source_identifier(name, Declared::Struct, issues);
                default_span(&mut issues[first..], self.span(definition));
            }
            if !names.insert(name.as_str()) {
                let name = name.clone();
                issues.push(ValidationError::DuplicateStruct { name }.into());
            }
            let mut fields = HashSet::new();
            for field in self.program.children(definition, DefKind::Field) {
                let first = issues.len();
                let context = Declared::StructField { name: name.clone() };
                validate_source_identifier(self.name(field), context, issues);
                default_span(&mut issues[first..], self.span(field));
                if !fields.insert(self.name(field).as_str()) {
                    let error = ValidationError::DuplicateStructField {
                        field: self.name(field).clone(),
                        name: name.clone(),
                    };
                    issues.push(error.at(self.span(field)));
                }
            }
        }
        let mut validated = HashSet::new();
        for &definition in structs {
            self.struct_fields(definition, &mut Vec::new(), &mut validated, issues);
        }
        let parameters = self
            .members(DefKind::Parameter)
            .map(|def| self.declared(def));
        let inputs = self.tapscripts().flat_map(|(_, inputs)| inputs);
        let inputs = inputs.map(|input| (input.written, input.ty));
        for (written, ty) in parameters.chain(inputs) {
            self.declared_type(written, ty, Declared::Parameter, issues);
        }
        for (function, body, map) in self.functions() {
            let first = issues.len();
            for &param in &body.params {
                let input = Input::of(&body.locals, map, param);
                self.declared_type(input.written, input.ty, Declared::Parameter, issues);
            }
            if let Root::Statements(statements) = &body.root {
                let function = self.name(function);
                self.local_types(statements, function, body, map, issues);
            }
            default_span(&mut issues[first..], self.span(function));
        }
    }

    fn declared(&self, def: DefId) -> (Option<&'a TypeName>, Option<&'a TypeRef>) {
        (
            self.program.written_types.get(&def),
            self.program.declared_types.get(&def),
        )
    }

    fn local_types(
        &self,
        statements: &[StmtId],
        function: &str,
        body: &Body,
        map: &BodySourceMap,
        issues: &mut Vec<ValidationIssue>,
    ) {
        for &statement in statements {
            let first = issues.len();
            match &body.stmts[statement] {
                Stmt::Declare { local, .. } | Stmt::Let { local, .. } => {
                    let input = Input::of(&body.locals, map, *local);
                    if input
                        .written
                        .is_some_and(|written| !written.is_builtin_struct())
                    {
                        let function = function.to_string();
                        let context = Declared::LocalDeclaration { function };
                        self.declared_type(input.written, input.ty, context, issues);
                    }
                }
                Stmt::If {
                    then, otherwise, ..
                } => {
                    self.local_types(then, function, body, map, issues);
                    let otherwise = otherwise.as_deref().unwrap_or_default();
                    self.local_types(otherwise, function, body, map, issues);
                }
                Stmt::ForIn { body: inner, .. }
                | Stmt::ForCount { body: inner, .. }
                | Stmt::ForRange { body: inner, .. } => {
                    self.local_types(inner, function, body, map, issues)
                }
                _ => {}
            }
            default_span(&mut issues[first..], map.stmts[&statement]);
        }
    }

    fn struct_fields(
        &self,
        definition: DefId,
        stack: &mut Vec<DefId>,
        validated: &mut HashSet<DefId>,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let name = self.name(definition);
        if stack.contains(&definition) {
            let cycle = stack.iter().chain([&definition]);
            let cycle = cycle.map(|&def| self.name(def).clone()).collect();
            let span = self.span(definition);
            issues.push(ValidationError::RecursiveStruct { cycle }.at(span));
            return;
        }
        if !validated.insert(definition) {
            return;
        }
        stack.push(definition);
        for field in self.program.children(definition, DefKind::Field) {
            let (written, ty) = self.declared(field);
            // A built-in name keeps its built-in layout even where a struct reuses it.
            if written.is_some_and(|written| builtin(written.base_name())) {
                continue;
            }
            let context = Declared::Field {
                name: name.clone(),
                field: self.name(field).clone(),
            };
            self.declared_type(written, ty, context, issues);
            if let Some(nested) = ty.and_then(|ty| self.struct_of(ty)) {
                self.struct_fields(nested, stack, validated, issues);
            }
        }
        stack.pop();
    }

    /// The struct the element type of `ty` names.
    fn struct_of(&self, ty: &TypeRef) -> Option<DefId> {
        match ty {
            TypeRef::Array(element, _) => self.struct_of(element),
            TypeRef::Struct(Res::Def(def)) if self.program.defs[*def].kind == DefKind::Struct => {
                Some(*def)
            }
            _ => None,
        }
    }

    pub(super) fn declared_type(
        &self,
        written: Option<&TypeName>,
        ty: Option<&TypeRef>,
        context: Declared,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let Some(written) = written else {
            return;
        };
        let base = written.base_name();
        if !builtin(base) && ty.and_then(|ty| self.struct_of(ty)).is_none() {
            let base = base.to_string();
            issues.push(ValidationError::UnknownType { context, base }.into());
        }
    }

    /// Whether the file declares nothing a transaction can spend through.
    pub(super) fn entrypoint(&self, require_entrypoint: bool, issues: &mut Vec<ValidationIssue>) {
        if require_entrypoint && self.owner.is_none() {
            issues.push(ValidationError::EmptyContractName.into());
        }
        let (private, tests) = (&self.program.private, &self.program.tests);
        let inherited = |kind| self.owner.map(|owner| self.program.inherited(owner, kind));
        let mut members = [DefKind::Function, DefKind::Tapscript]
            .into_iter()
            .flat_map(|kind| {
                self.members(kind)
                    .chain(inherited(kind).into_iter().flatten())
            });
        // A tapscript is never private, and a test is no spend path.
        let spend_path = |member| !private.contains(&member) && !tests.contains(&member);
        if require_entrypoint && !members.any(spend_path) {
            // A file with no contract has no name to locate this at.
            issues.push(ValidationIssue {
                span: self.owner.map(|owner| self.span(owner)),
                ..ValidationError::NoEntrypoint.into()
            });
        }
    }

    /// The names of the declarations before the functions' own checks, and their parameters.
    pub(super) fn names(&self, issues: &mut Vec<ValidationIssue>) {
        let kind = |def: DefId| match self.program.defs[def].kind {
            DefKind::Library => Declared::Library,
            DefKind::Contract => Declared::Contract,
            DefKind::Constant => Declared::Constant,
            DefKind::Function => Declared::Function,
            _ => Declared::Tapscript,
        };
        let declarations = self
            .owner
            .into_iter()
            .chain(
                self.members(DefKind::Constant)
                    .filter(|&c| !reserved_constant(self.name(c))),
            )
            .chain(self.members(DefKind::Function))
            .chain(self.members(DefKind::Tapscript));
        for def in declarations {
            let first = issues.len();
            let (context, name) = (kind(def), self.name(def));
            let callable = matches!(context, Declared::Function | Declared::Tapscript);
            validate_source_identifier(name, context, issues);
            if callable && parser::reserved_function_signature(name).is_some() {
                let name = name.clone();
                issues.push(ValidationError::ReservedFunctionName { name }.into());
            }
            default_span(&mut issues[first..], self.span(def));
        }
        let mut seen = HashSet::new();
        for function in self.members(DefKind::Function) {
            if !seen.insert(self.name(function)) {
                let name = self.name(function).clone();
                issues.push(ValidationError::DuplicateFunction { name }.at(self.span(function)));
            }
        }
        let mut seen = HashSet::new();
        for parameter in self.members(DefKind::Parameter) {
            let first = issues.len();
            let name = self.name(parameter);
            validate_source_identifier(name, Declared::ConstructorParameter, issues);
            if !seen.insert(name) {
                let name = name.clone();
                issues.push(ValidationError::DuplicateConstructorParameter { name }.into());
            }
            default_span(&mut issues[first..], self.span(parameter));
        }
        for (function, body, _) in self.functions() {
            let first = issues.len();
            let mut seen = HashSet::new();
            for &param in &body.params {
                let name = &body.locals[param].name;
                let function = self.name(function).clone();
                let context = Declared::FunctionParameter {
                    function: function.clone(),
                };
                validate_source_identifier(name, context, issues);
                if !seen.insert(name) {
                    let name = name.clone();
                    issues.push(ValidationError::DuplicateParameter { name, function }.into());
                }
            }
            default_span(&mut issues[first..], self.span(function));
        }
    }

    /// The tapscripts, their witness inputs and the reserved constructor parameters.
    pub(super) fn tapscript_names(&self, issues: &mut Vec<ValidationIssue>) {
        let mut seen = HashSet::new();
        for tapscript in self.members(DefKind::Tapscript) {
            if !seen.insert(self.name(tapscript)) {
                let name = self.name(tapscript).clone();
                issues.push(ValidationError::DuplicateTapscript { name }.at(self.span(tapscript)));
            }
        }
        // The operator supplies the reserved names, so no constructor parameter may.
        for parameter in self.members(DefKind::Parameter) {
            if RESERVED_NAMES.contains(&self.name(parameter).as_str()) {
                let name = self.name(parameter).clone();
                let span = self.span(parameter);
                issues.push(ValidationError::ReservedConstructorParameter { name }.at(span));
            }
        }
        for (tapscript, inputs) in self.tapscripts() {
            let tapscript = self.name(tapscript);
            for input in &inputs {
                let first = issues.len();
                let context = Declared::TapscriptInput {
                    tapscript: tapscript.clone(),
                };
                validate_source_identifier(input.name, context, issues);
                let (tapscript, name) = (tapscript.clone(), input.name.clone());
                if RESERVED_NAMES.contains(&input.name.as_str()) {
                    let (tapscript, input) = (tapscript.clone(), name.clone());
                    issues
                        .push(ValidationError::ReservedTapscriptInput { tapscript, input }.into());
                }
                let ty = input.written.expect("an input declares its type").clone();
                if matches!(ty, TypeName::Array(..)) {
                    let (tapscript, input, ty) = (tapscript.clone(), name.clone(), ty.clone());
                    let error = ValidationError::ArrayTapscriptInput {
                        tapscript,
                        input,
                        ty,
                    };
                    issues.push(error.into());
                }
                let structure = matches!(input.ty, Some(ty @ TypeRef::Struct(_)) if self.struct_of(ty).is_some());
                if ty.is_builtin_struct() || structure {
                    let error = ValidationError::StructTapscriptInput {
                        tapscript,
                        input: name,
                        ty,
                    };
                    issues.push(error.into());
                }
                default_span(&mut issues[first..], input.span);
            }
            let mut seen = HashSet::new();
            for input in &inputs {
                if !seen.insert(input.name) {
                    let span = input.span;
                    let (input, tapscript) = (input.name.clone(), tapscript.clone());
                    let error = ValidationError::DuplicateTapscriptInput { input, tapscript };
                    issues.push(error.at(span));
                }
            }
        }
    }
}

/// A parameter, input or local: its name and span, and its type, as written and resolved.
struct Input<'a> {
    name: &'a String,
    span: Span,
    written: Option<&'a TypeName>,
    ty: Option<&'a TypeRef>,
}

impl<'a> Input<'a> {
    fn of(locals: &'a Arena<Local>, map: &'a BodySourceMap, local: LocalId) -> Self {
        Input {
            name: &locals[local].name,
            span: map.locals[&local],
            written: map.types.get(&local),
            ty: locals[local].ty.as_ref(),
        }
    }
}

/// Whether `name` is one [`Declarations::constants`] rejects for a constant.
fn reserved_constant(name: &str) -> bool {
    matches!(name, "true" | "false")
        || RESERVED_NAMES.contains(&name)
        || RESERVED_PLACEHOLDERS.contains(&name)
}

fn builtin(name: &str) -> bool {
    ast::is_builtin_type(name) || ast::is_builtin_struct(name)
}
