//! Debug-build checks that the HIR names, types and evaluates what the loader's AST does.
// TODO(ir): goes once emission reads the HIR.

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};

use super::Loaded;
use crate::diagnostics::Span;
use crate::front::program;
use crate::language::types::ArkType;
use crate::models::{self, ExprKind, Expression, LocatedStatement, Statement};

impl Loaded {
    /// Panics unless `program` names what the loader does and resolves every name.
    pub(super) fn check_hir(&self, program: &program::Program) {
        for (_, file) in program.files.iter() {
            self.check_hir_scope(program, file);
        }
        self.check_hir_types(program);
        for (&def, value) in &program.constants {
            let file = &program.files[program.defs[def].file].path;
            let name = &program.defs[def].name;
            let constants = &self.modules[file].contract.constants;
            let expected = constants
                .iter()
                .find(|c| c.name == *name)
                .map(|c| &c.value.kind);
            let Some(ExprKind::Literal(expected)) = expected else {
                continue;
            };
            assert_eq!(
                value.as_ref().ok(),
                Some(expected),
                "constant {name} in {file}"
            );
        }
        for (def, map) in program.source_maps() {
            let file = &program.files[program.defs[def].file].path;
            for &(span, res) in &map.names {
                let unresolved = res == program::body::Res::Err;
                assert!(!unresolved, "unresolved name at {file}:{span:?}");
            }
        }
    }

    /// Panics unless the HIR types each function's expressions as `types::annotate` does, where
    /// the typed AST still has a node of the same kind at the expression's span.
    fn check_hir_types(&self, program: &program::Program) {
        for (&def, types) in &program.typeck {
            let file = &program.files[program.defs[def].file];
            // An abstract contract's AST holds only its own members, and it compiles into no
            // artifact.
            if file
                .contract
                .is_some_and(|c| program.abstracts.contains(&c))
            {
                continue;
            }
            let file = &file.path;
            let module = &self.modules[file];
            let name = &program.defs[def].name;
            let Some(function) = module.contract.functions.iter().find(|f| f.name == *name) else {
                continue;
            };
            // Each typed AST node by its span, with the name of its kind, but a node typing
            // built in place of another under its span, such as the group in `g.delta`.
            // `requireRenewal` expands into nodes that share its span, so a key has several types.
            let mut typed: HashMap<(Span, String), Vec<ArkType>> = HashMap::new();
            visit_ast(&function.statements, &mut |root| {
                let mut stack = vec![(root, None)];
                while let Some((e, parent)) = stack.pop() {
                    if parent != Some(e.span) {
                        let kind = variant(&e.kind);
                        typed.entry((e.span, kind)).or_default().push(e.ty.clone());
                    }
                    stack.extend(
                        models::child_exprs(e)
                            .into_iter()
                            .map(|c| (c, Some(e.span))),
                    );
                }
            });
            let (body, map) = &program.bodies[&def];
            let inherited: HashSet<_> = (body.exprs.iter())
                .flat_map(|(parent, e)| e.children().into_iter().map(move |c| (parent, c)))
                .filter(|&(parent, child)| map.exprs[&parent] == map.exprs[&child])
                .map(|(_, child)| child)
                .collect();
            for (expr, ty) in types.exprs.iter().filter(|(e, _)| !inherited.contains(*e)) {
                let node = &body.exprs[*expr];
                // A constant reads as its value, which folding put in its place.
                let constant = |place: &program::body::Place| match place.res {
                    program::body::Res::Def(def) => {
                        program.defs[def].kind == program::DefKind::Constant
                            && place.segments.is_empty()
                    }
                    _ => false,
                };
                let kind = match variant(node).as_str() {
                    "Path" if matches!(node, program::body::Expr::Path(place) if constant(place)) => {
                        "Literal".to_string()
                    }
                    "Path" => "Name".to_string(),
                    "GroupIoAccess" => "GroupIOAccess".to_string(),
                    kind => kind.to_string(),
                };
                let span = map.exprs[expr];
                if let Some(expected) = typed.get(&(span, kind)) {
                    let found = program.ark_type(program.defs[def].file, ty);
                    assert!(
                        expected.contains(&found),
                        "{file}:{span:?}: {found:?}, {expected:?}"
                    );
                }
            }
        }
    }

    /// Panics unless each name `file` uses is the declaration its module names, and each member
    /// of its contract is the one its AST declares.
    fn check_hir_scope(&self, program: &program::Program, file: &program::File) {
        use program::DefKind;
        let module = &self.modules[&file.path];
        for (name, &def) in &file.scope {
            let def = &program.defs[def];
            let owner = &self.modules[&program.files[def.file].path];
            let declared = (program.files[def.file].path.clone(), def.name.clone());
            let at = &file.path;
            assert_eq!(module.names.get(name), Some(&declared), "'{name}' in {at}");
            let is_struct = def.kind == DefKind::Struct;
            assert_eq!(is_struct, owner.structs.contains(&def.name), "'{name}'");
        }
        let Some(owner) = file.contract else {
            return;
        };
        for (kind, name, span) in program::members(&module.contract) {
            let def = program.member(owner, kind, name);
            let found = def.map(|def| program.defs[def].span);
            assert_eq!(found, Some(span), "{kind:?} '{name}' in {}", file.path);
        }
    }
}

/// Call `visit` on each expression `statements` evaluate directly, nested blocks included.
fn visit_ast(statements: &[LocatedStatement], visit: &mut impl FnMut(&Expression)) {
    for statement in statements {
        for expression in statement.statement.expressions() {
            visit(expression);
        }
        match &statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                visit_ast(then_body, visit);
                visit_ast(else_body.as_deref().unwrap_or_default(), visit);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => visit_ast(body, visit),
            _ => {}
        }
    }
}

/// The name of the variant `value`'s `Debug` rendering starts with.
fn variant(value: &impl fmt::Debug) -> String {
    /// Keeps the leading name and fails at what follows, so the rest is never rendered.
    struct Name(String);
    impl fmt::Write for Name {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let end = text.find(|c: char| !c.is_alphanumeric());
            self.0.push_str(&text[..end.unwrap_or(text.len())]);
            end.map_or(Ok(()), |_| Err(fmt::Error))
        }
    }
    let mut name = Name(String::new());
    // The error only ends the rendering.
    let _ = write!(name, "{value:?}");
    name.0
}
