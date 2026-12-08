//! The AST a contract that extends abstract contracts compiles from: the constants and members it
//! inherits, copied from the files that wrote them.
// TODO(ir): goes once emission reads the HIR, where a contract refers to an inherited member by
// its definition and binds the base's parameters in a substitution.

use std::collections::HashMap;

use super::{rename_function, renames, visit_statements, Declaration, Loaded};
use crate::compiler::constants::fold_statements;
use crate::diagnostics::CompileError;
use crate::hir::{Binding, DefId, DefKind, Program};
use crate::models::{
    AssignmentTarget, Constant, Contract, ExprKind, KeyExpr, LocatedStatement, Path, Statement,
    TapItem, TapOperand,
};

/// The constants `owner` inherits, folded, as the prepared ASTs of their files hold them.
pub(super) fn constants(program: &Program, owner: DefId, loaded: &Loaded) -> Vec<Constant> {
    let constants = program.inherited(owner, DefKind::Constant).into_iter();
    constants
        .filter_map(|constant| {
            let def = &program.defs[constant];
            let module = &loaded.modules[&program.files[def.file].path];
            let constants = &module.contract.constants;
            constants.iter().find(|c| c.name == def.name).cloned()
        })
        .collect()
}

/// Put the functions, then the tapscripts, that `owner` inherits before `contract`'s own, each
/// copied from the prepared AST of the file that wrote it: with the structs, contracts and
/// libraries it names by this file's names in `locals`, and each base parameter replaced by what
/// `owner` binds it to.
pub(super) fn inherit(
    contract: &mut Contract,
    program: &Program,
    owner: DefId,
    loaded: &Loaded,
    locals: &HashMap<Declaration, String>,
) -> Result<(), CompileError> {
    let Some(instance) = program.instance(owner) else {
        return Ok(());
    };
    let (mut functions, mut tapscripts) = (Vec::new(), Vec::new());
    for member in [DefKind::Function, DefKind::Tapscript]
        .into_iter()
        .flat_map(|kind| program.inherited(owner, kind))
    {
        let def = &program.defs[member];
        let file = &program.files[def.file];
        let module = &loaded.modules[&file.path];
        let mut literals = HashMap::new();
        let mut names = HashMap::new();
        for parameter in program.children(program.owner(member), DefKind::Parameter) {
            let name = program.defs[parameter].name.clone();
            match instance.bindings.get(&parameter) {
                Some(Binding::Value(value)) => {
                    literals.insert(name, value.clone());
                }
                Some(Binding::Parameter(own)) => {
                    names.insert(name, program.defs[*own].name.clone());
                }
                None => {}
            }
        }
        let missing = "an inherited member is in its file's AST";
        if def.kind == DefKind::Tapscript {
            let tapscript = module
                .contract
                .tapscripts
                .iter()
                .find(|t| t.name == def.name);
            let mut tapscript = tapscript.expect(missing).clone();
            for item in &mut tapscript.items {
                bind_item(item, &literals, &names);
            }
            tapscript.origin = Some(file.path.clone());
            tapscripts.push(tapscript);
            continue;
        }
        let function = module
            .contract
            .functions
            .iter()
            .find(|f| f.name == def.name);
        let mut function = function.expect(missing).clone();
        rename_function(&mut function, &renames(module, locals))?;
        fold_statements(&mut function.statements, &literals)?;
        // ponytail: a name the body binds that is also one of this contract's constructor
        // parameters gets a `#` no source can spell, since the emitter's scopes go by name and
        // the base's parameters are renamed to this contract's. An emission error naming it
        // shows the `#`; the IR binds by id, so the rename goes once emission reads it.
        let fresh = contract
            .parameters
            .iter()
            .map(|p| (p.name.clone(), format!("{}#", p.name)));
        let mut renamed: HashMap<_, _> = fresh.collect();
        // A body binds no name of a base parameter, which its own file does not let it shadow.
        renamed.extend(names);
        for parameter in &mut function.parameters {
            rename(&mut parameter.name, &renamed);
        }
        rename_bindings(&mut function.statements, &renamed);
        visit_statements(&mut function.statements, &mut |expression| {
            if let ExprKind::Name(path) | ExprKind::ArrayIndex { array: path, .. } =
                &mut expression.kind
            {
                rename(&mut path.root, &renamed);
            }
            Ok(())
        })?;
        function.origin = Some(file.path.clone());
        functions.push(function);
    }
    contract.functions.splice(0..0, functions);
    contract.tapscripts.splice(0..0, tapscripts);
    Ok(())
}

fn rename(name: &mut String, names: &HashMap<String, String>) {
    if let Some(renamed) = names.get(name) {
        *name = renamed.clone();
    }
}

/// Rename by `names` each local and loop variable `statements` bind or assign.
fn rename_bindings(statements: &mut [LocatedStatement], names: &HashMap<String, String>) {
    for statement in statements {
        match &mut statement.statement {
            Statement::Declaration { name, .. } | Statement::LetBinding { name, .. } => {
                rename(name, names)
            }
            Statement::VarAssign {
                target:
                    AssignmentTarget::Binding(path) | AssignmentTarget::ArrayIndex { array: path, .. },
                ..
            } => rename(&mut path.root, names),
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                rename_bindings(then_body, names);
                rename_bindings(else_body.as_deref_mut().unwrap_or_default(), names);
            }
            Statement::ForIn {
                index_var,
                value_var,
                body,
                ..
            } => {
                rename(index_var, names);
                rename(value_var, names);
                rename_bindings(body, names);
            }
            Statement::ForRange {
                index_var, body, ..
            } => {
                rename(index_var, names);
                rename_bindings(body, names);
            }
            Statement::ForCount { body, .. } => rename_bindings(body, names),
            _ => {}
        }
    }
}

/// Replace each base parameter `item` reads by the literal in `literals` or the constructor
/// parameter in `names` it is bound to.
fn bind_item(
    item: &mut TapItem,
    literals: &HashMap<String, String>,
    names: &HashMap<String, String>,
) {
    // The literal `path` is bound to, if it is; otherwise `path` renamed.
    let bind = |path: &mut Path| match literals.get(&path.root) {
        Some(literal) => Some(literal.clone()),
        None => {
            rename(&mut path.root, names);
            None
        }
    };
    match item {
        TapItem::Hash { hash: operand, .. }
        | TapItem::Older { value: operand, .. }
        | TapItem::After { value: operand, .. } => {
            if let TapOperand::Name(path) = operand {
                if let Some(literal) = bind(path) {
                    *operand = TapOperand::Literal(literal);
                }
            }
        }
        TapItem::Sig { keys, .. } => {
            for key in keys {
                match key {
                    KeyExpr::Ident(path) => {
                        if let Some(literal) = bind(path) {
                            *key = KeyExpr::Literal(literal);
                        }
                    }
                    // A literal base is rejected before: only a constructor pubkey can be one.
                    KeyExpr::Tweak { base, .. } => rename(base, names),
                    KeyExpr::Literal(_) => {}
                }
            }
        }
    }
}
