//! The AST a contract that extends abstract contracts compiles from: the constants and members it
//! inherits, copied from the files that wrote them.
// TODO(ir): goes once emission reads the HIR, where a contract refers to an inherited member by
// its definition and binds the base's parameters in a substitution.

use std::collections::HashMap;

use super::{rename_function, renames, visit_statements, Declaration, ModuleGraph};
use crate::front::constants::legacy_ast_folding::fold_statements;
use crate::front::program::{Binding, DefId, DefKind, Program};
use crate::front::syntax::ast::{
    AssignmentTarget, Constant, Contract, ExprKind, KeyExpr, LocatedStatement, Path, Statement,
    TapItem, TapOperand,
};
use crate::front::Error;

/// The constants `owner` inherits, folded, as the prepared ASTs of their files hold them.
pub(super) fn constants(program: &Program, owner: DefId, loaded: &ModuleGraph) -> Vec<Constant> {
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

/// Put the functions, then the tapscripts, that `owner` inherits before `contract`'s own, with the
/// helpers that stay in their files which those functions call, each copied from the prepared
/// AST of the file that wrote it: with the structs, contracts and libraries it names by this
/// file's names in `locals`, and each base parameter replaced by what `owner`, when it is
/// deployable, binds it to.
pub(super) fn inherit(
    contract: &mut Contract,
    program: &Program,
    owner: DefId,
    loaded: &ModuleGraph,
    locals: &HashMap<Declaration, String>,
) -> Result<(), Error> {
    let bindings = program.derived(owner).map(|instance| &instance.bindings);
    let (mut functions, mut tapscripts) = (Vec::new(), Vec::new());
    let members = program.inherited_functions(owner).into_iter();
    for member in members.chain(program.inherited(owner, DefKind::Tapscript)) {
        let def = &program.defs[member];
        let file = &program.files[def.file];
        let module = &loaded.modules[&file.path];
        let mut literals = HashMap::new();
        let mut names = HashMap::new();
        for parameter in program.children(program.owner(member), DefKind::Parameter) {
            let name = program.defs[parameter].name.clone();
            match bindings.and_then(|bindings| bindings.get(&parameter)) {
                Some(Binding::Value(literal)) => {
                    literals.extend(literal.scalars(Path::new(name)));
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
        let declarations = renames(module, locals);
        rename_function(&mut function, &declarations)?;
        fold_statements(&mut function.statements, &literals)?;
        // ponytail: the emitter goes by name, so two kinds of name get a `#` no source can spell.
        // A name the body binds that is also one of this contract's constructor parameters, as
        // the base's parameters are renamed to this contract's, becomes `k#`. A helper that stays
        // in its file, which another file's helper may share a name with, becomes `valid#A`
        // after this file's name for its contract, and so do the calls to it. An emission error
        // naming one shows the `#`; the IR refers by id, so the renames go once emission reads it.
        let contract_name = &module.contract.name;
        let owner_name = declarations.get(contract_name).unwrap_or(contract_name);
        let helpers: HashMap<_, _> = (program.children(program.owner(member), DefKind::Function))
            .filter(|&helper| program.stays_in_file(owner, helper))
            .map(|helper| {
                let name = &program.defs[helper].name;
                (name.clone(), format!("{name}#{owner_name}"))
            })
            .collect();
        rename(&mut function.name, &helpers);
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
            match &mut expression.kind {
                ExprKind::Name(path) | ExprKind::ArrayIndex { array: path, .. } => {
                    rename(&mut path.root, &renamed)
                }
                ExprKind::Call { name, .. } => rename(name, &helpers),
                _ => {}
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

/// Replace each base parameter `item` reads by the scalar in `literals`, keyed by the path that
/// reads it, or the constructor parameter in `names` it is bound to.
fn bind_item(
    item: &mut TapItem,
    literals: &HashMap<String, String>,
    names: &HashMap<String, String>,
) {
    // The scalar `path` reads, if it is bound to one; otherwise `path` renamed.
    let bind = |path: &mut Path| match literals.get(&path.key()) {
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
