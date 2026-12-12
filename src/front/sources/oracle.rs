//! Debug-build checks that the HIR names and evaluates what the loader's AST does.
// TODO(ir): goes once emission reads the HIR.

use super::ModuleGraph;
use crate::front::program;
use crate::front::syntax::ast::ExprKind;

impl ModuleGraph {
    /// Panics unless `program` names what the loader does and resolves every name.
    pub(crate) fn check_hir(&self, program: &program::Program) {
        for (_, file) in program.files.iter() {
            self.check_hir_scope(program, file);
        }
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
            assert_eq!(
                is_struct,
                owner.contract.structs.iter().any(|s| s.name == def.name),
                "'{name}'"
            );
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
