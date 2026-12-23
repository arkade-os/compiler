//! The artifact ABI: each function's inputs and the placeholders its scripts read.

use crate::front::program::{DefId, FileId, Program};
use crate::language::declarations::{flatten_value, Parameter, StructDefinition};
use crate::language::types::Path;
use crate::language::types::TypeName;
use crate::products::artifact::Error;
use crate::products::artifact::FunctionInput;
use std::result;

type Result<T, E = Error> = result::Result<T, E>;

/// The `<name>` placeholders `asm` uses, where a composite parameter flattens (`pubkey[3]` to
/// `name.0`, `name.1`, `name.2`); the artifact ABI keeps one entry per source parameter.
pub(crate) fn expanded_placeholder_params(
    params: &[Parameter],
    structs: &[StructDefinition],
) -> Result<Vec<Parameter>> {
    let mut result = Vec::new();
    for param in params {
        for_each_expanded_param(param, structs, |name, _, param_type| {
            result.push(Parameter {
                span: Default::default(),
                name,
                param_type,
            });
        })?;
    }
    Ok(result)
}

/// The inputs of `function`, typed as `file` names their types.
pub(crate) fn function_inputs(
    program: &Program,
    file: FileId,
    function: DefId,
) -> Vec<FunctionInput> {
    let (body, map) = &program.bodies[&function];
    let inputs = body.params.iter().map(|&param| {
        let ty = &program.body_types[&function].locals[&param];
        FunctionInput {
            name: body.locals[param].name.clone(),
            param_type: program.spelled(file, &map.types[&param], ty).to_string(),
        }
    });
    inputs.collect()
}

pub(crate) fn for_each_expanded_param(
    param: &Parameter,
    structs: &[StructDefinition],
    mut f: impl FnMut(String, Path, TypeName),
) -> Result<()> {
    for leaf in flatten_value(&Path::new(&param.name), &param.param_type, structs)? {
        f(leaf.emitted_name, leaf.access, leaf.leaf_type);
    }
    Ok(())
}
