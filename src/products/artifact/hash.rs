//! The artifact's `codeHash` and `fingerprint`: hashes of its canonical and exact serializations.

use std::collections::HashMap;
use std::result;

use sha2::{Digest, Sha256};

use super::abi::expanded_placeholder_params;
use crate::language::builtins::RESERVED_PLACEHOLDERS;
use crate::language::declarations::{Parameter, StructDefinition};
use crate::language::types::TypeName;
use crate::products::artifact::{ContractJson, Error};

type Result<T, E = Error> = result::Result<T, E>;

/// The SHA-256 of `json`'s compact serialization, as `codeHash` and `fingerprint` spell it.
/// Serialized field order is part of both hashes; reordering artifact fields changes them.
pub(crate) fn sha256(json: &ContractJson) -> Result<String> {
    let bytes = serde_json::to_vec(json).map_err(|error| Error::Serialize {
        message: error.to_string(),
    })?;
    let digest = Sha256::digest(bytes);
    Ok(format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

/// The structs `json`'s types name, each after the structs its fields name, in order of first use,
/// so names, declaration order and imports never decide the position `codeHash` names a struct by.
/// Validation has rejected recursive layouts.
// LIMITATION: lookups scan the lists, quadratic in the struct count; index by name if that grows.
pub(crate) fn used_structs(
    json: &ContractJson,
    structs: &[StructDefinition],
) -> Vec<StructDefinition> {
    let functions = json.functions.iter().flat_map(|group| {
        let inputs = group.arkade.iter().flat_map(|arkade| &arkade.inputs);
        let witness = group.leaves.iter().flat_map(|leaf| &leaf.witness);
        inputs
            .map(|input| &input.param_type)
            .chain(witness.map(|element| &element.elem_type))
    });
    structs_used(&json.parameters, functions, structs)
}

/// The structs of `structs` that `parameters` and the input types `inputs` use, each after the
/// structs its fields use.
pub(crate) fn structs_used<'a>(
    parameters: &[Parameter],
    inputs: impl Iterator<Item = &'a String>,
    structs: &[StructDefinition],
) -> Vec<StructDefinition> {
    fn visit(name: &str, structs: &[StructDefinition], used: &mut Vec<StructDefinition>) {
        let Some(definition) = structs.iter().find(|s| s.name == name) else {
            return;
        };
        if used.iter().all(|s| s.name != name) {
            for field in &definition.fields {
                visit(field.param_type.base_name(), structs, used);
            }
            used.push(definition.clone());
        }
    }
    let mut used = Vec::new();
    for name in parameters
        .iter()
        .map(|parameter| parameter.param_type.base_name())
        .chain(inputs.map(|ty| ty.split_once('[').map_or(ty.as_str(), |(base, _)| base)))
    {
        visit(name, structs, &mut used);
    }
    used
}

pub(crate) fn placeholder_name(token: &str) -> Option<&str> {
    token.strip_prefix('<')?.strip_suffix('>')
}

/// The copy of `json` that `codeHash` hashes: every identifier is renamed to `$` and its position,
/// each `<CONTRACT:...>` names its child by `codeHash`, and `contracts` is empty. Placeholders are
/// renamed, never replaced by values, so a parameter read never hashes like a literal.
pub(crate) fn canonical(json: &ContractJson) -> Result<ContractJson> {
    let position = |index: usize| format!("${index}");
    let structs: HashMap<&str, String> = json
        .structs
        .iter()
        .enumerate()
        .map(|(index, definition)| (definition.name.as_str(), position(index)))
        .collect();
    // A struct type keeps its array suffixes: `Policy[2]` becomes `$0[2]`.
    let retype = |ty: &str| {
        let (base, sizes) = ty.split_at(ty.find('[').unwrap_or(ty.len()));
        format!("{}{sizes}", structs.get(base).map_or(base, String::as_str))
    };
    let rename = |parameters: &mut [Parameter]| {
        for (index, parameter) in parameters.iter_mut().enumerate() {
            parameter.name = position(index);
            parameter.param_type = TypeName::parse(&retype(&parameter.param_type.to_string()));
        }
    };
    let mut canonical = json.clone();
    canonical.name = String::new();
    canonical.contracts.clear();
    for definition in &mut canonical.structs {
        definition.name = structs[definition.name.as_str()].clone();
        rename(&mut definition.fields);
    }
    rename(&mut canonical.parameters);
    let paths: HashMap<String, String> =
        expanded_placeholder_params(&json.parameters, &json.structs)?
            .into_iter()
            .zip(expanded_placeholder_params(
                &canonical.parameters,
                &canonical.structs,
            )?)
            .map(|(old, new)| (old.name, new.name))
            .collect();
    let groups: HashMap<&str, String> = json
        .functions
        .iter()
        .enumerate()
        .map(|(index, group)| (group.name.as_str(), position(index)))
        .collect();
    let unknown = |name: &str| Error::UnknownCodeHashName {
        name: name.to_string(),
    };
    let path = |name: &str| paths.get(name).ok_or_else(|| unknown(name));
    let group = |name: &str| groups.get(name).ok_or_else(|| unknown(name));
    let placeholder = |token: &str| -> Result<String> {
        let Some(name) = placeholder_name(token) else {
            return Ok(token.to_string());
        };
        Ok(format!("<{}>", path(name)?))
    };
    let token = |token: &String| -> Result<String> {
        let Some(inner) = placeholder_name(token) else {
            return Ok(token.clone());
        };
        if RESERVED_PLACEHOLDERS.contains(&inner) {
            return Ok(token.clone());
        }
        if let Some(func) = inner.strip_prefix("OPERATOR_KEY:") {
            return Ok(format!("<OPERATOR_KEY:{}>", group(func)?));
        }
        if let Some((base, func)) = inner.strip_prefix("TWEAK:").and_then(|t| t.split_once(':')) {
            return Ok(format!("<TWEAK:{}:{}>", path(base)?, group(func)?));
        }
        let child = inner.strip_prefix("CONTRACT:");
        if let Some((name, args)) = child.and_then(|t| t.strip_suffix(')')?.split_once('(')) {
            let hash = json.contracts.get(name).ok_or_else(|| unknown(name))?;
            // A parameterless child's "" splits into one empty arg, which maps to itself: `()`.
            let args = args
                .split(',')
                .map(|arg| {
                    Ok(arg
                        .split(' ')
                        .map(placeholder)
                        .collect::<Result<Vec<_>>>()?
                        .join(" "))
                })
                .collect::<Result<Vec<_>>>()?
                .join(",");
            return Ok(format!("<CONTRACT:{hash}({args})>"));
        }
        placeholder(token)
    };
    for (index, function) in canonical.functions.iter_mut().enumerate() {
        function.name = position(index);
        if let Some(arkade) = &mut function.arkade {
            for (index, input) in arkade.inputs.iter_mut().enumerate() {
                input.name = position(index);
                input.param_type = retype(&input.param_type);
            }
            arkade.asm = arkade.asm.iter().map(token).collect::<Result<_>>()?;
        }
        for (index, leaf) in function.leaves.iter_mut().enumerate() {
            leaf.name = position(index);
            for (index, element) in leaf.witness.iter_mut().enumerate() {
                element.name = position(index);
                element.elem_type = retype(&element.elem_type);
            }
            leaf.asm = leaf.asm.iter().map(token).collect::<Result<_>>()?;
        }
    }
    Ok(canonical)
}
