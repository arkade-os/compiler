//! Declarations the syntax tree, the program and the artifact share, and the flattening of a typed
//! value into its scalar leaves.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::diagnostics::Span;
use crate::language::types::{builtin_struct_fields, Path, TypeName};

/// Parameter in a contract or function
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Parameter {
    /// Parameter name
    pub name: String,
    /// Parameter type: a builtin, struct, or fixed-size array type
    #[serde(rename = "type")]
    pub param_type: TypeName,
    /// Byte range of the name; empty for parameters the compiler builds.
    #[serde(skip)]
    pub span: Span,
}

/// A named, statically laid-out source type.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StructDefinition {
    pub name: String,
    pub fields: Vec<Parameter>,
    #[serde(skip)]
    pub span: Span,
}

/// One scalar leaf in a recursively flattened parameter layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeLeaf {
    /// Source path used by expressions, such as `policy.owner.key`.
    pub access: Path,
    /// Artifact and placeholder name, such as `policy.owner.key`.
    pub emitted_name: String,
    pub leaf_type: TypeName,
}

pub fn flatten_parameter(
    parameter: &Parameter,
    structs: &[StructDefinition],
) -> Result<Vec<TypeLeaf>, String> {
    flatten_value(&Path::new(&parameter.name), &parameter.param_type, structs)
        .map_err(|error| error.to_string())
}

pub(crate) fn flatten_value(
    access: &Path,
    declared_type: &TypeName,
    structs: &[StructDefinition],
) -> Result<Vec<TypeLeaf>, LayoutError> {
    let mut leaves = Vec::new();
    let emitted_name = access.key();
    flatten_type(
        access.clone(),
        &emitted_name,
        declared_type,
        structs,
        &mut Vec::new(),
        &mut leaves,
    )?;
    Ok(leaves)
}

fn flatten_type(
    access: Path,
    emitted_name: &str,
    declared_type: &TypeName,
    structs: &[StructDefinition],
    stack: &mut Vec<String>,
    leaves: &mut Vec<TypeLeaf>,
) -> Result<(), LayoutError> {
    if let Some((element_type, length)) = declared_type.array_parts() {
        for index in 0..length {
            flatten_type(
                access.clone().index(index),
                &format!("{emitted_name}.{index}"),
                element_type,
                structs,
                stack,
                leaves,
            )?;
        }
        return Ok(());
    }
    if declared_type.is_builtin() {
        leaves.push(TypeLeaf {
            access,
            emitted_name: emitted_name.to_string(),
            leaf_type: declared_type.clone(),
        });
        return Ok(());
    }
    let name = declared_type.name().unwrap_or_default();
    if let Some(fields) = builtin_struct_fields(name) {
        for (field_name, field_type) in fields {
            flatten_type(
                access.clone().field(*field_name),
                &format!("{emitted_name}.{field_name}"),
                &TypeName::parse(field_type),
                structs,
                stack,
                leaves,
            )?;
        }
        return Ok(());
    }

    let definition = structs
        .iter()
        .find(|definition| definition.name == name)
        .ok_or_else(|| LayoutError::UnknownType {
            declared_type: declared_type.clone(),
        })?;
    if stack.iter().any(|ty| ty == name) {
        return Err(LayoutError::RecursiveStruct {
            declared_type: declared_type.clone(),
        });
    }
    stack.push(name.to_string());
    for field in &definition.fields {
        flatten_type(
            access.clone().field(&field.name),
            &format!("{emitted_name}.{}", field.name),
            &field.param_type,
            structs,
            stack,
            leaves,
        )?;
    }
    stack.pop();
    Ok(())
}

/// Why a type has no stack layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LayoutError {
    UnknownType { declared_type: TypeName },
    RecursiveStruct { declared_type: TypeName },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LayoutError::UnknownType { declared_type } => {
                write!(f, "unknown type '{declared_type}'")
            }
            LayoutError::RecursiveStruct { declared_type } => {
                write!(f, "recursive struct layout: {declared_type}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names_keep_their_spelling() {
        for text in [
            "pubkey",
            "Point",
            "int[3]",
            "pubkey[C.N]",
            "int[2][N]",
            "Point[4][2][3]",
        ] {
            assert_eq!(TypeName::parse(text).to_string(), text);
        }
        let pubkeys = TypeName::parse("pubkey[2]");
        assert_eq!(
            pubkeys.array_parts(),
            Some((&TypeName::Named("pubkey".into()), 2))
        );
        assert_eq!(pubkeys.ark_type().as_str(), "bytes[2]");
        assert_eq!(serde_json::to_string(&pubkeys).unwrap(), "\"pubkey[2]\"");
        let grid = TypeName::parse("int[2][3]");
        assert_eq!(grid.array_parts(), Some((&TypeName::parse("int[3]"), 2)));
        assert_eq!(grid.ark_type().as_str(), "int[2][3]");
        assert_eq!(serde_json::to_string(&grid).unwrap(), "\"int[2][3]\"");
    }
}
