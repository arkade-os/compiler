//! Positional parameter types of builtins. Types use source syntax; `T[]` is an array of `T` whose length every `[]` operand of a call
//! shares. Builtins with a non-positional check (`cast`, `tunnel`) are validated by hand.

use crate::language::builtins;

pub(crate) const BUILTIN_SIGNATURES: &[(&str, &[&str])] = &[
    ("tx.packet", &["int"]),
    ("tx.proof", &["bytes"]),
    ("tx.inputs[].packet", &["int", "int"]),
    ("tx.inputs[]", &["int"]),
    ("tx.outputs[]", &["int"]),
    ("tx.assetGroups[]", &["int"]),
    ("asset group property", &["AssetGroup"]),
    ("controlIs", &["AssetGroup"]),
    ("asset group inputs/outputs", &["AssetGroup", "int"]),
    ("tx.inputs[].assets", &["int"]),
    ("tx.inputs[].assets[]", &["int", "int"]),
    ("tx.inputs[].assets.lookup", &["int"]),
    ("tx.inputs[].assets.has", &["int"]),
    ("tx.inputs[].assets.tryLookup", &["int"]),
    ("requireRenewal", &["int"]),
];

pub(crate) fn param_types(name: &str) -> Option<Vec<&'static str>> {
    if let Some(builtin) = builtins::find(name) {
        return Some(builtin.params.iter().map(|(_, ty)| *ty).collect());
    }
    BUILTIN_SIGNATURES
        .iter()
        .find(|(builtin, _)| *builtin == name)
        .map(|(_, params)| params.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::types;
    use crate::language::types::ArkType;

    #[test]
    fn every_signature_is_unique_with_known_types() {
        let mut names: Vec<&str> = BUILTIN_SIGNATURES.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            BUILTIN_SIGNATURES.len(),
            "duplicate builtin name in the registry"
        );
        for (name, params) in BUILTIN_SIGNATURES {
            for declared in *params {
                let element = declared.strip_suffix("[]").unwrap_or(declared);
                let known = match ArkType::parse(element) {
                    ArkType::Struct(name) => types::builtin_struct_fields(&name).is_some(),
                    parsed => parsed != ArkType::Unknown,
                };
                assert!(known, "{name}: unknown type '{declared}'");
            }
        }
    }
}
