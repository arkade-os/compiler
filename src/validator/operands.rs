//! Positional parameter types of builtins and the VM's accepted values for constant operands.
//! Types use source syntax; `T[]` is an array of `T` whose length every `[]` operand of a call
//! shares. Builtins with a non-positional check (`cast`, `tunnel`) are validated by hand.

use crate::builtins;
use crate::language::constants::ConstantError;
use crate::models::constants;
use crate::models::{Expression, OperandDomainError, Path};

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
];

/// Builtin, operand index, operand name, and the inclusive ranges the VM accepts.
type Domain = (&'static str, usize, &'static str, &'static [(i128, i128)]);

/// The values the VM accepts for an operand, checked when the operand is a constant.
pub(crate) const CONSTANT_DOMAINS: &[Domain] = &[
    ("digest", 1, "hashType", &[(1, 5)]),
    ("sighash", 0, "hashType", &[(0, 3), (0x81, 0x83)]),
    ("ecAdd", 2, "curveId", &[(0, 2)]),
    ("ecMul", 2, "curveId", &[(0, 2)]),
    ("ecPairing", 2, "curveId", &[(2, 2)]),
    ("int2bytes", 1, "size", &[(0, 520)]),
    ("checkTime", 0, "timestamp", &[(0, i128::MAX)]),
    ("modExp", 1, "exponent", &[(0, i128::MAX)]),
    ("modExp", 2, "modulus", &[(1, i128::MAX)]),
    ("tx.packet", 0, "packet type", &[(0, 255)]),
    ("tx.inputs[].packet", 1, "packet type", &[(0, 255)]),
    // The VM takes any window, but one below 1 never opens before expiry.
    ("requireRenewal", 0, "window", &[(1, i128::MAX)]),
];

/// `None` also when `operand` has no domain or is not constant.
pub(crate) fn constant_domain_error(
    name: &str,
    index: usize,
    operand: &Expression,
    constant: &mut impl FnMut(&Path) -> Result<String, ConstantError>,
) -> Option<OperandDomainError> {
    if !CONSTANT_DOMAINS
        .iter()
        .any(|(builtin, at, ..)| *builtin == name && *at == index)
    {
        return None;
    }
    domain_error(name, index, constants::evaluate(operand, constant).ok()?)
}

/// The error of the constant `value` as operand `index` of `name`, if outside its domain.
pub(crate) fn domain_error(name: &str, index: usize, value: String) -> Option<OperandDomainError> {
    let &(builtin, _, operand_name, ranges) = CONSTANT_DOMAINS
        .iter()
        .find(|(builtin, at, ..)| *builtin == name && *at == index)?;
    let accepted = value.parse::<i128>().map_or_else(
        |_| {
            // An i128::MAX upper bound denotes an unbounded domain.
            !value.starts_with('-') && ranges.iter().any(|(_, high)| *high == i128::MAX)
        },
        |value| {
            ranges
                .iter()
                .any(|(low, high)| (*low..=*high).contains(&value))
        },
    );
    (!accepted).then_some(OperandDomainError {
        builtin,
        operand: operand_name,
        ranges,
        value,
    })
}

pub(crate) fn find(name: &str) -> Option<Vec<&'static str>> {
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
    use crate::language::types::ArkType;
    use crate::models;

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
                    ArkType::Struct(name) => models::builtin_struct_fields(&name).is_some(),
                    parsed => parsed != ArkType::Unknown,
                };
                assert!(known, "{name}: unknown type '{declared}'");
            }
        }
    }
}
