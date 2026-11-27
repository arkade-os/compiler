//! Signature table for builtins whose arguments are a fixed, positional list
//! of expected types. One entry per builtin, name and expected types
//! declared once; [`operands`] extracts the matching argument expressions
//! from the AST in the same order, so a caller only has to zip the two and
//! compare — the alternative to declaring "digest expects (bytes, int)"
//! again at every checking site.
//!
//! Parameter types use source syntax and parse with [`crate::types::ArkType::parse`].
//! `T[]` is an array of `T` whose length is taken from the first `[]`
//! operand, so every `[]` operand of a call must have the same length.
//!
//! Builtins whose check isn't a fixed positional-type comparison (`cast`,
//! `tunnel`, `checkSig`, ...) aren't here; they keep their own hand-written
//! check in the validator.

use crate::builtins;
use crate::compiler::constants;
use crate::models::{ExprKind, Expression, Path};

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

/// Why `operand`, the one at `index` of builtin `name`, is outside its domain, when it has one
/// and `constant` evaluates it.
pub(crate) fn constant_domain_error(
    name: &str,
    index: usize,
    operand: &Expression,
    constant: &mut impl FnMut(&Path) -> Result<String, String>,
) -> Option<String> {
    let &(.., operand_name, ranges) = CONSTANT_DOMAINS
        .iter()
        .find(|(builtin, at, ..)| *builtin == name && *at == index)?;
    let value = constants::evaluate(operand, constant).ok()?;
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
    if accepted {
        return None;
    }
    let allowed = ranges
        .iter()
        .map(|(low, high)| match (*low, *high) {
            (low, i128::MAX) => format!("at least {low}"),
            (low, high) if low == high => low.to_string(),
            (low, high) => format!("{low} to {high}"),
        })
        .collect::<Vec<_>>()
        .join(" or ");
    Some(format!(
        "{name} {operand_name} must be {allowed}, got {value}"
    ))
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

/// If `expr` is a registered builtin, its name and argument expressions in
/// the same order as [`find`]'s signature. Purely structural: which field
/// belongs to which builtin, no type information — the table is the only
/// place expected types live.
pub(crate) fn operands(expr: &Expression) -> Option<(&'static str, Vec<&Expression>)> {
    Some(match &expr.kind {
        ExprKind::Builtin { builtin, args } => (builtin.name, args.iter().collect()),
        ExprKind::PacketInspect { packet_type, .. } => ("tx.packet", vec![packet_type]),
        ExprKind::IntentInspect { path, .. } => ("tx.proof", vec![path]),
        ExprKind::InputPacketInspect {
            index, packet_type, ..
        } => ("tx.inputs[].packet", vec![index, packet_type]),
        ExprKind::InputIntrospection { index, .. } => ("tx.inputs[]", vec![index]),
        ExprKind::OutputIntrospection { index, .. } => ("tx.outputs[]", vec![index]),
        ExprKind::AssetGroupAt { index } => ("tx.assetGroups[]", vec![index]),
        ExprKind::GroupProperty { group, .. } => ("asset group property", vec![group]),
        ExprKind::GroupControlIs { group, .. } => ("controlIs", vec![group]),
        ExprKind::GroupIOAccess {
            group, io_index, ..
        } => ("asset group inputs/outputs", vec![group, io_index]),
        ExprKind::AssetCount { index, .. } => ("tx.inputs[].assets", vec![index]),
        ExprKind::AssetAt {
            io_index,
            asset_index,
            ..
        } => ("tx.inputs[].assets[]", vec![io_index, asset_index]),
        ExprKind::AssetLookup { index, .. } => ("tx.inputs[].assets.lookup", vec![index]),
        ExprKind::AssetHas { index, .. } => ("tx.inputs[].assets.has", vec![index]),
        ExprKind::AssetTryLookup { index, .. } => ("tx.inputs[].assets.tryLookup", vec![index]),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models;
    use crate::types::ArkType;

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
