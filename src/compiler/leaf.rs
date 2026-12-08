//! The closure items each tapscript leaf's `require`s state, built once the constants a file can
//! read are known: constants folded into literals, bindings into paths, and keys checked.

use std::collections::HashSet;
use std::result;

use crate::compiler::error::CompileError;
use crate::language::constants::ConstantError;
use crate::language::types::ArkType;
use crate::models::constants::{self, constant_value};
use crate::models::{
    Constant, Contract, ExprKind, Expression, KeyExpr, Parameter, Path, TapCheck, TapItem, TapKey,
    TapOperand, TapRequire,
};
use crate::parser::ParseError;

type Result<T, E = ParseError> = result::Result<T, E>;

/// Fill each tapscript's items from its requires, with `contract`'s constants, its own also
/// as `Contract.NAME`.
pub(crate) fn fill(contract: &mut Contract) -> Result<(), CompileError> {
    let qualified = contract
        .constants
        .iter()
        .filter(|c| !c.name.contains('.'))
        .map(|constant| Constant {
            name: format!("{}.{}", contract.name, constant.name),
            ..constant.clone()
        });
    let constants: Vec<_> = contract
        .constants
        .iter()
        .cloned()
        .chain(qualified)
        .collect();
    for tapscript in &mut contract.tapscripts {
        let (name, inputs) = (&tapscript.name, &tapscript.inputs);
        tapscript.items = items(name, inputs, &tapscript.requires, &constants)
            .map_err(|error| error.at(tapscript.declaration))?;
    }
    Ok(())
}

/// The leaf items `requires` of `tapscript` state, with `constants` folded in; a witness input
/// among `inputs` consumed twice is an error.
fn items(
    tapscript: &str,
    inputs: &[Parameter],
    requires: &[TapRequire],
    constants: &[Constant],
) -> Result<Vec<TapItem>, CompileError> {
    let mut consumed = HashSet::new();
    let mut items = Vec::new();
    for require in requires {
        let item = tap_item(&require.check, constants)
            .map_err(|e| CompileError::from(e).at(require.span))?;
        let operands = match (&item, &require.check) {
            (
                TapItem::Hash { preimage, .. },
                TapCheck::Hash {
                    preimage: written, ..
                },
            ) => {
                vec![(preimage, written)]
            }
            (TapItem::Sig { sigs, .. }, TapCheck::Sig { sigs: written, .. }) => {
                sigs.iter().zip(written).collect()
            }
            _ => Vec::new(),
        };
        for (path, written) in operands {
            let input = path.key();
            if inputs.iter().any(|p| p.name == input) && !consumed.insert(input.clone()) {
                let tapscript = tapscript.to_string();
                let error = ParseError::WitnessInputReused { tapscript, input };
                return Err(CompileError::from(error).at(written.span));
            }
        }
        items.push(item);
    }
    Ok(items)
}

fn tap_item(check: &TapCheck, constants: &[Constant]) -> Result<TapItem> {
    match check {
        TapCheck::Hash {
            hash_fn,
            preimage,
            hash,
        } => {
            let preimage_path =
                operand_path(preimage, constants).ok_or_else(|| ParseError::PreimageNotInput {
                    preimage: preimage.source_text(),
                })?;
            let hash = match &hash.kind {
                ExprKind::Literal(value) => TapOperand::Literal(value.clone()),
                _ => {
                    let path = binding(hash, constants)?;
                    match constant_value(&path, constants) {
                        Some(value) if value.starts_with("0x") => TapOperand::Literal(value),
                        _ => TapOperand::Name(path),
                    }
                }
            };
            Ok(TapItem::Hash {
                hash_fn: hash_fn.clone(),
                preimage: preimage_path,
                hash,
            })
        }
        TapCheck::Timelock {
            relative,
            value,
            unit,
        } => {
            let (value, unit) = (time_value(value, constants)?, *unit);
            Ok(match relative {
                true => TapItem::Older { value, unit },
                false => TapItem::After { value, unit },
            })
        }
        TapCheck::Sig { keys, sigs } => Ok(TapItem::Sig {
            keys: (keys.iter())
                .map(|key| key_expr(key, constants))
                .collect::<Result<_>>()?,
            sigs: (sigs.iter())
                .map(|sig| binding(sig, constants))
                .collect::<Result<_>>()?,
        }),
    }
}

/// A timelock value: a literal, with constants folded in, or the binding it reads.
fn time_value(value: &Expression, constants: &[Constant]) -> Result<TapOperand> {
    let mut constant =
        |path: &Path| constant_value(path, constants).ok_or_else(|| ConstantError::unknown(path));
    if let Ok(literal) = constants::evaluate(value, &mut constant) {
        return Ok(TapOperand::Literal(literal));
    }
    operand_path(value, constants)
        .map(TapOperand::Name)
        .ok_or_else(|| ParseError::TimelockNotOperand {
            value: value.source_text(),
        })
}

/// The binding `operand` reads, with each index evaluated from the constants, or `None` for
/// any other expression or an index that is not constant.
fn operand_path(operand: &Expression, constants: &[Constant]) -> Option<Path> {
    let index = |index: &Expression| {
        let mut constant = |path: &Path| {
            constant_value(path, constants).ok_or_else(|| ConstantError::unknown(path))
        };
        constants::evaluate(index, &mut constant).ok()?.parse().ok()
    };
    match &operand.kind {
        ExprKind::Name(path) => Some(path.clone()),
        ExprKind::ArrayIndex { array, index: at } => Some(array.clone().index(index(at)?)),
        ExprKind::IndexAccess { value, index: at } => {
            Some(operand_path(value, constants)?.index(index(at)?))
        }
        ExprKind::FieldAccess { value, field } => {
            Some(operand_path(value, constants)?.field(field))
        }
        _ => None,
    }
}

fn binding(binding: &Expression, constants: &[Constant]) -> Result<Path> {
    operand_path(binding, constants).ok_or_else(|| ParseError::IndexNotConstant {
        binding: binding.source_text(),
    })
}

/// A key: a pubkey binding, a 32-byte pubkey constant or `tweak(base, func)`.
fn key_expr(key: &TapKey, constants: &[Constant]) -> Result<KeyExpr> {
    match key {
        TapKey::Binding(written) => {
            let path = binding(written, constants)?;
            let pubkey = constants
                .iter()
                .any(|c| c.name == path.key() && c.const_type.ark_type() == ArkType::Bytes);
            if !pubkey {
                return Ok(KeyExpr::Ident(path));
            }
            // BIP-342 checks accept any signature for a key of another non-zero length.
            let Some(value) = constant_value(&path, constants) else {
                return Err(ParseError::UnknownConstant { path });
            };
            match (value.len() - 2) / 2 {
                32 => Ok(KeyExpr::Literal(value)),
                width => Err(ParseError::TapscriptKeyWidth { key: path, width }),
            }
        }
        TapKey::Tweak { base, func, .. } => Ok(KeyExpr::Tweak {
            base: base.clone(),
            func: func.clone(),
        }),
    }
}
