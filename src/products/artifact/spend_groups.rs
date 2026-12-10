//! The artifact's spend groups: each function's Arkade Script with the tapscript leaves that
//! tweak to it, then each leaf that tweaks to none, with the witness each leaf takes.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::back::tapscript::{default_leaf_asm, default_leaves, CheckedLeaf};
use crate::error::{CompileError, CompileErrorKind, InternalError};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, NamedTapscript, Parameter, Path, TapItem};
use crate::language::types::ArkType;
use crate::products::artifact::{AbiFunctionGroup, AbiLeaf, ArkadeScript, WitnessElement};

/// Tapscript inputs are scalars; the validator rejects array types here.
pub fn leaf_witness(ts: &NamedTapscript) -> Vec<WitnessElement> {
    let mut out = Vec::new();
    let injected = injected_signature_names(ts);
    for p in &ts.inputs {
        push_witness_param(p, injected.contains(&p.name), &mut out);
    }
    out
}

fn injected_signature_names(ts: &NamedTapscript) -> HashSet<String> {
    let mut names = HashSet::new();
    for item in &ts.items {
        if let TapItem::Sig { keys, sigs, .. } = item {
            for (key, sig) in keys.iter().zip(sigs) {
                if key.is_operator() {
                    names.insert(sig.to_string());
                }
            }
        }
    }
    names
}

fn push_witness_param(p: &Parameter, injected: bool, out: &mut Vec<WitnessElement>) {
    out.push(WitnessElement {
        name: p.name.clone(),
        elem_type: p.param_type.to_string(),
        encoding: p.param_type.ark_type().encoding().to_string(),
        injected,
    });
}

/// One group per function with its own script, then one per standalone leaf. `leaves` are the
/// contract's tapscripts as `prepare` checked them, in declaration order.
pub(crate) fn build_function_groups(
    contract: &Contract,
    leaves: &[CheckedLeaf],
    mut scripts: HashMap<String, ArkadeScript>,
) -> Result<Vec<AbiFunctionGroup>, CompileError> {
    // A tweak joins that function's group. A leaf that tweaks nothing keeps its own name.
    let mut grouped: BTreeMap<String, Vec<AbiLeaf>> = BTreeMap::new();

    // A shorter list would silently drop leaves from the artifact. `prepare` checks only the
    // tapscripts with a body, which are all of them here: an abstract contract never emits, and a
    // contract that is not abstract neither declares a tapscript nor keeps an inherited declaration.
    if leaves.len() != contract.tapscripts.len() {
        return Err(InternalError::LeavesMismatch.into());
    }
    for (ts, leaf) in contract.tapscripts.iter().zip(leaves) {
        let mut asm = leaf.asm();
        resolve_constructor_field_placeholders(&mut asm, contract)?;
        grouped
            .entry(leaf.group().to_string())
            .or_default()
            .push(AbiLeaf {
                name: ts.name.clone(),
                witness: leaf_witness(ts),
                asm,
            });
    }

    let mut groups = Vec::new();
    let default_leaves = default_leaves(contract);
    for f in contract
        .functions
        .iter()
        .filter(|f| contract.has_own_script(f))
    {
        let arkade = scripts.remove(&f.name);
        let mut leaves = grouped.remove(&f.name).unwrap_or_default();
        if default_leaves.contains(f.name.as_str()) {
            leaves.insert(0, synthesize_default_leaf(&f.name));
        }
        groups.push(AbiFunctionGroup {
            name: f.name.clone(),
            arkade,
            leaves,
        });
    }

    // Standalone groups follow function groups, in tapscript declaration order.
    for ts in &contract.tapscripts {
        if let Some((name, leaves)) = grouped.remove_entry(&ts.name) {
            groups.push(AbiFunctionGroup {
                name,
                arkade: None,
                leaves,
            });
        }
    }

    if !grouped.is_empty() {
        return Err(CompileErrorKind::UnassignedTapscriptGroups.into());
    }

    Ok(groups)
}

fn resolve_constructor_field_placeholders(
    asm: &mut [String],
    contract: &Contract,
) -> Result<(), CompileErrorKind> {
    let replacements = contract
        .parameters
        .iter()
        .map(|parameter| {
            let access = Path::new(&parameter.name);
            ast::flatten_value(&access, &parameter.param_type, &contract.structs)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .filter(|leaf| leaf.access.key() != leaf.emitted_name)
        .map(|leaf| {
            (
                format!("<{}>", leaf.access),
                format!("<{}>", leaf.emitted_name),
            )
        })
        .collect::<HashMap<_, _>>();
    for token in asm {
        if let Some(replacement) = replacements.get(token) {
            *token = replacement.clone();
        }
    }
    Ok(())
}

/// `checkSig(operatorSig, tweak(operator, fn))`.
fn synthesize_default_leaf(func: &str) -> AbiLeaf {
    AbiLeaf {
        name: func.to_string(),
        witness: vec![WitnessElement {
            name: "operatorSig".into(),
            elem_type: "signature".into(),
            encoding: ArkType::Signature.encoding().to_string(),
            injected: true,
        }],
        asm: default_leaf_asm(func),
    }
}
