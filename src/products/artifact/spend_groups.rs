//! The artifact's spend groups: each function's Arkade Script with the tapscript leaves that
//! tweak to it, then each leaf that tweaks to none, with the witness each leaf takes.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::back::tapscript::{default_leaf_asm, leaf_asm};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, Path};
use crate::front::tapscript::CheckedLeaf;
use crate::language::types::ArkType;
use crate::products::artifact::{AbiFunctionGroup, AbiLeaf, ArkadeScript, Error, WitnessElement};

fn leaf_witness(leaf: &CheckedLeaf) -> Vec<WitnessElement> {
    let inputs = leaf.witness.iter().map(|input| WitnessElement {
        name: input.name.clone(),
        elem_type: input.ty.to_string(),
        encoding: input.ty.ark_type().encoding().to_string(),
        injected: input.injected,
    });
    inputs.collect()
}

/// One group per function with its own script, then one per standalone leaf. `leaves` are the
/// contract's tapscripts as `check_module` checked them, in declaration order.
pub(crate) fn build(
    contract: &Contract,
    leaves: &[CheckedLeaf],
    mut scripts: HashMap<String, ArkadeScript>,
) -> Result<Vec<AbiFunctionGroup>, Error> {
    // A tweak joins that function's group. A leaf that tweaks nothing keeps its own name.
    let mut grouped: BTreeMap<String, Vec<AbiLeaf>> = BTreeMap::new();

    // A shorter list would silently drop leaves from the artifact. `check_module` checks only the
    // tapscripts with a body, which are all of them here: an abstract contract never emits, and a
    // contract that is not abstract neither declares a tapscript nor keeps an inherited declaration.
    if leaves.len() != contract.tapscripts.len() {
        return Err(Error::LeavesMismatch);
    }
    for leaf in leaves {
        let mut asm = leaf_asm(leaf);
        resolve_constructor_field_placeholders(&mut asm, contract)?;
        grouped
            .entry(leaf.group.clone())
            .or_default()
            .push(AbiLeaf {
                name: leaf.name.clone(),
                witness: leaf_witness(leaf),
                asm,
            });
    }

    let mut groups = Vec::new();
    let offchain: HashSet<&str> = (leaves.iter().filter(|leaf| leaf.forfeit))
        .map(|leaf| leaf.group.as_str())
        .collect();
    for f in contract
        .functions
        .iter()
        .filter(|f| contract.has_own_script(f))
    {
        let arkade = scripts.remove(&f.name);
        let mut leaves = grouped.remove(&f.name).unwrap_or_default();
        // A CSV leaf leaves the default beside it, which keeps the script reachable offchain.
        if !f.is_private && !offchain.contains(f.name.as_str()) {
            leaves.insert(0, synthesize_default_leaf(&f.name));
        }
        groups.push(AbiFunctionGroup {
            name: f.name.clone(),
            arkade,
            leaves,
        });
    }

    // Standalone groups follow function groups, in tapscript declaration order.
    for leaf in leaves {
        if let Some((name, leaves)) = grouped.remove_entry(&leaf.name) {
            groups.push(AbiFunctionGroup {
                name,
                arkade: None,
                leaves,
            });
        }
    }

    if !grouped.is_empty() {
        return Err(Error::UnassignedTapscriptGroups);
    }

    Ok(groups)
}

fn resolve_constructor_field_placeholders(
    asm: &mut [String],
    contract: &Contract,
) -> Result<(), Error> {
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
