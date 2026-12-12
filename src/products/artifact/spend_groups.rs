//! The artifact's spend groups: each function's Arkade Script with the tapscript leaves that
//! tweak to it, then each leaf that tweaks to none, with the witness each leaf takes.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::back::tapscript::{default_leaf_asm, leaf_asm};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, Path};
use crate::front::tapscript::{has_own_script, CheckedLeaf};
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
        .filter(|f| has_own_script(f, leaves))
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
