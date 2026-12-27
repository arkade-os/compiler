//! Self-check of compiled [`ContractJson`]: structural invariants every valid source satisfies,
//! so an error here is a compiler bug, not a user error.

use std::collections::HashSet;

use crate::front::rules::ValidationError;
use crate::front::syntax::ast;
use crate::front::syntax::ast::Path;
use crate::products::artifact::ContractJson;

pub(crate) fn violations(output: &ContractJson) -> Vec<ValidationError> {
    let mut issues = Vec::new();

    if output.functions.is_empty() {
        issues.push(ValidationError::NoSpendGroups);
    }

    // Every placeholder but `<CONTRACT:...>` in an Arkade Script names a constructor input leaf,
    // and an optimized script pushes each at most once.
    let placeholders: Result<HashSet<_>, _> = output
        .parameters
        .iter()
        .map(|p| ast::flatten_value(&Path::new(&p.name), &p.param_type, &output.structs))
        .flat_map(|leaves| match leaves {
            Ok(leaves) => leaves
                .into_iter()
                .map(|l| Ok(format!("<{}>", l.emitted_name)))
                .collect(),
            Err(error) => vec![Err(error)],
        })
        .collect();
    let optimized = output
        .compiler
        .as_ref()
        .and_then(|compiler| compiler.options)
        .is_some_and(|options| options.optimize);

    for group in &output.functions {
        let name = || group.name.clone();
        if group.leaves.is_empty() {
            issues.push(ValidationError::GroupWithoutLeaves { group: name() });
        }
        if let Some(arkade) = &group.arkade {
            if arkade.asm.is_empty() {
                issues.push(ValidationError::EmptyArkadeAsm { group: name() });
            }
            let placeholders = match &placeholders {
                Ok(set) => set,
                Err(error) => {
                    issues.push(ValidationError::InvalidTypeLayout {
                        group: name(),
                        error: error.clone(),
                    });
                    continue;
                }
            };
            let mut pushed = HashSet::new();
            if arkade
                .asm
                .iter()
                .filter(|token| {
                    token.starts_with('<')
                        && token.ends_with('>')
                        && !token.starts_with("<CONTRACT:")
                })
                .any(|token| !placeholders.contains(token) || optimized && !pushed.insert(token))
            {
                issues.push(ValidationError::InvalidPlaceholder { group: name() });
            }
        }
        for leaf in &group.leaves {
            let leaf_name = leaf.name.clone();
            if leaf.asm.is_empty() {
                let leaf = leaf_name.clone();
                issues.push(ValidationError::EmptyLeafAsm {
                    leaf,
                    group: name(),
                });
            }
            // Signatures are witness data. Matched case-insensitively, as a leaked placeholder
            // may be `<ownersig>` or `<operatorSig>`; a constructor key may be named `adminSig`
            // unless a witness element of the leaf, such as the injected `operatorSig`, is too.
            if leaf
                .asm
                .iter()
                .filter_map(|token| Some((token, token.strip_prefix('<')?.strip_suffix('>')?)))
                .any(|(token, name)| {
                    name.chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_')
                        && name.to_ascii_lowercase().ends_with("sig")
                        && (leaf.witness.iter().any(|element| element.name == name)
                            || !placeholders.as_ref().is_ok_and(|p| p.contains(token)))
                })
            {
                let leaf = leaf_name;
                issues.push(ValidationError::SignatureInLeafAsm {
                    leaf,
                    group: name(),
                });
            }
        }
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::front::syntax::ast::Parameter;
    use crate::products::artifact::{
        AbiFunctionGroup, AbiLeaf, WitnessElement, ARTIFACT_FORMAT_VERSION,
    };

    #[test]
    fn output_validation_checks_constructor_placeholders() {
        let output = crate::compile("contract C(int unused, int[2] values, int limit) { function spend() { require(values[0] > limit); } }").unwrap();
        assert_eq!(
            output.functions[0].arkade.as_ref().unwrap().asm,
            [
                "0x74797065",
                "OP_INSPECTINTENTMESSAGE",
                "OP_NOT",
                "OP_VERIFY",
                "OP_DROP",
                "<values.0>",
                "<limit>",
                "OP_GREATERTHAN"
            ]
        );
        for (placeholders, optimize, valid) in [
            (["<values.0>", "<limit>"], true, true),
            (["<limit>", "<limit>"], true, false),
            (["<limit>", "<limit>"], false, true),
            (["<unknown>", "<limit>"], false, false),
        ] {
            let mut output = output.clone();
            let compiler = output.compiler.as_mut().unwrap();
            compiler.options.as_mut().unwrap().optimize = optimize;
            let asm = &mut output.functions[0].arkade.as_mut().unwrap().asm;
            asm.splice(5..7, placeholders.into_iter().map(String::from));
            let result = violations(&output).is_empty();
            assert_eq!(result, valid, "{placeholders:?} optimize: {optimize}");
        }
    }

    fn make_output(name: &str) -> ContractJson {
        let witness = vec![WitnessElement {
            name: "sig".to_string(),
            elem_type: "signature".to_string(),
            encoding: "schnorr-64".to_string(),
            injected: false,
        }];
        ContractJson {
            format_version: ARTIFACT_FORMAT_VERSION,
            name: name.to_string(),
            structs: vec![],
            parameters: vec![],
            functions: vec![AbiFunctionGroup {
                name: "spend".to_string(),
                arkade: None,
                leaves: vec![AbiLeaf {
                    name: "spend".to_string(),
                    witness,
                    asm: vec!["OP_CHECKSIG".to_string()],
                }],
            }],
            contracts: Default::default(),
            code_hash: None,
            source: None,
            compiler: None,
            updated_at: None,
            fingerprint: None,
            warnings: vec![],
        }
    }

    #[test]
    fn valid_output_has_no_errors() {
        let output = make_output("Simple");
        let issues = violations(&output);
        assert!(issues.is_empty());
    }

    #[test]
    fn empty_asm_is_output_error() {
        let mut output = make_output("Bad");
        output.functions[0].leaves[0].asm.clear();
        let issues = violations(&output);
        assert!(!issues.is_empty());
        assert!(issues
            .iter()
            .any(|i| matches!(i, ValidationError::EmptyLeafAsm { .. })));
    }

    #[test]
    fn signature_placeholder_in_leaf_asm_is_output_error() {
        for leaked in ["<operatorSig>", "<ownersig>", "<sig>"] {
            let mut output = make_output("Leak");
            output.functions[0].leaves[0].asm = vec![leaked.to_string()];
            // A constructor key named like the leaf's witness signature does not hide its leak.
            output.parameters = vec![Parameter {
                span: Default::default(),
                name: "sig".to_string(),
                param_type: "pubkey".into(),
            }];
            let issues = violations(&output);
            assert!(
                !issues.is_empty(),
                "leaked placeholder {leaked} must be an output error"
            );
            assert!(
                issues
                    .iter()
                    .any(|i| matches!(i, ValidationError::SignatureInLeafAsm { .. })),
                "expected sig-leak message for {leaked}"
            );
        }
    }
}
