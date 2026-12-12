use super::*;
use crate::back::tapscript::emit_leaf_asm;
use crate::diagnostics::Span;
use crate::front::syntax::ast::{Contract, Function, Parameter, Path};
use crate::pipeline::compile;
use crate::products::artifact::AbiFunctionGroup;

fn ts(items: Vec<TapItem>) -> NamedTapscript {
    NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "t".into(),
        inputs: vec![],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items,
    }
}
fn ident(s: &str) -> KeyExpr {
    KeyExpr::Ident(s.into())
}

#[test]
fn plain_multisig_is_forfeit() {
    let c = parse_closure(&ts(vec![TapItem::Sig {
        keys: vec![ident("operator"), ident("owner")],
        sigs: vec!["operatorSig".into(), "ownerSig".into()],
    }]))
    .unwrap();
    assert_eq!(c.class, ClosureClass::Multisig);
    assert!(c.class.is_forfeit());
}

#[test]
fn condition_then_multisig_is_condition_multisig() {
    let c = parse_closure(&ts(vec![
        TapItem::Hash {
            hash_fn: HashFn::Hash160,
            preimage: "preimage".into(),
            hash: TapOperand::Name("preimageHash".into()),
        },
        TapItem::Sig {
            keys: vec![ident("operator"), ident("owner")],
            sigs: vec!["operatorSig".into(), "ownerSig".into()],
        },
    ]))
    .unwrap();
    assert_eq!(c.class, ClosureClass::ConditionMultisig);
}

#[test]
fn older_then_multisig_is_csv_exit() {
    let c = parse_closure(&ts(vec![
        TapItem::Older {
            value: TapOperand::Literal("512".into()),
            unit: None,
        },
        TapItem::Sig {
            keys: vec![ident("owner")],
            sigs: vec!["ownerSig".into()],
        },
    ]))
    .unwrap();
    assert_eq!(c.class, ClosureClass::CsvMultisig);
}

#[test]
fn after_then_multisig_is_cltv_forfeit() {
    let c = parse_closure(&ts(vec![
        TapItem::After {
            value: TapOperand::Name("cancelTime".into()),
            unit: None,
        },
        TapItem::Sig {
            keys: vec![ident("backup"), ident("operator")],
            sigs: vec!["backupSig".into(), "operatorSig".into()],
        },
    ]))
    .unwrap();
    assert_eq!(c.class, ClosureClass::CltvMultisig);
}

#[test]
fn condition_plus_cltv_is_rejected() {
    let err = parse_closure(&ts(vec![
        TapItem::Hash {
            hash_fn: HashFn::Hash160,
            preimage: "p".into(),
            hash: TapOperand::Name("h".into()),
        },
        TapItem::After {
            value: TapOperand::Name("t".into()),
            unit: None,
        },
        TapItem::Sig {
            keys: vec![ident("operator")],
            sigs: vec!["operatorSig".into()],
        },
    ]))
    .unwrap_err();
    assert!(
        matches!(err, TapscriptError::ConditionWithCltv { .. }),
        "got: {err}"
    );
}

#[test]
fn missing_multisig_is_rejected() {
    let err = parse_closure(&ts(vec![TapItem::Older {
        value: TapOperand::Name("x".into()),
        unit: None,
    }]))
    .unwrap_err();
    assert!(
        matches!(err, TapscriptError::MissingSignatureCheck { .. }),
        "got: {err}"
    );
}

#[test]
fn out_of_order_condition_after_multisig_is_rejected() {
    let err = parse_closure(&ts(vec![
        TapItem::Sig {
            keys: vec![ident("operator")],
            sigs: vec!["operatorSig".into()],
        },
        TapItem::Hash {
            hash_fn: HashFn::Hash160,
            preimage: "p".into(),
            hash: TapOperand::Name("h".into()),
        },
    ]))
    .unwrap_err();
    assert!(
        matches!(err, TapscriptError::ConditionAfterMultisig { .. }),
        "got: {err}"
    );
}

#[test]
fn empty_key_set_is_rejected() {
    assert!(parse_closure(&ts(vec![TapItem::Sig {
        keys: vec![],
        sigs: vec![],
    }]))
    .is_err());
}

fn contract_with(funcs: &[&str], tapscripts: Vec<NamedTapscript>) -> Contract {
    Contract {
        span: Default::default(),
        name: "C".into(),
        is_library: false,
        is_abstract: false,
        bases: vec![],
        declaration: Default::default(),
        attributes: vec![],
        structs: vec![],
        parameters: vec![
            Parameter {
                span: Default::default(),
                name: "owner".into(),
                param_type: "pubkey".into(),
            },
            Parameter {
                span: Default::default(),
                name: "backup".into(),
                param_type: "pubkey".into(),
            },
        ],
        functions: funcs
            .iter()
            .map(|n| Function {
                declaration: Default::default(),
                name: (*n).into(),
                span: Span { start: 0, end: 0 },
                parameters: vec![],
                statements: vec![],
                is_private: false,
                is_static: false,
                is_exported: false,
                return_type: None,
                attributes: vec![],
                has_body: true,
                is_override: false,
                override_list: Vec::new(),
                is_virtual: false,
                origin: None,
            })
            .collect(),
        tapscripts,
        imports: vec![],
        constants: vec![],
    }
}

fn sig(keys: Vec<KeyExpr>) -> TapItem {
    let sigs = keys
        .iter()
        .enumerate()
        .map(|(i, _)| Path::new(format!("s{i}")))
        .collect();
    TapItem::Sig { keys, sigs }
}

/// `signature` inputs `s0..sn` matching the names `sig()` generates.
fn sig_params(n: usize) -> Vec<Parameter> {
    (0..n)
        .map(|i| Parameter {
            span: Default::default(),
            name: format!("s{i}"),
            param_type: "signature".into(),
        })
        .collect()
}

fn named(name: &str, keys: Vec<KeyExpr>) -> NamedTapscript {
    NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: name.into(),
        inputs: sig_params(keys.len()),
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![sig(keys)],
    }
}

fn tweak(base: &str, func: &str) -> KeyExpr {
    KeyExpr::Tweak {
        base: base.into(),
        func: func.into(),
    }
}

#[test]
fn name_matched_tweaks_a_key_to_its_function() {
    let c = contract_with(&["claim"], vec![]);
    for keys in [
        vec![tweak("operator", "claim")],
        vec![ident("operator"), tweak("owner", "claim")],
    ] {
        check_function_leaf(&c, None, &named("claim", keys)).unwrap();
    }
}

#[test]
fn name_matched_without_a_tweak_is_error() {
    let c = contract_with(&["claim"], vec![]);
    // Bare `operator` is never tweaked implicitly, even on a leaf named after a function.
    for keys in [
        vec![ident("operator")],
        vec![ident("operator"), ident("owner")],
    ] {
        let err = check_function_leaf(&c, None, &named("claim", keys)).unwrap_err();
        assert!(
            matches!(err, TapscriptError::MissingFunctionTweak { .. }),
            "got: {err}"
        );
    }
}

#[test]
fn name_matched_with_a_tweak_to_another_function_is_error() {
    let c = contract_with(&["claim", "refund"], vec![]);
    let err = check_function_leaf(&c, None, &named("claim", vec![tweak("operator", "refund")]))
        .unwrap_err();
    assert!(
        matches!(&err, TapscriptError::TweakToOtherFunction { func, .. } if func == "refund"),
        "got: {err}"
    );
}

#[test]
fn bare_operator_pushes_the_untweaked_key() {
    let leaf = named("weird", vec![ident("operator"), ident("owner")]);
    let c = contract_with(&["claim"], vec![leaf.clone()]);
    check_function_leaf(&c, None, &leaf).unwrap();
    assert_eq!(
        tweak_function(&leaf.name, &closure_of(&leaf).keys),
        Ok(None)
    );
    let asm = emit_leaf_asm(&resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)).unwrap());
    assert_eq!(
        asm,
        [
            "<OPERATOR_KEY>",
            "OP_CHECKSIGVERIFY",
            "<owner>",
            "OP_CHECKSIG"
        ]
    );
}

#[test]
fn standalone_tweak_groups_under_target() {
    let leaf = named("direct", vec![tweak("operator", "claim")]);
    let c = contract_with(&["claim"], vec![leaf.clone()]);
    check_function_leaf(&c, None, &leaf).unwrap();
    assert_eq!(
        tweak_function(&leaf.name, &closure_of(&leaf).keys).unwrap(),
        Some("claim".into())
    );
    let asm = emit_leaf_asm(&resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)).unwrap());
    assert_eq!(asm, ["<OPERATOR_KEY:claim>", "OP_CHECKSIG"]);
}

#[test]
fn tweak_to_missing_function_is_error() {
    let leaf = named("direct", vec![tweak("operator", "nope")]);
    let c = contract_with(&["claim"], vec![leaf.clone()]);
    let err = resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)).unwrap_err();
    assert!(
        matches!(&err, TapscriptError::UnknownTweakFunction { func, .. } if func == "nope"),
        "got: {err}"
    );
}

#[test]
fn ambiguous_tweak_targets_are_error() {
    let leaf = named(
        "direct",
        vec![tweak("operator", "claim"), tweak("operator", "refund")],
    );
    let c = contract_with(&["claim", "refund"], vec![leaf.clone()]);
    let err = resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)).unwrap_err();
    assert!(
        matches!(err, TapscriptError::TweakTargetsDiffer { .. }),
        "got: {err}"
    );
}

#[test]
fn pure_standalone_tweaks_nothing() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "unilateral".into(),
        inputs: vec![],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![sig(vec![ident("owner")])],
    };
    let c = contract_with(&["claim"], vec![leaf.clone()]);
    check_function_leaf(&c, None, &leaf).unwrap();
}

fn closure_of(leaf: &NamedTapscript) -> Closure {
    parse_closure(leaf).unwrap()
}

/// The leaf's assembly, resolved against a contract with these constructor parameters.
fn leaf_asm(params: &[(&str, &str)], leaf: &NamedTapscript) -> Vec<String> {
    let mut c = contract_with(&[leaf.name.as_str()], vec![leaf.clone()]);
    c.parameters = params
        .iter()
        .map(|(name, param_type)| Parameter {
            span: Default::default(),
            name: (*name).into(),
            param_type: (*param_type).into(),
        })
        .collect();
    emit_leaf_asm(&resolve_leaf_script(&c, None, leaf, &closure_of(leaf)).unwrap())
}

#[test]
fn forfeit_without_operator_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "liquidate".into(),
        inputs: sig_params(2),
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![sig(vec![ident("owner"), ident("backup")])],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(err, TapscriptError::ForfeitWithoutOperator { .. }),
        "got: {err}"
    );
}

#[test]
fn forfeit_with_a_tweaked_operator_is_accepted() {
    let leaf = named(
        "liquidate",
        vec![tweak("operator", "claim"), ident("owner")],
    );
    let c = contract_with(&["claim"], vec![leaf.clone()]);
    assert!(resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)).is_ok());
}

#[test]
fn csv_exit_without_operator_is_accepted() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "unilateral".into(),
        inputs: sig_params(1),
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::Older {
                value: TapOperand::Literal("512".into()),
                unit: None,
            },
            sig(vec![ident("owner")]),
        ],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    assert!(resolve_leaf_script(&c, None, &leaf, &cl).is_ok());
}

#[test]
fn unknown_key_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "x".into(),
        inputs: vec![],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![sig(vec![ident("operator"), ident("ghost")])],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(err, TapscriptError::UnknownKey { .. }),
        "got: {err}"
    );
}

#[test]
fn timelock_operands_are_range_checked() {
    use TimeUnit::{Blocks, Seconds};
    for (csv, value, unit, expected) in [
        (true, "144", None, None),
        (true, "4194305", None, None),
        (true, "65536", None, Some("sets only the 16 value bits")),
        (
            true,
            "2147483648",
            None,
            Some("sets only the 16 value bits"),
        ),
        (true, "-1", None, Some("sets only the 16 value bits")),
        (true, "144", Some(Blocks), None),
        (true, "65535", Some(Blocks), None),
        (true, "0", Some(Blocks), Some("1..=65535 blocks")),
        (true, "65536", Some(Blocks), Some("1..=65535 blocks")),
        (true, "512", Some(Seconds), None),
        (true, "33553920", Some(Seconds), None),
        (
            true,
            "144",
            Some(Seconds),
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            true,
            "33554432",
            Some(Seconds),
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            true,
            "-512",
            Some(Seconds),
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            true,
            "99999999999999999999999999999999999999999",
            Some(Seconds),
            Some("33553920"),
        ),
        (true, "operatorExitDelay", None, None),
        (
            true,
            "operatorExitDelay",
            Some(Seconds),
            Some("has its own unit"),
        ),
        (
            true,
            "owner",
            Some(Blocks),
            Some("pass `owner` without a unit"),
        ),
        (
            true,
            "0x00",
            Some(Blocks),
            Some("takes an integer literal or constant"),
        ),
        (true, "typo", None, Some("is not a literal")),
        (false, "4294967295", None, None),
        (
            false,
            "4294967296",
            None,
            Some("locktime in 0..=4294967295"),
        ),
        (false, "800000", Some(Blocks), None),
        (
            false,
            "500000000",
            Some(Blocks),
            Some("block height in 1..=499999999"),
        ),
        (false, "1700000000", Some(Seconds), None),
        (
            false,
            "800000",
            Some(Seconds),
            Some("Unix timestamp in 500000000..=4294967295"),
        ),
    ] {
        let value = match value.parse::<i128>() {
            Ok(_) => TapOperand::Literal(value.to_string()),
            Err(_) => TapOperand::Name(value.into()),
        };
        let timelock = if csv {
            TapItem::Older {
                value: value.clone(),
                unit,
            }
        } else {
            TapItem::After {
                value: value.clone(),
                unit,
            }
        };
        let leaf = NamedTapscript {
            span: Default::default(),
            declaration: Default::default(),
            attributes: vec![],
            name: "exit".into(),
            inputs: sig_params(2),
            requires: vec![],
            has_body: true,
            is_override: false,
            override_list: Vec::new(),
            is_virtual: false,
            origin: None,
            items: vec![timelock, sig(vec![ident("operator"), ident("owner")])],
        };
        let c = contract_with(&[], vec![leaf.clone()]);
        match (
            resolve_leaf_script(&c, None, &leaf, &closure_of(&leaf)),
            expected,
        ) {
            (Err(err), Some(expected)) => {
                assert!(err.to_string().contains(expected), "{value}: {err}")
            }
            (result, expected) => {
                assert!(result.is_ok() && expected.is_none(), "{value}: {result:?}")
            }
        }
    }
}

#[test]
fn misaligned_sig_and_key_count_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "x".into(),
        inputs: vec![Parameter {
            span: Default::default(),
            name: "operatorSig".into(),
            param_type: "signature".into(),
        }],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![TapItem::Sig {
            keys: vec![ident("operator"), tweak("operator", "x")],
            sigs: vec!["operatorSig".into()],
        }],
    };
    let c = contract_with(&["x"], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(err, TapscriptError::SignatureCountMismatch { .. }),
        "got: {err}"
    );
}

#[test]
fn undeclared_signature_operand_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "x".into(),
        inputs: vec![],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![TapItem::Sig {
            keys: vec![ident("operator")],
            sigs: vec!["ghostSig".into()],
        }],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(err, TapscriptError::UndeclaredSignature { .. }),
        "got: {err}"
    );
}

#[test]
fn undeclared_timelock_operand_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "exit".into(),
        inputs: sig_params(1),
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::After {
                value: TapOperand::Name("typoDelay".into()),
                unit: None,
            },
            sig(vec![ident("owner")]),
        ],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(&err, TapscriptError::TimelockNotOperand { value, .. } if value == "typoDelay"),
        "got: {err}"
    );
}

#[test]
fn undeclared_hash_value_is_rejected() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "claim".into(),
        inputs: vec![
            Parameter {
                span: Default::default(),
                name: "preimage".into(),
                param_type: "bytes".into(),
            },
            Parameter {
                span: Default::default(),
                name: "operatorSig".into(),
                param_type: "signature".into(),
            },
        ],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::Hash {
                hash_fn: HashFn::Hash160,
                preimage: "preimage".into(),
                hash: TapOperand::Name("typoHash".into()),
            },
            TapItem::Sig {
                keys: vec![ident("operator")],
                sigs: vec!["operatorSig".into()],
            },
        ],
    };
    let c = contract_with(&[], vec![leaf.clone()]);
    let cl = closure_of(&leaf);
    check_function_leaf(&c, None, &leaf).unwrap();
    let err = resolve_leaf_script(&c, None, &leaf, &cl).unwrap_err();
    assert!(
        matches!(&err, TapscriptError::HashValueNotParameter { hash, .. } if hash == "typoHash"),
        "got: {err}"
    );
}

use crate::vm::{
    OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_DROP, OP_EQUAL, OP_HASH160,
    OP_VERIFY,
};

#[test]
fn emits_condition_multisig_like_golden_htlc_claim() {
    // ConditionMultisigClosure { HASH160 <preimageHash> EQUAL, [operator(claim)] }
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "claim".into(),
        inputs: vec![
            Parameter {
                span: Default::default(),
                name: "preimage".into(),
                param_type: "bytes".into(),
            },
            Parameter {
                span: Default::default(),
                name: "operatorSig".into(),
                param_type: "signature".into(),
            },
        ],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::Hash {
                hash_fn: HashFn::Hash160,
                preimage: "preimage".into(),
                hash: TapOperand::Name("preimageHash".into()),
            },
            TapItem::Sig {
                keys: vec![tweak("operator", "claim")],
                sigs: vec!["operatorSig".into()],
            },
        ],
    };
    let asm = leaf_asm(&[("preimageHash", "bytes20")], &leaf);
    assert_eq!(
        asm,
        vec![
            OP_HASH160.to_string(),
            "<preimageHash>".to_string(),
            OP_EQUAL.to_string(),
            OP_VERIFY.to_string(),
            "<OPERATOR_KEY:claim>".to_string(),
            OP_CHECKSIG.to_string(),
        ]
    );
    assert!(
        !asm.iter().any(|t| t.contains("Sig")),
        "signatures are witness, not script"
    );
    let mut c = contract_with(&["claim"], vec![]);
    c.parameters = vec![Parameter {
        span: Default::default(),
        name: "preimageHash".into(),
        param_type: "bytes20".into(),
    }];
    let w = check_tapscript(&c, None, &leaf).unwrap().witness;
    let names: Vec<_> = w.iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, vec!["preimage", "operatorSig"]);
    assert!(w[1].injected, "the operator's signature is injected");
}

#[test]
fn emits_cltv_multisig_like_golden_htlc_refund() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "refund".into(),
        inputs: sig_params(1),
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::After {
                value: TapOperand::Name("refundTime".into()),
                unit: None,
            },
            sig(vec![tweak("operator", "refund")]),
        ],
    };
    let asm = leaf_asm(&[("refundTime", "int")], &leaf);
    assert_eq!(
        asm,
        vec![
            "<refundTime>".to_string(),
            OP_CHECKLOCKTIMEVERIFY.to_string(),
            OP_DROP.to_string(),
            "<OPERATOR_KEY:refund>".to_string(),
            OP_CHECKSIG.to_string(),
        ]
    );
}

#[test]
fn emits_csv_single_sig_exit() {
    let leaf = NamedTapscript {
        span: Default::default(),
        declaration: Default::default(),
        attributes: vec![],
        name: "unilateral".into(),
        inputs: vec![Parameter {
            span: Default::default(),
            name: "senderSig".into(),
            param_type: "signature".into(),
        }],
        requires: vec![],
        has_body: true,
        is_override: false,
        override_list: Vec::new(),
        is_virtual: false,
        origin: None,
        items: vec![
            TapItem::Older {
                value: TapOperand::Literal("512".into()),
                unit: Some(TimeUnit::Seconds),
            },
            TapItem::Sig {
                keys: vec![ident("sender")],
                sigs: vec!["senderSig".into()],
            },
        ],
    };
    let asm = leaf_asm(&[("sender", "pubkey")], &leaf);
    assert_eq!(
        asm,
        vec![
            // 512 seconds: one 512-second unit with the BIP68 type flag.
            "4194305".to_string(),
            OP_CHECKSEQUENCEVERIFY.to_string(),
            OP_DROP.to_string(),
            "<sender>".to_string(),
            OP_CHECKSIG.to_string(),
        ]
    );
}

#[test]
fn constructor_tweak_binds_the_key_and_only_a_forfeit_leaf_replaces_the_default() {
    let late = r#"
  function late(signature insurerSig) tapscript {
require(older(512));
require(checkSig(insurerSig, tweak(insurer, claim)));
  }"#;
    let race = r#"
  function race(signature operatorSig, signature insurerSig) tapscript {
require(checkMultisig([operator, tweak(insurer, claim)], [operatorSig, insurerSig]));
  }"#;
    let claim = |leaves: &str| {
        let src = format!(
            r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {{
  function claim() {{ require(tx.input.current.value >= 1, "funded"); }}{leaves}
}}
"#
        );
        let output = compile(&src).expect("constructor tweak");
        assert_eq!(
            output
                .functions
                .iter()
                .map(|g| g.name.as_str())
                .collect::<Vec<_>>(),
            ["claim"],
            "constructor tweaks are leaves of claim, not their own groups"
        );
        output.functions.into_iter().next().expect("claim")
    };
    let names = |group: &AbiFunctionGroup| {
        group
            .leaves
            .iter()
            .map(|leaf| leaf.name.clone())
            .collect::<Vec<_>>()
    };

    let csv_only = claim(late);
    assert!(csv_only.arkade.is_some());
    assert_eq!(names(&csv_only), ["claim", "late"]);
    assert_eq!(
        csv_only.leaves[0].asm,
        ["<OPERATOR_KEY:claim>", "OP_CHECKSIG"]
    );

    let with_forfeit = claim(&format!("{late}{race}"));
    assert_eq!(names(&with_forfeit), ["late", "race"]);
    assert_eq!(
        with_forfeit.leaves[1].asm,
        [
            "<OPERATOR_KEY>",
            "OP_CHECKSIGVERIFY",
            "<TWEAK:insurer:claim>",
            "OP_CHECKSIG"
        ]
    );
    for leaf in &with_forfeit.leaves {
        assert!(
            leaf.asm.contains(&"<TWEAK:insurer:claim>".to_string()),
            "{} binds the insurer key to claim: {:?}",
            leaf.name,
            leaf.asm
        );
        for w in &leaf.witness {
            assert_eq!(
                w.injected,
                w.name == "operatorSig",
                "{}: only the operator's signature is injected",
                leaf.name
            );
        }
    }
}

#[test]
fn an_author_leaf_replaces_the_default_and_a_csv_tweak_joins_it() {
    let src = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() {
require(tx.input.current.value >= 1, "funded");
  }
  function claim(signature operatorSig, signature insurerSig) tapscript {
require(checkMultisig([tweak(operator, claim), insurer], [operatorSig, insurerSig]));
  }
  function late(signature insurerSig) tapscript {
require(older(512));
require(checkSig(insurerSig, tweak(insurer, claim)));
  }
}
"#;
    let output = compile(src).expect("author leaf");
    let claim = output
        .functions
        .iter()
        .find(|g| g.name == "claim")
        .expect("claim");
    assert_eq!(claim.leaves.len(), 2);
    assert_eq!(
        claim.leaves[0].asm,
        [
            "<OPERATOR_KEY:claim>",
            "OP_CHECKSIGVERIFY",
            "<insurer>",
            "OP_CHECKSIG"
        ]
    );
    assert_eq!(claim.leaves[1].name, "late");
    assert!(claim.leaves[1]
        .asm
        .iter()
        .any(|t| t == "<TWEAK:insurer:claim>"));
}

#[test]
fn constructor_tweak_rejects_an_unknown_base_or_function() {
    let unknown_base = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature ownerSig, signature insurerSig) tapscript {
require(checkMultisig([operator, tweak(owner, claim)], [ownerSig, insurerSig]));
  }
}
"#;
    let no_emulator_role = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature operatorSig, signature emulatorSig) tapscript {
require(checkMultisig([operator, tweak(emulator, claim)], [operatorSig, emulatorSig]));
  }
}
"#;
    let missing_fn = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature operatorSig, signature insurerSig) tapscript {
require(checkMultisig([operator, tweak(insurer, missing)], [operatorSig, insurerSig]));
  }
}
"#;
    let tapscript_fn = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function late(signature insurerSig) tapscript {
require(older(512));
require(checkSig(insurerSig, tweak(insurer, late)));
  }
}
"#;
    let two_funcs = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function refund() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature aSig, signature bSig) tapscript {
require(older(512));
require(checkMultisig([tweak(insurer, claim), tweak(insurer, refund)], [aSig, bSig]));
  }
}
"#;
    for src in [unknown_base, no_emulator_role] {
        let err = compile(src).unwrap_err();
        assert!(
            err.contains("is not `operator` or a constructor pubkey"),
            "{err}"
        );
    }
    let err = compile(missing_fn).unwrap_err();
    assert!(err.contains("no function named `missing`"), "{err}");
    let err = compile(tapscript_fn).unwrap_err();
    assert!(err.contains("no function named `late`"), "{err}");
    let err = compile(two_funcs).unwrap_err();
    assert!(err.contains("ambiguous constructor tweak"), "{err}");
}

#[test]
fn a_tapscript_may_tweak_keys_to_only_one_function() {
    let two_keys = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer, pubkey backup) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function refund() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature aSig, signature bSig) tapscript {
require(older(512));
require(checkMultisig([tweak(insurer, claim), tweak(backup, refund)], [aSig, bSig]));
  }
}
"#;
    let operator_and_constructor = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function refund() { require(tx.input.current.value >= 1, "funded"); }
  function race(signature operatorSig, signature insurerSig) tapscript {
require(older(512));
require(checkMultisig([tweak(operator, claim), tweak(insurer, refund)], [operatorSig, insurerSig]));
  }
}
"#;
    let name_matched = r#"
pragma arkade ^0.3.0;
contract Demo(pubkey insurer) {
  function claim() { require(tx.input.current.value >= 1, "funded"); }
  function refund() { require(tx.input.current.value >= 1, "funded"); }
  function claim(signature operatorSig, signature insurerSig) tapscript {
require(checkMultisig(
  [tweak(operator, claim), tweak(insurer, refund)],
  [operatorSig, insurerSig]
));
  }
}
"#;
    for src in [two_keys, operator_and_constructor, name_matched] {
        let err = compile(src).unwrap_err();
        assert!(
            err.contains("keys may be tweaked to only one function"),
            "{err}"
        );
    }
}

#[test]
fn operands_that_name_nothing_fixed_are_rejected_where_they_are_used() {
    for (body, at, expected) in [
        (
            "require(checkSig(s, keys[i]));",
            "checkSig(s, keys[i])",
            "`keys[i]` must be indexed by an integer literal or constant",
        ),
        (
            "require(sha256(keys[i]) == h); require(checkSig(s, operator));",
            "sha256(keys[i]) == h",
            "hash preimage `keys[i]` is not a tapscript input",
        ),
        (
            "require(sha256(0x00) == h); require(checkSig(s, operator));",
            "sha256(0x00) == h",
            "hash preimage `0x00` is not a tapscript input",
        ),
        (
            "require(older(n + 1)); require(checkSig(s, owner));",
            "older(n + 1)",
            "timelock `n + 1` is not a literal or scalar constructor parameter",
        ),
        // A short-circuited operand is still checked, as in a function.
        (
            "require(older(true || 144)); require(checkSig(s, owner));",
            "older(true || 144)",
            "timelock `true || 144` is not a literal or scalar constructor parameter",
        ),
        (
            "require(checkMultisig([operator, owner], [s, s]));",
            "s]));",
            "input `s` is used more than once",
        ),
    ] {
        let src = format!(
            "contract C(pubkey owner, pubkey[2] keys, bytes32 h, int n, int i) {{ \
             function leaf(signature s) tapscript {{ {body} }} }}"
        );
        let error = compile(&src).unwrap_err();
        let column = src.find(at).unwrap() + 1;
        let expected = format!("line 1, column {column}: tapscript `leaf`: {expected}");
        assert!(error.contains(&expected), "{expected}: {error}");
    }
}
