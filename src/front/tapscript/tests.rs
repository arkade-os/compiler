use crate::pipeline::compile;
use crate::products::artifact::{AbiFunctionGroup, AbiLeaf};

/// Compiles `leaves` in a contract with the functions `claim` and `refund`.
fn groups(leaves: &str) -> Result<Vec<AbiFunctionGroup>, String> {
    let source = format!(
        "contract C(pubkey owner, pubkey backup, bytes20 preimageHash, int time) {{
            function claim(signature s) {{ require(checkSig(s, owner)); }}
            function refund(signature s) {{ require(checkSig(s, backup)); }}
            {leaves}
        }}"
    );
    compile(&source).map(|output| output.functions)
}

/// The group and the leaf of the tapscript `name` in `leaves`.
fn leaf(leaves: &str, name: &str) -> (String, AbiLeaf) {
    let groups = groups(leaves).unwrap_or_else(|error| panic!("{leaves}: {error}"));
    let mut found = groups.into_iter().flat_map(|group| {
        let name = group.name;
        group
            .leaves
            .into_iter()
            .map(move |leaf| (name.clone(), leaf))
    });
    found.find(|(_, leaf)| leaf.name == name).expect("the leaf")
}

fn asm(leaves: &str, name: &str) -> String {
    leaf(leaves, name).1.asm.join(" ")
}

#[track_caller]
fn rejects(leaves: &str, expected: &str) {
    let error = groups(leaves).expect_err(leaves);
    assert!(error.contains(expected), "{leaves}: {error}");
}

const CONDITION: &str = "require(hash160(p) == preimageHash);";
const CONDITION_ASM: &str = "OP_HASH160 <preimageHash> OP_EQUAL OP_VERIFY";

/// Each closure: the inputs and checks before its multisig, the assembly of those, and whether the
/// leaf is a forfeit, which the operator signs.
fn closures() -> [(&'static str, String, String, bool); 5] {
    let csv = ("require(older(512));", "512 OP_CHECKSEQUENCEVERIFY OP_DROP");
    [
        ("", String::new(), String::new(), true),
        (
            "",
            "require(after(time));".into(),
            "<time> OP_CHECKLOCKTIMEVERIFY OP_DROP ".into(),
            true,
        ),
        ("", csv.0.into(), format!("{} ", csv.1), false),
        (
            "bytes p, ",
            CONDITION.into(),
            format!("{CONDITION_ASM} "),
            true,
        ),
        (
            "bytes p, ",
            format!("{CONDITION} {}", csv.0),
            format!("{CONDITION_ASM} {} ", csv.1),
            false,
        ),
    ]
}

#[test]
fn each_closure_spells_its_checks_in_order() {
    for (inputs, checks, expected, _) in closures() {
        let source = format!(
            "function t({inputs}signature o, signature s) tapscript {{
                {checks} require(checkMultisig([operator, owner], [o, s]));
            }}"
        );
        assert_eq!(
            asm(&source, "t"),
            format!("{expected}<OPERATOR_KEY> OP_CHECKSIGVERIFY <owner> OP_CHECKSIG")
        );
    }
}

#[test]
fn only_a_csv_leaf_may_leave_out_the_operator() {
    for (inputs, checks, _, forfeit) in closures() {
        let source = format!(
            "function t({inputs}signature a, signature b) tapscript {{
                {checks} require(checkMultisig([owner, backup], [a, b]));
            }}"
        );
        match forfeit {
            true => rejects(&source, "forfeit tapscript `t` must include `operator`"),
            false => assert!(groups(&source).is_ok(), "{source}"),
        }
    }
}

#[test]
fn checks_that_state_no_closure_are_rejected() {
    let sig = "require(checkSig(s, operator));";
    for (checks, expected) in [
        (
            format!("{CONDITION} require(after(time)); {sig}"),
            "condition + CLTV is not a recognized closure shape",
        ),
        (
            "require(older(512));".into(),
            "missing checkSig/checkMultisig suffix",
        ),
        (
            format!("{sig} {CONDITION}"),
            "condition must come before the multisig",
        ),
        (
            format!("require(older(512)); {CONDITION} {sig}"),
            "condition must come before the timelock",
        ),
        (
            format!("{CONDITION} require(hash160(q) == preimageHash); {sig}"),
            "at most one condition",
        ),
        (
            format!("{sig} require(older(512));"),
            "timelock must come before the multisig",
        ),
        (
            format!("require(older(512)); require(after(time)); {sig}"),
            "only one timelock",
        ),
        (
            format!("{sig} require(checkSig(z, owner));"),
            "only one checkSig/checkMultisig suffix",
        ),
        (
            "require(checkMultisig([], []));".into(),
            "expected an expression or key expr",
        ),
    ] {
        let declared = [
            ("p", "bytes"),
            ("q", "bytes"),
            ("s", "signature"),
            ("z", "signature"),
        ];
        let used = |name: &str| {
            checks.contains(&format!("({name})")) || checks.contains(&format!("({name},"))
        };
        let inputs: Vec<_> = (declared.iter().filter(|(name, _)| used(name)))
            .map(|(name, ty)| format!("{ty} {name}"))
            .collect();
        let inputs = inputs.join(", ");
        rejects(
            &format!("function t({inputs}) tapscript {{ {checks} }}"),
            expected,
        );
    }
}

#[test]
fn name_matched_tweaks_a_key_to_its_function() {
    for (inputs, check, expected) in [
        (
            "signature o",
            "checkSig(o, tweak(operator, claim))",
            "<OPERATOR_KEY:claim> OP_CHECKSIG",
        ),
        (
            "signature o, signature s",
            "checkMultisig([operator, tweak(owner, claim)], [o, s])",
            "<OPERATOR_KEY> OP_CHECKSIGVERIFY <TWEAK:owner:claim> OP_CHECKSIG",
        ),
    ] {
        let source = format!("function claim({inputs}) tapscript {{ require({check}); }}");
        assert_eq!(asm(&source, "claim"), expected);
    }
}

#[test]
fn name_matched_without_a_tweak_is_error() {
    // Bare `operator` is never tweaked implicitly, even on a leaf named after a function.
    for source in [
        "function claim(signature o) tapscript { require(checkSig(o, operator)); }",
        "function claim(signature o, signature s) tapscript {
            require(checkMultisig([operator, owner], [o, s]));
        }",
    ] {
        rejects(
            source,
            "function-bound tapscript `claim` must tweak a key to `claim`",
        );
    }
}

#[test]
fn name_matched_with_a_tweak_to_another_function_is_error() {
    rejects(
        "function claim(signature o) tapscript { require(checkSig(o, tweak(operator, refund))); }",
        "`claim` may tweak keys only to `claim`, not `refund`",
    );
}

#[test]
fn bare_operator_pushes_the_untweaked_key() {
    let source = "function weird(signature o, signature s) tapscript {
        require(checkMultisig([operator, owner], [o, s]));
    }";
    let (group, leaf) = leaf(source, "weird");
    assert_eq!(
        group, "weird",
        "a leaf that tweaks nothing has its own group"
    );
    assert_eq!(
        leaf.asm,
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
    let source =
        "function direct(signature o) tapscript { require(checkSig(o, tweak(operator, claim))); }";
    let (group, leaf) = leaf(source, "direct");
    assert_eq!(group, "claim");
    assert_eq!(leaf.asm, ["<OPERATOR_KEY:claim>", "OP_CHECKSIG"]);
}

#[test]
fn tweak_to_missing_function_is_error() {
    rejects(
        "function direct(signature o) tapscript { require(checkSig(o, tweak(operator, nope))); }",
        "tweak(operator, nope) in tapscript `direct`: no function named `nope`",
    );
}

#[test]
fn ambiguous_tweak_targets_are_error() {
    rejects(
        "function direct(signature a, signature b) tapscript {
            require(checkMultisig([tweak(operator, claim), tweak(operator, refund)], [a, b]));
        }",
        "keys may be tweaked to only one function",
    );
}

#[test]
fn unknown_key_is_rejected() {
    rejects(
        "function x(signature a, signature b) tapscript {
            require(checkMultisig([operator, ghost], [a, b]));
        }",
        "unknown key `ghost` in tapscript `x`",
    );
}

#[test]
fn timelock_operands_are_range_checked() {
    for (call, expected) in [
        ("older(144)", None),
        ("older(4194305)", None),
        ("older(65536)", Some("sets only the 16 value bits")),
        ("older(2147483648)", Some("sets only the 16 value bits")),
        ("older(-1)", Some("sets only the 16 value bits")),
        ("older(0)", Some("not all zero")),
        ("older(4194304)", Some("not all zero")),
        ("older(blocks(144))", None),
        ("older(blocks(65535))", None),
        ("older(blocks(0))", Some("1..=65535 blocks")),
        ("older(blocks(65536))", Some("1..=65535 blocks")),
        ("older(seconds(512))", None),
        ("older(seconds(33553920))", None),
        (
            "older(seconds(144))",
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            "older(seconds(33554432))",
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            "older(seconds(-512))",
            Some("multiple of 512 in 512..=33553920"),
        ),
        (
            "older(seconds(99999999999999999999999999999999999999999))",
            Some("33553920"),
        ),
        ("older(operatorExitDelay)", None),
        (
            "older(seconds(operatorExitDelay))",
            Some("has its own unit"),
        ),
        ("older(blocks(owner))", Some("pass `owner` without a unit")),
        (
            "older(blocks(0x00))",
            Some("takes an integer literal or constant"),
        ),
        ("older(typo)", Some("timelock `typo` is not a literal")),
        (
            "after(typoDelay)",
            Some("timelock `typoDelay` is not a literal"),
        ),
        ("after(4294967295)", None),
        ("after(4294967296)", Some("locktime in 0..=4294967295")),
        ("after(blocks(800000))", None),
        (
            "after(blocks(500000000))",
            Some("block height in 1..=499999999"),
        ),
        ("after(seconds(1700000000))", None),
        (
            "after(seconds(800000))",
            Some("Unix timestamp in 500000000..=4294967295"),
        ),
    ] {
        let source = format!(
            "function exit(signature o, signature s) tapscript {{
                require({call}); require(checkMultisig([operator, owner], [o, s]));
            }}"
        );
        match expected {
            Some(expected) => rejects(&source, expected),
            None => assert!(groups(&source).is_ok(), "{call}"),
        }
    }
}

#[test]
fn misaligned_sig_and_key_count_is_rejected() {
    rejects(
        "function claim(signature o) tapscript {
            require(checkMultisig([operator, tweak(operator, claim)], [o]));
        }",
        "has 2 key(s) but 1 signature(s)",
    );
}

#[test]
fn undeclared_signature_operand_is_rejected() {
    rejects(
        "function x() tapscript { require(checkSig(ghostSig, operator)); }",
        "signature operand `ghostSig` is not a declared `signature` input",
    );
}

#[test]
fn undeclared_hash_value_is_rejected() {
    rejects(
        "function x(bytes p, signature o) tapscript {
            require(hash160(p) == typoHash); require(checkSig(o, operator));
        }",
        "hash value `typoHash` is not a scalar constructor parameter",
    );
}

#[test]
fn operands_read_struct_fields_and_constant_indexes() {
    let source = "struct Policy { pubkey owner; bytes32 h; int delay; }
contract Demo(pubkey[2] keys, Policy[2] ps) {
    const int SECOND = 1;
    function exit(bytes32 pre , signature s1 , signature s2 ) tapscript {
        require(sha256(pre ) == ps[ 0 ].h );
        require(older(ps[SECOND].delay ));
        require(checkMultisig([keys[ SECOND ] , ps[0].owner ], [s1 , s2 ]));
    }
}";
    let output = compile(source).unwrap();
    let leaf = &output.functions[0].leaves[0];
    assert_eq!(
        leaf.asm.join(" "),
        "OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <ps.0.h> OP_EQUAL OP_VERIFY \
         <ps.1.delay> OP_CHECKSEQUENCEVERIFY OP_DROP \
         <keys.1> OP_CHECKSIGVERIFY <ps.0.owner> OP_CHECKSIG"
    );
    let witness: Vec<_> = leaf.witness.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(witness, ["pre", "s1", "s2"]);
}

#[test]
fn emits_condition_multisig_like_golden_htlc_claim() {
    // ConditionMultisigClosure { HASH160 <preimageHash> EQUAL, [operator(claim)] }
    let source = "function claim(bytes preimage, signature operatorSig) tapscript {
        require(hash160(preimage) == preimageHash);
        require(checkSig(operatorSig, tweak(operator, claim)));
    }";
    let (_, AbiLeaf { asm, witness, .. }) = leaf(source, "claim");
    assert_eq!(
        asm,
        [
            "OP_HASH160",
            "<preimageHash>",
            "OP_EQUAL",
            "OP_VERIFY",
            "<OPERATOR_KEY:claim>",
            "OP_CHECKSIG"
        ]
    );
    assert!(
        !asm.iter().any(|t| t.contains("Sig")),
        "signatures are witness, not script"
    );
    let names: Vec<_> = witness.iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, vec!["preimage", "operatorSig"]);
    assert!(witness[1].injected, "the operator's signature is injected");
}

#[test]
fn emits_cltv_multisig_like_golden_htlc_refund() {
    let source = "function refund(signature o) tapscript {
        require(after(time)); require(checkSig(o, tweak(operator, refund)));
    }";
    assert_eq!(
        leaf(source, "refund").1.asm,
        [
            "<time>",
            "OP_CHECKLOCKTIMEVERIFY",
            "OP_DROP",
            "<OPERATOR_KEY:refund>",
            "OP_CHECKSIG"
        ]
    );
}

#[test]
fn emits_csv_single_sig_exit() {
    let source = "function unilateral(signature ownerSig) tapscript {
        require(older(seconds(512))); require(checkSig(ownerSig, owner));
    }";
    assert_eq!(
        leaf(source, "unilateral").1.asm,
        [
            // 512 seconds: one 512-second unit with the BIP68 type flag.
            "4194305",
            "OP_CHECKSEQUENCEVERIFY",
            "OP_DROP",
            "<owner>",
            "OP_CHECKSIG"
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

/// An input read only inside an operand is read, so the operand's own error is reported.
#[test]
fn an_input_read_only_inside_an_operand_is_used() {
    for (checks, expected) in [
        (
            "require(checkSig(s, keys[i]));",
            "`keys[i]` must be indexed",
        ),
        (
            "require(older(i + 1)); require(checkSig(s, operator));",
            "timelock `i + 1` is not",
        ),
    ] {
        let src = format!(
            "contract C(pubkey[2] keys) {{ \
             function leaf(signature s, int i) tapscript {{ {checks} }} }}"
        );
        let error = compile(&src).unwrap_err();
        assert!(
            error.contains(expected) && !error.contains("never used"),
            "{error}"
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
