use crate::common;
use arkade_compiler::compile;
use arkade_compiler::vm::{
    OP_0, OP_1, OP_2DROP, OP_DROP, OP_FINDASSETGROUPBYASSETID, OP_INSPECTASSETGROUP,
    OP_INSPECTASSETGROUPASSETID, OP_INSPECTASSETGROUPCTRL, OP_INSPECTASSETGROUPMETADATAHASH,
    OP_INSPECTASSETGROUPNUM, OP_INSPECTASSETGROUPSUM, OP_NIP, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_SUB, OP_SWAP, OP_TXID,
};

use crate::common::arkade_asm;

/// Test that group.assetId returns an AssetId struct.
#[test]
fn test_group_asset_id_returns_struct() {
    let code = r#"
        contract AssetIdTest(AssetId tokenAssetId) {
            function checkAssetId(signature ownerSig, pubkey owner) {
                require(checkSig(ownerSig, owner));
                let tokenGroup = tx.assetGroups.lookup(tokenAssetId);
                AssetId id = tokenGroup.assetId;
                require(id.txid == tokenAssetId.txid, "asset txid mismatch");
                require(id.gidx == tokenAssetId.gidx, "asset gidx mismatch");
                let sameGroup = tx.assetGroups.lookup(id);
                require(sameGroup == tokenGroup);
            }
        }
    "#;

    let output = compile(code).expect("group assetId returns an AssetId struct");
    let asm = common::arkade_asm_tokens(&output, "checkAssetId");
    assert!(asm.iter().any(|token| token == OP_INSPECTASSETGROUPASSETID));
    assert!(asm.iter().any(|token| token == OP_SWAP));
}

/// Test that group.isFresh emits the correct opcode sequence:
/// OP_INSPECTASSETGROUPASSETID OP_DROP OP_TXID OP_EQUAL
#[test]
fn test_group_is_fresh_basic() {
    let code = r#"
        contract FreshAssetTest(AssetId newAssetId) {
            function verifyFresh(signature ownerSig, pubkey owner) {
                require(checkSig(ownerSig, owner));
                let group = tx.assetGroups.lookup(newAssetId);
                require(group.isFresh == true, "must be fresh");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    assert_eq!(output.name, "FreshAssetTest");

    let asm_str = arkade_asm(&output, "verifyFresh");

    // isFresh emits: OP_INSPECTASSETGROUPASSETID OP_DROP OP_TXID OP_EQUAL
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPASSETID),
        "Expected {OP_INSPECTASSETGROUPASSETID} for isFresh check: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_DROP),
        "Expected {OP_DROP} for isFresh check: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_TXID),
        "Expected {OP_TXID} for isFresh check: {asm_str}"
    );
}

/// Test isFresh combined with delta for NFT minting pattern
#[test]
fn test_is_fresh_with_delta_combo() {
    let code = r#"
        contract NFTMintTest(AssetId nftAssetId, AssetId ctrlAssetId) {
            function mintNFT(signature issuerSig, pubkey issuer) {
                require(checkSig(issuerSig, issuer));
                let nftGroup = tx.assetGroups.lookup(nftAssetId);
                require(nftGroup.isFresh == true, "must be new asset");
                require(nftGroup.delta == 1, "must mint exactly 1");
                require(nftGroup.controlIs(ctrlAssetId), "wrong control");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "mintNFT");

    // Verify all three group property opcodes are present
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPASSETID),
        "Expected {OP_INSPECTASSETGROUPASSETID} for isFresh: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_TXID),
        "Expected {OP_TXID} for isFresh: {asm_str}"
    );
    // delta uses OP_SUB for sumOutputs - sumInputs
    assert!(
        asm_str.contains(OP_SUB),
        "Expected {OP_SUB} for delta: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPCTRL),
        "Expected {OP_INSPECTASSETGROUPCTRL} for control: {asm_str}"
    );
}

/// Test isFresh == false for verifying existing (non-fresh) assets
#[test]
fn test_is_fresh_zero_for_existing_asset() {
    let code = r#"
        contract ExistingAssetTest(AssetId assetId) {
            function transferExisting(signature ownerSig, pubkey owner) {
                require(checkSig(ownerSig, owner));
                let group = tx.assetGroups.lookup(assetId);
                require(group.isFresh == false, "must be existing asset");
                require(group.delta == 0, "must be transfer only");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "transferExisting");

    // isFresh emits the same opcode sequence regardless of comparison value
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPASSETID),
        "Expected {OP_INSPECTASSETGROUPASSETID}: {asm_str}"
    );
    assert!(asm_str.contains(OP_TXID), "Expected {OP_TXID}: {asm_str}");
}

/// Test group.metadataHash emits OP_INSPECTASSETGROUPMETADATAHASH
#[test]
fn test_group_metadata_hash() {
    let code = r#"
        contract MetadataTest(AssetId assetId, bytes32 expectedHash) {
            function verifyMetadata(signature ownerSig, pubkey owner) {
                require(checkSig(ownerSig, owner));
                let group = tx.assetGroups.lookup(assetId);
                require(group.metadataHash == expectedHash, "metadata mismatch");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "verifyMetadata");

    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPMETADATAHASH),
        "Expected {OP_INSPECTASSETGROUPMETADATAHASH}: {asm_str}"
    );
}

/// Test all group properties together (comprehensive test)
#[test]
fn test_all_group_properties() {
    let code = r#"
        contract AllPropertiesTest(
            AssetId assetId,
            AssetId ctrlAssetId,
            bytes32 expectedMetadata
        ) {
            function fullCheck(signature sig, pubkey pk, int expectedDelta) {
                require(checkSig(sig, pk));
                let group = tx.assetGroups.lookup(assetId);

                // Test all group properties
                require(group.isFresh == true, "not fresh");
                require(group.delta == expectedDelta, "wrong delta");
                require(group.controlIs(ctrlAssetId), "wrong control");
                require(group.metadataHash == expectedMetadata, "wrong metadata");
                require(group.sumOutputs >= group.sumInputs, "outputs < inputs");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "fullCheck");

    // All group property opcodes should be present
    assert!(
        asm_str.contains(OP_FINDASSETGROUPBYASSETID),
        "Expected {OP_FINDASSETGROUPBYASSETID}: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPASSETID),
        "Expected {OP_INSPECTASSETGROUPASSETID} for isFresh: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_TXID),
        "Expected {OP_TXID} for isFresh: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_SUB),
        "Expected {OP_SUB} for delta: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPCTRL),
        "Expected {OP_INSPECTASSETGROUPCTRL}: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPMETADATAHASH),
        "Expected {OP_INSPECTASSETGROUPMETADATAHASH}: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPSUM),
        "Expected {OP_INSPECTASSETGROUPSUM} for sumInputs/sumOutputs: {asm_str}"
    );
}

/// Test group.numInputs emits OP_INSPECTASSETGROUPNUM with source=0
#[test]
fn test_group_num_inputs() {
    let code = r#"
        contract NumInputsTest(AssetId assetId) {
            function checkInputCount(signature sig, pubkey pk) {
                require(checkSig(sig, pk));
                let group = tx.assetGroups.lookup(assetId);
                require(group.numInputs >= 1, "need at least one input");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "checkInputCount");

    // numInputs emits: <group> OP_0 OP_INSPECTASSETGROUPNUM
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPNUM),
        "Expected {OP_INSPECTASSETGROUPNUM} for numInputs: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_0),
        "Expected {OP_0} (source=inputs) for numInputs: {asm_str}"
    );
}

/// Test group.numOutputs emits OP_INSPECTASSETGROUPNUM with source=1
#[test]
fn test_group_num_outputs() {
    let code = r#"
        contract NumOutputsTest(AssetId assetId) {
            function checkOutputCount(signature sig, pubkey pk) {
                require(checkSig(sig, pk));
                let group = tx.assetGroups.lookup(assetId);
                require(group.numOutputs >= 2, "need at least two outputs");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "checkOutputCount");

    // numOutputs emits: <group> OP_1 OP_INSPECTASSETGROUPNUM
    assert!(
        asm_str.contains(OP_INSPECTASSETGROUPNUM),
        "Expected {OP_INSPECTASSETGROUPNUM} for numOutputs: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_1),
        "Expected {OP_1} (source=outputs) for numOutputs: {asm_str}"
    );
}

/// Test numInputs and numOutputs together
#[test]
fn test_group_num_io_together() {
    let code = r#"
        contract NumIOTest(AssetId assetId) {
            function checkCounts(signature sig, pubkey pk) {
                require(checkSig(sig, pk));
                let group = tx.assetGroups.lookup(assetId);
                require(group.numInputs >= 1, "need inputs");
                require(group.numOutputs >= 1, "need outputs");
                require(group.numOutputs >= group.numInputs, "outputs must be >= inputs");
            }
        }
    "#;

    let result = compile(code);
    assert!(result.is_ok(), "Compilation failed: {:?}", result.err());

    let output = result.unwrap();
    let asm_str = arkade_asm(&output, "checkCounts");

    // Should have multiple OP_INSPECTASSETGROUPNUM calls
    let count = asm_str.matches(OP_INSPECTASSETGROUPNUM).count();
    assert!(
        count >= 2,
        "Expected at least 2 {OP_INSPECTASSETGROUPNUM} calls, got {count}: {asm_str}"
    );
}

/// tx.assetGroups[k].outputs[j].amount emits OP_INSPECTASSETGROUP (source=1
/// for outputs), uses the amount on top and drops type and data with two OP_NIP.
#[test]
fn test_group_io_access_output_amount() {
    let code = r#"
        contract GroupIOTest(pubkey owner) {
            function spend(signature sig) {
                require(checkSig(sig, owner));
                require(tx.assetGroups[0].outputs[0].amount >= 0);
            }
        }
    "#;

    let output = compile(code).expect("group IO access compiles");
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        asm.ends_with(
            &[
                OP_1,
                OP_INSPECTASSETGROUP,
                OP_0,
                "OP_GREATERTHANOREQUAL",
                OP_NIP,
                OP_NIP
            ]
            .map(String::from)
        ),
        "{asm:?}"
    );
}

#[test]
fn test_group_io_access_output_type() {
    let code = r#"
        contract GroupIOTest(pubkey owner) {
            function spend(signature sig) {
                require(checkSig(sig, owner));
                require(tx.assetGroups[0].outputs[0].type >= 0);
            }
        }
    "#;

    let output = compile(code).expect("group IO access compiles");
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        asm.windows(3)
            .any(|w| w[0] == OP_1 && w[1] == OP_INSPECTASSETGROUP && w[2] == OP_2DROP),
        "expected OP_1 {OP_INSPECTASSETGROUP} {OP_2DROP}: {asm:?}"
    );
}

#[test]
fn test_group_accesses_ignore_whitespace_and_comments() {
    let compile_body = |body: &str| {
        let code = format!(
            "contract GroupIOTest(pubkey owner) {{ function spend(signature sig, int g, bytes32 t) {{
                require(checkSig(sig, owner));
                require(t == t);
                {body}
            }} }}"
        );
        let output = compile(&code).unwrap_or_else(|error| panic!("{body}: {error}"));
        common::arkade_asm_tokens(&output, "spend")
    };

    for (plain, spaced) in [
        (
            "require(tx.assetGroups[g].outputs[1].amount >= 0);",
            "require(tx.assetGroups[ g ].outputs[ 1 // io\n ]. amount >= 0);",
        ),
        (
            "require(tx.assetGroups[g].outputs[g].type >= 0);",
            "require(tx.assetGroups[ g ].outputs[\tg ]. type >= 0);",
        ),
        (
            "require(tx.assetGroups[0].sumInputs >= tx.assetGroups[g].numOutputs);",
            "require(tx.assetGroups[ 0 ].sumInputs >= tx.assetGroups[ g ].numOutputs);",
        ),
        (
            "require(tx.assetGroups[g].outputs[1].amount >= 0);",
            "require(tx . assetGroups // groups\n [g] . outputs [1] . amount >= 0);",
        ),
        (
            "require(tx.assetGroups[0].sumInputs >= tx.assetGroups[g].numOutputs);",
            "require(tx.assetGroups [0] . sumInputs >= tx.assetGroups[g]\n.numOutputs);",
        ),
        (
            "require(tx.assetGroups.length >= g);",
            "require(tx . assetGroups . length >= g);",
        ),
        (
            "let x = tx.assetGroups.lookup({ txid: t, gidx: g }); require(x == x);",
            "let x = tx.assetGroups . lookup({ txid: t, gidx: g }); require(x == x);",
        ),
        (
            "require(tx.input.current.value >= g);",
            "require(tx . input . current . value >= g);",
        ),
    ] {
        assert_eq!(compile_body(plain), compile_body(spaced), "{spaced}");
    }
}

#[test]
fn group_input_fields_normalize_both_record_widths() {
    let output = compile(
        r#"
        contract GroupIOTest(pubkey owner) {
            function spend(signature sig) {
                require(checkSig(sig, owner));
                let amount = tx.assetGroups[0].inputs[0].amount;
                require(amount >= tx.assetGroups[0].inputs[1].index + tx.assetGroups[0].inputs[2].type);
            }
        }
    "#,
    )
    .expect("input record fields are single values");
    let asm = common::arkade_asm(&output, "spend");
    assert_eq!(asm.matches("OP_0 OP_INSPECTASSETGROUP").count(), 3, "{asm}");
    assert_eq!(
        asm.matches("OP_SIZE 32 OP_EQUAL OP_IF OP_DROP OP_ENDIF")
            .count(),
        3,
        "{asm}"
    );
}

#[test]
fn only_input_records_have_a_txid() {
    let body = |record: &str| {
        format!("contract C(bytes32 t) {{ function spend() {{ require(tx.assetGroups[0].{record}[0].txid == t); }} }}")
    };
    let asm = common::arkade_asm(&compile(&body("inputs")).expect("input txid"), "spend");
    assert!(asm.contains("OP_SIZE 32 OP_EQUALVERIFY OP_NIP"), "{asm}");
    let error = compile(&body("outputs"))
        .expect_err("outputs have no txid")
        .to_string();
    assert!(
        error.contains("asset group output records have no txid"),
        "{error}"
    );
}

/// A record read without a property is an `AssetGroupInput` or `AssetGroupOutput`
/// value, inspected once and normalized to `[type, index, amount]`.
#[test]
fn group_records_are_values_from_one_inspection() {
    let output = compile(
        r#"
        contract GroupIOTest(pubkey owner) {
            private function amountOf(AssetGroupInput r) int { return r.amount; }
            private function firstOutput(AssetGroup g) AssetGroupOutput { return g.outputs[0]; }
            function spend(signature sig) {
                require(checkSig(sig, owner));
                let g = tx.assetGroups[0];
                let x = g.inputs[0];
                let y = g.outputs[0];
                require(x.type == 1 && x.index == 2 && x.amount == y.amount);
                require(y.type == 1 && y.index == 0);
            }
            function same(signature sig) {
                require(checkSig(sig, owner));
                let g = tx.assetGroups[0];
                require(g.inputs[0] == g.inputs[1]);
            }
            function helpers(signature sig) {
                require(checkSig(sig, owner));
                let g = tx.assetGroups[0];
                require(amountOf(g.inputs[0]) == firstOutput(g).amount);
            }
        }
    "#,
    )
    .expect("group records are struct values");
    let count = |function, op| common::opcode_count_in_arkade(&output, function, op);
    let normalize = "OP_0 OP_INSPECTASSETGROUP OP_TOALTSTACK OP_TOALTSTACK OP_SIZE 32 OP_EQUAL OP_IF OP_DROP OP_ENDIF OP_FROMALTSTACK OP_FROMALTSTACK";
    assert_eq!(count("spend", OP_INSPECTASSETGROUP), 2);
    let spend = arkade_asm(&output, "spend");
    assert_eq!(spend.matches(normalize).count(), 1, "{spend}");
    assert!(spend.contains("OP_1 OP_INSPECTASSETGROUP"), "{spend}");
    // Field by field over type, index and amount.
    assert_eq!(count("same", OP_INSPECTASSETGROUP), 2);
    assert_eq!(
        count("same", OP_NUMEQUALVERIFY) + count("same", OP_NUMEQUAL),
        3
    );
    assert_eq!(count("helpers", OP_INSPECTASSETGROUP), 2);

    let body = |statement: &str| {
        format!("contract C(bytes32 t) {{ private function first(AssetGroup g) AssetGroupInput {{ return g.inputs[0]; }} function spend() {{ let g = tx.assetGroups[0]; {statement} }} }}")
    };
    for (statement, message) in [
        (
            "let r = g.inputs[0]; require(r.txid == t);",
            "asset group input records have no txid; read it with g.inputs[j].txid",
        ),
        (
            "require(first(g).txid == t);",
            "asset group input records have no txid; read it with g.inputs[j].txid",
        ),
        (
            "let r = g.outputs[0]; require(r.txid == t);",
            "asset group output records have no txid",
        ),
        (
            "require(g.inputs[0] == g.outputs[0]);",
            "comparison '==' is not defined between 'AssetGroupInput' and 'AssetGroupOutput'",
        ),
    ] {
        let error = compile(&body(statement)).expect_err(statement).to_string();
        assert!(error.contains(message), "{statement}: {error}");
    }
}

#[test]
fn test_group_access_as_constructor_argument_is_parsed() {
    let code = r#"
        import "u.ark";
        contract T(int amount, pubkey owner) {
            function spend(signature sig) {
                require(checkSig(sig, owner));
                require(amount >= 0);
                require(tx.outputs[0].script == new U(tx.assetGroups[0].sumInputs, owner));
            }
        }
    "#;
    let child = "contract U(int amount, pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";

    let error = common::project("main.ark", &[("main.ark", code), ("u.ark", child)])
        .expect_err("computed constructor arguments are rejected")
        .to_string();
    assert!(
        error.contains("computed contract arguments are not supported"),
        "{error}"
    );
    assert!(!error.contains("is undefined"), "{error}");
}

#[test]
fn inline_group_properties_emit_their_opcode() {
    for (property, fragments) in [
        ("numInputs", &["OP_INSPECTASSETGROUPNUM"][..]),
        ("numOutputs", &["OP_INSPECTASSETGROUPNUM"]),
        ("sumInputs", &["OP_INSPECTASSETGROUPSUM"]),
        ("sumOutputs", &["OP_INSPECTASSETGROUPSUM"]),
        (
            "delta",
            &[
                "OP_1 OP_INSPECTASSETGROUPSUM",
                "OP_0 OP_INSPECTASSETGROUPSUM OP_SUB",
            ],
        ),
        // The presence flag is on top of the control id's txid and gidx.
        (
            "hasControl",
            &["OP_INSPECTASSETGROUPCTRL OP_DUP OP_NUMEQUAL"],
        ),
        ("controlAssetId", &["OP_INSPECTASSETGROUPCTRL OP_VERIFY"]),
        ("metadataHash", &["OP_INSPECTASSETGROUPMETADATAHASH"]),
        ("assetId", &["OP_INSPECTASSETGROUPASSETID"]),
        (
            "isFresh",
            &["OP_INSPECTASSETGROUPASSETID OP_DROP OP_TXID OP_EQUAL"],
        ),
    ] {
        for group in [
            "tx.assetGroups[0]",
            "tx.assetGroups.lookup({ txid: t, gidx: 0 })",
        ] {
            let code = format!(
                "contract V(bytes32 t) {{ function spend() {{ let x = {group}.{property}; require(x == x); }} }}"
            );
            let output = compile(&code).unwrap_or_else(|error| panic!("{code}: {error}"));
            let asm = arkade_asm(&output, "spend");
            let mut rest = asm.as_str();
            for fragment in fragments {
                let at = rest
                    .find(fragment)
                    .unwrap_or_else(|| panic!("{group}.{property}: {asm}"));
                rest = &rest[at + fragment.len()..];
            }
        }
    }
}

#[test]
fn asset_groups_bind_pass_index_and_nest_like_other_values() {
    let code = r#"
        struct Watch { AssetGroup group; int floor; }
        contract V(bytes32 t) {
            function spend(AssetGroup g, AssetGroup[2] gs, int i, Watch w) {
                require(g.outputs[0].amount >= 0);
                require(gs[i].delta >= 0);
                require(gs[i].controlIs({ txid: t, gidx: 0 }));
                AssetGroup found = tx.assetGroups.lookup({ txid: t, gidx: 0 });
                require(found.outputs[0].type >= 0);
                require(tx.assetGroups.lookup({ txid: t, gidx: 1 }).isFresh);
                require(tx.assetGroups[i].controlIs({ txid: t, gidx: 2 }));
                require(w.group.sumOutputs >= w.floor);
                for (k, h) in gs {
                    require(h.sumOutputs >= h.sumInputs);
                }
            }
        }
    "#;
    let output = compile(code).unwrap_or_else(|error| panic!("{error}"));
    let script = common::group(&output, "spend").arkade.as_ref().unwrap();
    let types: Vec<_> = script
        .inputs
        .iter()
        .map(|input| input.param_type.as_str())
        .collect();
    assert_eq!(types, ["AssetGroup", "AssetGroup[2]", "int", "Watch"]);
    let asm = arkade_asm(&output, "spend");
    assert_eq!(asm.matches("OP_INSPECTASSETGROUPCTRL").count(), 2, "{asm}");
    assert_eq!(asm.matches("OP_INSPECTASSETGROUP ").count(), 2, "{asm}");
    assert_eq!(
        asm.matches("OP_FINDASSETGROUPBYASSETID").count(),
        2,
        "{asm}"
    );
}

#[test]
fn asset_groups_are_typed() {
    for (statement, expected) in [
        (
            "AssetGroup g = 0; require(g.delta == 0);",
            "binding 'g' declares type 'AssetGroup' but initializer has type 'int'",
        ),
        (
            "int k = tx.assetGroups.lookup({ txid: t, gidx: 0 }); require(k == 0);",
            "binding 'k' declares type 'int' but initializer has type 'AssetGroup'",
        ),
        (
            "AssetGroup g = tx.assetGroups[0]; require(g + 1 > 0);",
            "arithmetic '+' operand has type 'AssetGroup', expected 'int'",
        ),
        (
            "AssetGroup g = tx.assetGroups[0]; require(g > g);",
            "comparison '>' is not defined between 'AssetGroup' and 'AssetGroup'",
        ),
        (
            "AssetGroup g = tx.assetGroups[0]; require(tx.assetGroups[g].delta == 0);",
            "tx.assetGroups[] operand has type 'AssetGroup', expected 'int'",
        ),
        (
            "int g = 0; require(g.delta == 0);",
            "field 'g.delta' is undefined",
        ),
    ] {
        let code = format!("contract V(bytes32 t) {{ function spend() {{ {statement} }} }}");
        let error = compile(&code).expect_err(statement).to_string();
        assert!(error.contains(expected), "{statement}: {error}");
    }
}

/// Group members are looked up by the base's type: struct fields named like
/// them stay fields, and other values have none.
#[test]
fn group_members_resolve_only_on_asset_groups() {
    let output = compile(
        r#"
        struct Tally { AssetGroup group; int delta; int[2] inputs; }
        contract V(pubkey owner) {
            function spend(signature sig, Tally s) {
                require(checkSig(sig, owner));
                require(s.delta + s.inputs[1] + s.inputs.length == s.group.delta);
                require(s.group.inputs[0].amount >= s.group.inputs.length);
            }
        }
    "#,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let asm = arkade_asm(&output, "spend");
    assert_eq!(
        asm.matches("OP_INSPECTASSETGROUPSUM OP_SUB").count(),
        1,
        "{asm}"
    );
    assert_eq!(asm.matches("OP_INSPECTASSETGROUP ").count(), 1, "{asm}");
    assert_eq!(asm.matches("OP_INSPECTASSETGROUPNUM").count(), 1, "{asm}");

    for (statement, expected) in [
        (
            "require((t + t).delta == 0);",
            "value of type 'bytes' has no field 'delta'",
        ),
        (
            "int[2] xs = [1, 2]; require(xs.inputs.length == 0);",
            "'xs.inputs' is not an array",
        ),
        (
            "require(n.inputs[0].amount == 0);",
            "array 'n.inputs' is undefined",
        ),
    ] {
        let code = format!("contract V(bytes32 t, int n) {{ function spend() {{ {statement} }} }}");
        let error = compile(&code).expect_err(statement).to_string();
        assert!(error.contains(expected), "{statement}: {error}");
        assert!(!error.contains("asset group"), "{statement}: {error}");
    }

    // A member path reports only its root's fault.
    for (statement, expected) in [
        (
            "require(gruop.inputs[0].amount == group.delta);",
            "binding 'gruop' is undefined; did you mean 'group'?",
        ),
        (
            "require(gruop.outputs.length == group.delta);",
            "binding 'gruop' is undefined; did you mean 'group'?",
        ),
        (
            "for (k, h) in n { require(h.inputs[0].amount + h.inputs.length == h.delta); }",
            "loop iterable 'n' has type 'int', expected array",
        ),
    ] {
        let code = format!(
            "contract V(int n) {{ function spend() {{ let group = tx.assetGroups[0]; {statement} }} }}"
        );
        let error = compile(&code).expect_err(statement).to_string();
        assert!(error.contains(expected), "{statement}: {error}");
        assert_eq!(error.matches("error").count(), 1, "{statement}: {error}");
    }
}

#[test]
fn a_group_parameter_reads_an_input_record_txid() {
    for index in ["0", "j"] {
        let source = format!(
            "contract C() {{ function spend(AssetGroup g, int j, bytes32 t) {{ require(j >= 0); require(g.inputs[{index}].txid == t); }} }}"
        );
        compile(&source).unwrap_or_else(|error| panic!("g.inputs[{index}].txid: {error}"));
    }
}
