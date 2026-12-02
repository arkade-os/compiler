use arkade_compiler::compile_file;
use arkade_compiler::models::ContractJson;
use arkade_compiler::opcodes::{
    OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGFROMSTACK, OP_CHECKTIME, OP_INSPECTLOCKTIME,
    OP_INSPECTNUMINPUTS, OP_INSPECTOUTPUTSCRIPTPUBKEY, OP_SHA256,
};
use std::path::Path;

use crate::common::{arkade_asm, arkade_inputs, group, leaf_asm, opcode_count_in_arkade};

fn escrow() -> ContractJson {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/vaults/escrow/bilateral_escrow.ark");
    compile_file(&path).expect("bilateral_escrow.ark should compile")
}

#[test]
fn test_escrow_spend_groups() {
    let output = escrow();

    assert_eq!(output.name, "BilateralEscrow");
    let names: Vec<&str> = output.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["complete", "cancel", "renew", "unilateral"]);
}

#[test]
fn test_no_path_requires_a_party_signature() {
    let output = escrow();

    for name in ["complete", "cancel"] {
        assert_eq!(
            opcode_count_in_arkade(&output, name, OP_CHECKSIG),
            0,
            "{name} must not check a transaction signature"
        );
    }
    assert!(
        arkade_inputs(&output, "cancel").is_empty(),
        "the timeout refund must take no Arkade Script inputs"
    );
    assert_eq!(
        arkade_inputs(&output, "complete"),
        ["oracleMsg", "oracleSig"],
        "complete takes the attestation and nothing else"
    );
}

#[test]
fn test_attestation_is_committed_and_verified() {
    let output = escrow();
    let asm = arkade_asm(&output, "complete");

    assert!(
        asm.contains(OP_SHA256),
        "the attestation must be hashed before comparison: {asm}"
    );
    assert!(
        asm.contains("<oracleMessageHash>"),
        "the attested message must be pinned to committed state: {asm}"
    );
    assert_eq!(
        opcode_count_in_arkade(&output, "complete", OP_CHECKSIGFROMSTACK),
        1,
        "exactly one oracle attestation is verified"
    );
    assert!(
        asm.contains("<oraclePk>"),
        "the attestation is checked against the committed oracle key: {asm}"
    );
}

#[test]
fn test_payouts_are_pinned_to_committed_destinations() {
    let output = escrow();

    let complete = arkade_asm(&output, "complete");
    let single_input = format!("{OP_INSPECTNUMINPUTS} 1 OP_NUMEQUALVERIFY");
    assert!(
        complete.contains(&single_input),
        "complete must require exactly one input: {complete}"
    );
    for destination in [
        "<partyBScript.program>",
        "<partyBScript.version>",
        "<partyAScript.program>",
        "<partyAScript.version>",
    ] {
        assert!(
            complete.contains(destination),
            "complete must pin a payout to {destination}: {complete}"
        );
    }
    assert!(
        complete.contains(OP_INSPECTOUTPUTSCRIPTPUBKEY),
        "complete must inspect the payout scripts: {complete}"
    );

    let cancel = arkade_asm(&output, "cancel");
    assert!(
        cancel.contains(&single_input),
        "cancel must require exactly one input: {cancel}"
    );
    assert!(
        cancel.contains(OP_CHECKTIME) && cancel.contains("<timeoutAt>"),
        "cancel must gate on the committed timeout: {cancel}"
    );
    assert!(
        !cancel.contains(OP_INSPECTLOCKTIME),
        "arkd rebuilds this spend with nLockTime 0, so tx.locktime cannot gate cancel: {cancel}"
    );
    assert!(
        cancel.contains("<partyAScript.program>")
            && cancel.contains("<partyAScript.version>")
            && !cancel.contains("<partyBScript.program>"),
        "a timeout refund may only reach party A: {cancel}"
    );
}

#[test]
fn test_unilateral_exit_is_two_of_two() {
    let output = escrow();

    assert!(
        group(&output, "unilateral").arkade.is_none(),
        "unilateral is a standalone L1 leaf"
    );
    let leaf = leaf_asm(&output, "unilateral", "unilateral");
    assert!(
        leaf.contains(OP_CHECKSEQUENCEVERIFY)
            && leaf.contains("<partyAPk>")
            && leaf.contains("<partyBPk>")
            && !leaf.contains("<oraclePk>"),
        "the exit requires both parties after the CSV delay: {leaf}"
    );
}

#[test]
fn test_tokenized_release_pays_the_claim_and_the_buyer_exits() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/vaults/escrow/tokenized_escrow.ark");
    let output = compile_file(&path).expect("tokenized_escrow.ark should compile");

    assert_eq!(output.name, "TokenizedEscrow");
    let complete = arkade_asm(&output, "complete");
    assert!(
        complete.contains("CONTRACT:ClaimVault"),
        "the release must pay the seller's claim vault: {complete}"
    );
    assert!(
        complete.contains("<partyAScript.program>") && !complete.contains("partyB"),
        "a surplus still returns to the buyer: {complete}"
    );
    let cancel = arkade_asm(&output, "cancel");
    assert!(
        cancel.contains("<partyAScript.program>") && !cancel.contains("CONTRACT:ClaimVault"),
        "a timeout refund pays the buyer and does not require the claim: {cancel}"
    );
    let leaf = leaf_asm(&output, "unilateral", "unilateral");
    assert!(
        leaf.contains(OP_CHECKSEQUENCEVERIFY) && leaf.contains("<partyAPk>"),
        "the tokenized exit is the buyer's after the CSV delay: {leaf}"
    );
}
