use arkade_compiler::artifact::ContractJson;
use arkade_compiler::compile_file;
use std::path::Path;

use crate::common::{arkade_asm_tokens, leaf_asm};

fn example(file: &str) -> ContractJson {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/signer_migration")
        .join(file);
    compile_file(&path).unwrap_or_else(|e| panic!("{file} should compile: {e}"))
}

/// The policy mask pushed for the function's one `OP_TUNNEL`, which follows `<mask> OP_0`.
fn tunnel_mask(out: &ContractJson, function: &str) -> String {
    let asm = arkade_asm_tokens(out, function);
    let at = asm
        .iter()
        .position(|op| op == "OP_TUNNEL")
        .unwrap_or_else(|| panic!("{function} has no OP_TUNNEL: {asm:?}"));
    assert_eq!(asm[at - 1], "OP_0", "{function} excepts no assets");
    asm[at - 2].clone()
}

#[test]
fn renewal_keeps_the_script_and_so_the_signer() {
    for file in ["renewable_coin.ark", "migratable_identity.ark"] {
        let out = example(file);
        assert_eq!(tunnel_mask(&out, "renew"), "OP_7", "{file}");
        assert_eq!(
            leaf_asm(&out, "renew", "renew"),
            "<OPERATOR_KEY:renew> OP_CHECKSIG"
        );
    }
}

#[test]
fn migration_frees_the_script_but_carries_value_and_assets() {
    let out = example("migratable_identity.ark");
    assert_eq!(tunnel_mask(&out, "migrate"), "OP_6");
}
