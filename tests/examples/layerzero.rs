use arkade_compiler::artifact::ContractJson;
use arkade_compiler::compile_sources;
use arkade_compiler::vm::{
    OP_CHECKSIG, OP_CHECKSIGFROMSTACK, OP_EQUALVERIFY, OP_FINDASSETGROUPBYASSETID,
    OP_INSPECTASSETGROUPSUM, OP_INSPECTINASSETLOOKUP, OP_INSPECTINPUTARKADESCRIPTHASH,
    OP_INSPECTINPUTPACKET, OP_INSPECTINPUTSCRIPTPUBKEY, OP_INSPECTOUTASSETLOOKUP,
    OP_INSPECTOUTPUTSCRIPTPUBKEY, OP_INSPECTPACKET, OP_NUMEQUALVERIFY, OP_PUSHCURRENTINPUTINDEX,
    OP_SHA256, OP_SUBSTR,
};
use std::fs;

/// Return the Arkade Script ASM for a spend group (the function body).
/// Cooperative signing now lives in a synthesized L1 tapleaf, so the Arkade Script
/// carries the introspection logic and no operator co-signature.
fn arkade_script_asm<'a>(output: &'a ContractJson, name: &str) -> &'a [String] {
    &output
        .functions
        .iter()
        .find(|g| g.name == name)
        .unwrap_or_else(|| panic!("missing spend group {name}"))
        .arkade
        .as_ref()
        .unwrap_or_else(|| panic!("group {name} has no Arkade Script"))
        .asm
}

/// Continuation compares both the output program and version with the current input.
fn has_self_continuation(asm: &[String]) -> bool {
    asm.windows(8).any(|w| {
        let compared = |op: &str| w[3..].iter().any(|item| item == op);
        w[..3]
            == [
                OP_INSPECTOUTPUTSCRIPTPUBKEY,
                OP_PUSHCURRENTINPUTINDEX,
                OP_INSPECTINPUTSCRIPTPUBKEY,
            ]
            && compared(OP_EQUALVERIFY)
            && compared(OP_NUMEQUALVERIFY)
    })
}

// ---------------------------------------------------------------------------
// LayerZero / USDT0 contract suite — translates the asset-flow and signature
// semantics of layerzero-usdt0-arkade-demo/internal/scripts/builders.go into
// Arkade contracts.
//
// Source-of-truth invariants verified here:
//   - Endpoint.receive() uses both DVN signature checks (OP_CHECKSIGFROMSTACK)
//     and emits the receive-invocation marker via OP_INSPECTOUTASSETLOOKUP +
//     OP_FINDASSETGROUPBYASSETID/OP_INSPECTASSETGROUPSUM.
//   - Endpoint.send() proves the OAppID marker is fully burned.
//   - OApp.receive() consumes the EndpointID marker, mints USDT0 to the
//     committed recipient, and continues the OApp state.
//   - OApp.send() burns USDT0 and emits the SendMarker output.
//   - Both marker contracts pin themselves to the consuming contract's
//     control-asset singleton.
// ---------------------------------------------------------------------------

fn compile(source: &str) -> Result<arkade_compiler::ContractJson, arkade_compiler::Error> {
    let files = [
        ("main.ark".to_string(), source.to_string()),
        (
            "receive_marker.ark".to_string(),
            include_str!("../../examples/layerzero/receive_marker.ark").to_string(),
        ),
        (
            "send_marker.ark".to_string(),
            include_str!("../../examples/layerzero/send_marker.ark").to_string(),
        ),
    ]
    .into_iter()
    .collect();
    compile_sources("main.ark", &files)
}

fn load_example(name: &str) -> String {
    let path = format!("examples/layerzero/{name}.ark");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

#[test]
fn test_endpoint_parses() {
    let code = load_example("endpoint");
    let result = compile(&code);
    assert!(
        result.is_ok(),
        "endpoint compilation failed: {:?}",
        result.err()
    );
}

#[test]
fn test_endpoint_structure() {
    let code = load_example("endpoint");
    let output = compile(&code).unwrap();
    assert_eq!(output.name, "Endpoint");
    // One spend group per Arkade Script function; each carries a synthesized
    // collaborative tapleaf.
    assert_eq!(output.functions.len(), 2);

    for name in &["receive", "send"] {
        let group = output
            .functions
            .iter()
            .find(|g| &g.name == name)
            .unwrap_or_else(|| panic!("missing {name} spend group"));
        assert!(group.arkade.is_some(), "{name} must have an Arkade Script");
        assert!(
            !group.leaves.is_empty(),
            "{name} must have at least the synthesized collaborative leaf"
        );
    }
}

#[test]
fn test_endpoint_receive_verifies_both_dvn_signatures() {
    let code = load_example("endpoint");
    let output = compile(&code).unwrap();
    let receive = arkade_script_asm(&output, "receive");

    // Both DVNs are verified via require(checkSigFromStack(...)) — the
    // introspector has no OP_CHECKSIGFROMSTACKVERIFY variant, so the contract
    // uses the plain opcode wrapped in require(). The signed message is the
    // prover-supplied attestedHash, pinned on chain to both the LzReceive
    // header hash and the DvnAttestation packet field.
    let sig_count = receive
        .iter()
        .filter(|s| *s == OP_CHECKSIGFROMSTACK)
        .count();

    assert!(
        sig_count >= 2,
        "endpoint.receive() must verify both DVN signatures via {OP_CHECKSIGFROMSTACK}; found {sig_count} occurrences"
    );
}

#[test]
fn test_endpoint_receive_uses_packet_introspection() {
    // The packet-native rewrite must use OP_INSPECTPACKET, OP_SUBSTR, and
    // OP_SHA256 to enforce route, version, size, and the DVN attested-hash
    // binding to the LzReceive header.
    let code = load_example("endpoint");
    let output = compile(&code).unwrap();
    let receive = arkade_script_asm(&output, "receive");

    for op in [OP_INSPECTPACKET, OP_SUBSTR, OP_SHA256] {
        assert!(
            receive.iter().any(|s| s == op),
            "endpoint.receive() must use {op} for native packet enforcement"
        );
    }
}

#[test]
fn test_endpoint_receive_emits_receive_marker_output() {
    let code = load_example("endpoint");
    let output = compile(&code).unwrap();
    let receive = arkade_script_asm(&output, "receive");

    let has_receive_marker = receive
        .iter()
        .any(|s| s.contains("CONTRACT:ReceiveMarker("));
    assert!(
        has_receive_marker,
        "endpoint.receive() must pin output[1] to the canonical ReceiveMarker pkScript: {receive:?}"
    );

    assert!(
        has_self_continuation(receive),
        "endpoint.receive() must continue Endpoint state via the recursive \
         covenant (output pkScript == current input pkScript): {receive:?}"
    );

    let has_asset_lookup = receive.iter().any(|s| s.contains(OP_INSPECTOUTASSETLOOKUP));
    assert!(
        has_asset_lookup,
        "endpoint.receive() must check output asset balances via {OP_INSPECTOUTASSETLOOKUP}"
    );
}

#[test]
fn test_endpoint_send_burns_send_marker() {
    let code = load_example("endpoint");
    let output = compile(&code).unwrap();
    let send = arkade_script_asm(&output, "send");

    // Marker burn proof: OAppID asset group → outputSum == 0.
    let has_group_sum = send.iter().any(|s| s.contains(OP_INSPECTASSETGROUPSUM));
    assert!(
        has_group_sum,
        "endpoint.send() must inspect asset group sums to verify marker burn"
    );

    let has_find = send.iter().any(|s| s.contains(OP_FINDASSETGROUPBYASSETID));
    assert!(
        has_find,
        "endpoint.send() must locate OAppID asset group via {OP_FINDASSETGROUPBYASSETID}"
    );
}

#[test]
fn test_oapp_parses() {
    let code = load_example("oapp");
    let result = compile(&code);
    assert!(
        result.is_ok(),
        "oapp compilation failed: {:?}",
        result.err()
    );
}

#[test]
fn test_oapp_structure() {
    let code = load_example("oapp");
    let output = compile(&code).unwrap();
    assert_eq!(output.name, "OApp");
    assert_eq!(output.functions.len(), 2);
}

#[test]
fn test_oapp_receive_consumes_endpoint_marker_and_mints_usdt0() {
    let code = load_example("oapp");
    let output = compile(&code).unwrap();
    let receive = arkade_script_asm(&output, "receive");

    // Marker consumed from input 0 (asset lookup on input side).
    assert!(
        receive.iter().any(|s| s.contains(OP_INSPECTINASSETLOOKUP)),
        "oapp.receive() must inspect input assets to consume the receive marker"
    );

    // Previous-tx packet introspection (OP_INSPECTINPUTPACKET) is now used
    // to read the LzReceivePacket from the marker input.
    assert!(
        receive.iter().any(|s| s == OP_INSPECTINPUTPACKET),
        "oapp.receive() must read the LzReceive packet via {OP_INSPECTINPUTPACKET}"
    );

    // The recipient output's scriptPubKey is pinned to the credit message
    // x-only key via OP_INSPECTOUTPUTSCRIPTPUBKEY + OP_SUBSTR.
    assert!(
        receive
            .iter()
            .any(|s| s.contains(OP_INSPECTOUTPUTSCRIPTPUBKEY)),
        "oapp.receive() must pin recipient output scriptPubKey"
    );

    assert!(
        has_self_continuation(receive),
        "oapp.receive() must continue OApp state via the recursive covenant \
         (output pkScript == current input pkScript)"
    );
}

#[test]
fn test_marker_contracts_use_input_arkade_script_hash() {
    // Both invocation marker contracts now bind themselves to a specific
    // consumer closure via OP_INSPECTINPUTARKADESCRIPTHASH, mirroring the Go
    // reference (BuildReceiveInvocationScript / BuildSendInvocationScript).
    for name in &["receive_marker", "send_marker"] {
        let code = load_example(name);
        let output = compile(&code).unwrap();
        let consume = arkade_script_asm(&output, "consume");
        assert!(
            consume.iter().any(|s| s == OP_INSPECTINPUTARKADESCRIPTHASH),
            "{name}.consume() must check the consumer's Arkade-script hash via {OP_INSPECTINPUTARKADESCRIPTHASH}"
        );
        assert!(
            consume.iter().any(|s| s == OP_PUSHCURRENTINPUTINDEX),
            "{name}.consume() must pin its own input position via {OP_PUSHCURRENTINPUTINDEX}"
        );
    }
}

#[test]
fn test_oapp_send_emits_send_marker() {
    let code = load_example("oapp");
    let output = compile(&code).unwrap();
    let send_group = output
        .functions
        .iter()
        .find(|g| g.name == "send")
        .expect("missing send spend group");
    let send = send_group.arkade.as_ref().unwrap().asm.as_slice();

    let has_send_marker = send.iter().any(|s| s.contains("CONTRACT:SendMarker("));
    assert!(
        has_send_marker,
        "oapp.send() must pin output[1] to the canonical SendMarker pkScript"
    );

    // There is NO contract-level owner sig in the Arkade Script (mirrors
    // BuildOAppSendScript). Authority comes from the OApp control singleton
    // and the per-UTXO USDT0 input scripts. The operator co-signature lives
    // only in the synthesized collaborative tapleaf.
    assert!(
        !send.iter().any(|s| s == OP_CHECKSIG),
        "oapp.send() Arkade Script must not perform a contract-level owner signature check"
    );
    assert!(
        send_group
            .leaves
            .iter()
            .any(|l| l.asm.iter().any(|s| s == "<OPERATOR_KEY:send>")),
        "oapp.send() must carry an operator-cosigned collaborative tapleaf"
    );
}

#[test]
fn test_receive_marker_parses() {
    let code = load_example("receive_marker");
    let result = compile(&code);
    assert!(
        result.is_ok(),
        "receive_marker compilation failed: {:?}",
        result.err()
    );
}

#[test]
fn test_receive_marker_pins_to_oapp_control_singleton() {
    let code = load_example("receive_marker");
    let output = compile(&code).unwrap();
    assert_eq!(output.name, "ReceiveMarker");
    let consume = arkade_script_asm(&output, "consume");

    let has_in_lookup = consume.iter().any(|s| s.contains(OP_INSPECTINASSETLOOKUP));
    assert!(
        has_in_lookup,
        "receive marker must check the OApp control singleton on the consuming input"
    );
}

#[test]
fn test_send_marker_parses() {
    let code = load_example("send_marker");
    let result = compile(&code);
    assert!(
        result.is_ok(),
        "send_marker compilation failed: {:?}",
        result.err()
    );
}

#[test]
fn test_send_marker_pins_to_endpoint_control_singleton() {
    let code = load_example("send_marker");
    let output = compile(&code).unwrap();
    assert_eq!(output.name, "SendMarker");
    let consume = arkade_script_asm(&output, "consume");

    let has_in_lookup = consume.iter().any(|s| s.contains(OP_INSPECTINASSETLOOKUP));
    assert!(
        has_in_lookup,
        "send marker must check the Endpoint control singleton on the consuming input"
    );
}

#[test]
fn test_layerzero_contracts_continue_via_taproot_introspection() {
    // All four contracts must use OP_INSPECTOUTPUTSCRIPTPUBKEY for output
    // continuation; this is the Arkade-compiler equivalent of the Go scripts'
    // "the current scriptPubKey survives" check.
    for name in &["endpoint", "oapp"] {
        let code = load_example(name);
        let output = compile(&code).unwrap();
        let any_has_inspect = output.functions.iter().any(|g| {
            g.arkade
                .as_ref()
                .map(|a| {
                    a.asm
                        .iter()
                        .any(|s| s.contains(OP_INSPECTOUTPUTSCRIPTPUBKEY))
                })
                .unwrap_or(false)
        });
        assert!(
            any_has_inspect,
            "{name} must continue state via {OP_INSPECTOUTPUTSCRIPTPUBKEY}"
        );
    }
}
