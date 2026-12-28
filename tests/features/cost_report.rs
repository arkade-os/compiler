use crate::common::after_guard;
use arkade_compiler::artifact::Cost;
use arkade_compiler::compile;
use std::fs;
use std::process::Command;

const SOURCE: &str = "contract C(pubkey[3] keys) {
    function spend(signature[3] sigs, int n) {
        require(n > 0);
        for (i, key) in keys { require(checkSig(sigs[i], key)); }
        require(n < 9);
    }
}";

#[test]
fn arkade_scripts_report_resource_usage() {
    let output = compile(SOURCE).unwrap();
    let script = output.functions[0].arkade.as_ref().unwrap();
    let cost = |name: &str| script.costs.iter().find(|cost| cost.name == name).cloned();
    let bytes = cost("script bytes (min)").unwrap();
    assert!(bytes.used > 0);
    assert!(cost("stack items (peak)").unwrap().used > 0);
    assert_eq!(
        cost("OP_CHECKSIGVERIFY"),
        Some(Cost {
            name: "OP_CHECKSIGVERIFY".into(),
            used: 3
        })
    );
    assert_eq!(cost("OP_GREATERTHAN").unwrap().used, 1);
    assert_eq!(cost("OP_ECMUL"), None);
    assert!(script.costs[2..]
        .windows(2)
        .all(|pair| pair[0].name < pair[1].name));
    let json = serde_json::to_value(&output).unwrap();
    assert!(json["functions"][0]["arkade"].get("costs").is_none());
}

#[test]
fn nested_branches_report_each_opcodes_maximum() {
    // Distinct keys, as identical checks share one.
    let checks = |count: usize| -> String {
        (0..count)
            .map(|i| format!("require(checkSig(sig, k{i}));"))
            .collect()
    };
    let source = format!(
        "contract C(pubkey k0, pubkey k1, pubkey k2, pubkey k3, pubkey k4) {{
            function spend(signature sig, int n) {{
            if (n > 0) {{
                if (n > 1) {{ {} }} else {{ {} }}
            }} else {{ {} }}
            require(checkSig(sig, k4));
            require(n < 9);
        }} }}",
        checks(2),
        checks(3),
        checks(4)
    );
    let output = compile(&source).unwrap();
    let costs = &output.functions[0].arkade.as_ref().unwrap().costs;
    for (opcode, expected) in [
        ("OP_CHECKSIGVERIFY", 5),
        ("OP_IF", 2),
        ("OP_ELSE", 2),
        ("OP_ENDIF", 2),
    ] {
        assert_eq!(
            costs.iter().find(|cost| cost.name == opcode).unwrap().used,
            expected,
            "{opcode}"
        );
    }
}

#[test]
fn report_prints_usage_without_limits() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("c.ark");
    fs::write(&source, SOURCE).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
        .arg(&source)
        .arg("-o")
        .arg(dir.path().join("c.json"))
        .arg("--report")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("spend\n"), "{stdout}");
    assert!(
        stdout
            .lines()
            .filter(|line| line.starts_with("  "))
            .all(|line| !line.contains(['/', '%'])),
        "{stdout}"
    );
    let line = stdout
        .lines()
        .find(|line| line.contains("OP_CHECKSIGVERIFY"))
        .unwrap();
    assert_eq!(
        line.split_whitespace().collect::<Vec<_>>(),
        ["OP_CHECKSIGVERIFY", "3"]
    );
}

#[test]
fn report_aligns_counts_past_long_opcode_names() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/htlc/htlc.ark"
        ))
        .arg("-o")
        .arg(dir.path().join("htlc.json"))
        .arg("--report")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("  OP_INSPECTOUTPUTSCRIPTPUBKEY "),
        "{stdout}"
    );
    let rows: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with("  "))
        .collect();
    assert!(
        rows.iter().all(|row| row.len() == rows[0].len()),
        "{stdout}"
    );
}

#[test]
fn early_return_leaves_no_guard_and_counts_what_follows() {
    let output = compile(
        "contract C(int cap, int floor) {
            private function clamp(int amount) int {
                if (amount > cap) { return cap; }
                return amount;
            }
            function spend(int amount) { require(clamp(amount) >= floor); }
        }",
    )
    .unwrap();
    let script = output.functions[0].arkade.as_ref().unwrap();
    // What follows an `if` whose arm returns lowers into its other arm, so no flag guards it.
    assert!(
        !after_guard(&script.asm)
            .iter()
            .any(|token| token == "OP_NOT" || token == "OP_NOTIF"),
        "{:?}",
        script.asm
    );
    let used = |name: &str| {
        let cost = script.costs.iter().find(|cost| cost.name == name);
        cost.map(|cost| cost.used)
    };
    assert_eq!(used("OP_IF"), Some(1));
    assert_eq!(used("OP_GREATERTHANOREQUAL"), Some(1));
}
