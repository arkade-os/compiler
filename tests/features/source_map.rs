use crate::common;
use arkade_compiler::artifact::{ContractJson, SourceRange};
use arkade_compiler::compile_sources_with_options;
use arkade_compiler::diagnostics::offset;
use std::collections::BTreeMap;

const FEES: &str =
    "library Fees { function check(int amount) { require(amount > 0, \"no fee\"); } }";

const MAIN: &str = "import \"fees.ark\";
contract Vault(pubkey owner) {
    function spend(signature sig, int amount, int[2] parts) {
        /* The owner signs
           every spend. */
        require(checkSig(sig, owner), \"not the owner\");
        if (amount > 10 /* a large
            amount */) {
            require(parts[0] == amount, \"first part\");
        } else {
            require(parts[1] == amount);
        }
        for (i, part) in parts {
            require(part > i, \"ordered\");
        }
        for (j, w) in [amount, 7] {
            require(w > j);
        }
        Fees.check(amount);
        require(double(amount) == 4);
    }
    private function double(int x) int {
        return x * 2;
    }
}";

fn compiled(optimize: bool) -> ContractJson {
    let files = BTreeMap::from([
        ("main.ark".to_string(), MAIN.to_string()),
        ("fees.ark".to_string(), FEES.to_string()),
    ]);
    compile_sources_with_options("main.ark", &files, common::options(optimize)).unwrap()
}

/// The source text of each range, the tokens it covers and its message.
fn lines(source: &str, output: &ContractJson) -> Vec<(String, String, Option<String>)> {
    let script = output.functions[0].arkade.as_ref().unwrap();
    let at = |[line, column]: [usize; 2]| offset(source, line, column).unwrap();
    script
        .source_map
        .iter()
        .map(
            |SourceRange {
                 asm,
                 start,
                 end,
                 message,
             }| {
                let text = source[at(*start)..at(*end)].to_string();
                let tokens = script.asm[asm[0]..asm[1]].join(" ");
                (text, tokens, message.clone())
            },
        )
        .collect()
}

#[test]
fn every_statement_maps_its_tokens_and_requires_carry_their_messages() {
    for optimize in [true, false] {
        let output = compiled(optimize);
        let script = output.functions[0].arkade.as_ref().unwrap();
        let mut previous_end = 0;
        for range in &script.source_map {
            assert!(range.asm[0] >= previous_end && range.asm[0] < range.asm[1]);
            assert!(range.asm[1] <= script.asm.len());
            previous_end = range.asm[1];
        }
        let lines = lines(MAIN, &output);
        let first = &lines[0];
        assert_eq!(
            first.0, "require(checkSig(sig, owner), \"not the owner\");",
            "{lines:?}"
        );
        assert!(first.1.contains("OP_CHECKSIG"), "{lines:?}");
        assert_eq!(first.2.as_deref(), Some("not the owner"));
        for (statement, opcode, message) in [
            // An `if` maps its branch opcodes to the condition alone.
            ("amount > 10", "OP_IF", None),
            ("amount > 10", "OP_ELSE", None),
            ("amount > 10", "OP_ENDIF", None),
            (
                "require(parts[0] == amount, \"first part\");",
                "OP_NUMEQUAL",
                Some("first part"),
            ),
            ("require(parts[1] == amount);", "OP_NUMEQUAL", None),
            (
                "require(part > i, \"ordered\");",
                "OP_GREATERTHAN",
                Some("ordered"),
            ),
            ("Fees.check(amount);", "OP_GREATERTHAN", None),
            ("return x * 2;", "OP_MUL", None),
            ("require(double(amount) == 4);", "OP_NUMEQUAL", None),
        ] {
            // Optimizing shares the fee check with `w > j`'s first iteration.
            if optimize && statement == "Fees.check(amount);" {
                continue;
            }
            assert!(
                lines.iter().any(|(text, tokens, found)| text == statement
                    && tokens.contains(opcode)
                    && found.as_deref() == message),
                "{statement} maps {opcode} (optimize {optimize}): {lines:?}"
            );
        }
        // The imported helper's statements are in another file, so they map to the call.
        assert!(lines.iter().all(|(line, _, _)| !line.contains("no fee")));
        assert!(lines
            .iter()
            .all(|(_, _, message)| message.as_deref() != Some("no fee")));
    }
}

#[test]
fn a_check_both_arms_end_on_runs_once_and_keeps_its_message() {
    let source = "contract C() {
    function spend(int a, int b) {
        if (a > b) { pay(a + 1); } else { pay(b + 1); }
    }
    private function pay(int x) { require(tx.outputs[0].value == x, \"paid\"); }
}";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let output = compile_sources_with_options("main.ark", &files, common::options(true)).unwrap();
    let script = output.functions[0].arkade.as_ref().unwrap();
    let checks = script.asm.iter().filter(|op| *op == "OP_NUMEQUALVERIFY");
    assert_eq!(checks.count(), 1, "{:?}", script.asm);
    let lines = lines(source, &output);
    assert!(
        lines
            .iter()
            .any(|(_, tokens, message)| tokens.contains("OP_NUMEQUALVERIFY")
                && message.as_deref() == Some("paid")),
        "{lines:?}"
    );
}

#[test]
fn rewritten_instructions_keep_their_statement() {
    let output = compiled(true);
    let lines = lines(MAIN, &output);
    let (_, tokens, _) = lines
        .iter()
        .find(|(line, _, _)| line.starts_with("require(checkSig(sig, owner)"))
        .unwrap();
    assert!(tokens.ends_with("OP_CHECKSIGVERIFY"), "{tokens}");
    let script = output.functions[0].arkade.as_ref().unwrap();
    // A final stack cleanup is not mapped.
    let last = script.source_map.last().unwrap().asm[1];
    assert!(last <= script.asm.len());
}

#[test]
fn a_statement_keeps_its_tokens_past_a_cancelled_shuffle_or_a_nested_operand() {
    for (source, statement, opcode, message) in [
        // The moves that bring `a` and `b` up cancel out.
        (
            "contract C(int c) { function spend(int a, int b) {
                int x = a + b;
                require(x == c, \"sum\");
            } }",
            "int x = a + b;",
            "OP_ADD",
            None,
        ),
        // `x` is computed where the comparison takes it.
        (
            "contract C() { function spend(int a, int b) {
                int x = b + 1;
                require(a < x, \"small\");
            } }",
            "require(a < x, \"small\");",
            "OP_LESSTHAN",
            Some("small"),
        ),
    ] {
        for optimize in [true, false] {
            let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
            let output =
                compile_sources_with_options("main.ark", &files, common::options(optimize))
                    .unwrap();
            let lines = lines(source, &output);
            assert!(
                lines.iter().any(|(text, tokens, found)| text == statement
                    && tokens.contains(opcode)
                    && found.as_deref() == message),
                "{statement} maps {opcode} (optimize {optimize}): {lines:?}"
            );
        }
    }
}

#[test]
fn the_artifact_leaves_the_map_to_the_debug_file() {
    let output = compiled(true);
    assert!(!serde_json::to_string(&output)
        .unwrap()
        .contains("sourceMap"));
    let debug = output.debug_info();
    assert_eq!(debug["artifactFingerprint"], output.fingerprint.unwrap());
    assert_eq!(
        debug["functions"]["spend"]["sourceMap"],
        serde_json::to_value(&output.functions[0].arkade.as_ref().unwrap().source_map).unwrap()
    );
}
