use crate::common;
use arkade_compiler::{compile, Severity};
use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, Instant};

fn compile_error(source: &str) -> String {
    compile(source).expect_err(source).to_string()
}

#[test]
fn signature_checks_spread_across_the_default_compute_limits() {
    let falses = vec!["false"; 30].join(", ");
    let output = compile(&format!(
        "contract C() {{ function spend(signature[30] s, signature[30] t, pubkey[30] k) {{
            bool[30] oks = [{falses}];
            for (i) in 0..30 {{ oks[i] = checkSig(s[i], k[i]); }}
            for (i) in 0..30 {{ require(checkSig(t[i], k[i])); }}
            for (i) in 0..30 {{ require(oks[i]); }}
        }} }}"
    ))
    .unwrap();
    let asm = &output.functions[0].arkade.as_ref().unwrap().asm;
    let runs = |opcode: &str| asm.iter().filter(|token| *token == opcode).count();
    assert_eq!(runs("OP_CHECKSIG") + runs("OP_CHECKSIGVERIFY"), 60);
    assert!(runs("OP_CHECKSIG") <= 50, "{asm:?}");
    assert!(runs("OP_CHECKSIGVERIFY") <= 50, "{asm:?}");

    // 101 checks fit neither split, so every check stays fused but the last.
    let output = compile(
        "contract C() { function spend(signature[101] s, pubkey[101] k) {
            for (i) in 0..101 { require(checkSig(s[i], k[i])); }
        } }",
    )
    .unwrap();
    let asm = &output.functions[0].arkade.as_ref().unwrap().asm;
    let runs = |opcode: &str| asm.iter().filter(|token| *token == opcode).count();
    assert_eq!((runs("OP_CHECKSIG"), runs("OP_CHECKSIGVERIFY")), (1, 100));
}

#[test]
fn constant_operands_outside_the_vm_domain_do_not_compile() {
    for (body, expected) in [
        (
            "require(size(digest(d, 9)) == 32);",
            "digest hashType must be 1 to 5, got 9",
        ),
        (
            "require(sighash(7) == h);",
            "sighash hashType must be 0 to 3 or 129 to 131, got 7",
        ),
        (
            "require(size(tx.packet(300)) > 0);",
            "tx.packet packet type must be 0 to 255, got 300",
        ),
        (
            "require(checkTime(-5));",
            "checkTime timestamp must be at least 0, got -5",
        ),
        (
            "require(modExp(n, 2, 0) == 1);",
            "modExp modulus must be at least 1, got 0",
        ),
        (
            "require(modExp(n, -1, 7) == 1);",
            "modExp exponent must be at least 0, got -1",
        ),
        (
            "require(size(int2bytes(n, 521)) == 521);",
            "int2bytes size must be 0 to 520, got 521",
        ),
        (
            "require(checkSigFromStack(s, h, sha160x));",
            "checkSigFromStack message must be 32 bytes, got 20",
        ),
        (
            "require(merkleRoot(0x00, 0x01, 0x0000, h) == h);",
            "merkleRoot proof must be a multiple of 32 bytes, got 2",
        ),
    ] {
        let source = format!(
            "contract C(bytes32 h) {{ function f(bytes d, signature s, bytes20 sha160x, int n) {{ {body} require(size(d) + n + size(sha160x) > 0 && checkSig(s, h)); }} }}"
        );
        let error = compile_error(&source);
        assert!(error.contains(expected), "{body}: {error}");
    }
}

#[test]
fn constant_operands_inside_the_vm_domain_compile() {
    for body in [
        "require(size(digest(d, 4)) == 32);",
        "require(sighash(131) == h);",
        "require(size(tx.packet(255)) > 0);",
        "require(checkSigFromStack(s, h, h));",
        "require(merkleRoot(0x00, 0x01, d, h) == h);",
    ] {
        let source = format!(
            "contract C(bytes32 h) {{ function f(bytes d, signature s) {{ {body} require(size(d) > 0 && checkSig(s, h)); }} }}"
        );
        compile(&source).unwrap_or_else(|error| panic!("{body}: {error}"));
    }
}

#[test]
fn operands_known_along_a_path_are_checked() {
    let short = format!("0x{}", "ab".repeat(31));
    let helpers = "
        private function wait(int t) { require(checkTime(t)); }
        private function pack(int v, int width) { require(size(int2bytes(v, width)) > 0); }
        private function renew(int window) { requireRenewal(window); }
        private function power(int b, int e) { require(modExp(b, e, 7) == 1); }
        private function packet(int kind) { require(size(tx.packet(kind)) > 0); }
        private function both(signature x, signature y, int t) { require(checkMultisig([k, k], [x, y], t)); }
        private function attest(signature x, bytes m) { require(checkSigFromStack(x, k, m)); }
        private function neg() int { return -5; }
        private function wide() int { return -100000; }";
    for compile in [compile, common::compile_unoptimized] {
        for (body, expected) in [
            // A helper's argument, of any width.
            ("wait(-5);", "checkTime timestamp must be at least 0, got -5"),
            ("wait(-100000);", "checkTime timestamp must be at least 0, got -100000"),
            ("pack(n, 100000);", "int2bytes size must be 0 to 520, got 100000"),
            ("renew(-100000);", "requireRenewal window must be at least 1, got -100000"),
            ("power(n, -100000);", "modExp exponent must be at least 0, got -100000"),
            ("packet(100000);", "tx.packet packet type must be 0 to 255, got 100000"),
            ("both(s, s2, 100000);", "checkMultisig threshold must be between 1 and the number of public keys, got 100000"),
            (&format!("attest(s2, {short});"), "checkSigFromStack message must be 32 bytes, got 31"),
            // A local.
            ("int p = -100000; require(checkTime(p));", "checkTime timestamp must be at least 0, got -100000"),
            (&format!("bytes m = {short}; require(checkSigFromStack(s2, k, m));"), "checkSigFromStack message must be 32 bytes, got 31"),
            ("int[2] w = [1, -100000]; require(checkTime(w[1]));", "checkTime timestamp must be at least 0, got -100000"),
            // A helper's return value.
            ("require(checkTime(neg()));", "checkTime timestamp must be at least 0, got -5"),
            ("wait(wide());", "checkTime timestamp must be at least 0, got -100000"),
            // A loop's index.
            ("for (i) in 0..2 { requireRenewal(i); }", "requireRenewal window must be at least 1, got 0"),
            ("for (i) in 0..2 { require(size(digest(d, 5 + i)) > 0); }", "digest hashType must be 1 to 5, got 6"),
        ] {
            let source = format!(
                "contract C(pubkey k) {{ {helpers}
                    function f(signature s, signature s2, bytes d, int n) {{ require(checkSig(s, k) && checkSig(s2, k) && size(d) + n > 0); {body} }}
                }}"
            );
            let error = compile(&source).expect_err(body).to_string();
            assert!(error.contains(expected), "{body}: {error}");
        }
        // A branch or operand that never runs is not checked.
        for body in [
            "int m = 0; if (m > 0) { require(modExp(n, 2, m) == 1); }",
            "for (i) in 0..2 { if (i > 0) { require(modExp(n, 2, i) == 0); } }",
            "int t = -5; int z = 1; require(z > 0 || checkTime(t) || n > 0);",
        ] {
            let source = format!(
                "contract C(pubkey k) {{ function f(signature s, int n) {{ require(checkSig(s, k)); {body} }} }}"
            );
            compile(&source).unwrap_or_else(|error| panic!("{body}: {error}"));
        }
    }
    // A library helper's argument and return value.
    let library = "library Cfg {
        function window() int { return 0; }
        function wait(int t) { require(checkTime(t)); }
    }";
    for (body, expected) in [
        (
            "requireRenewal(Cfg.window());",
            "requireRenewal window must be at least 1, got 0",
        ),
        (
            "Cfg.wait(-100000);",
            "checkTime timestamp must be at least 0, got -100000",
        ),
    ] {
        let main = format!("import \"cfg.ark\"; contract C(pubkey k) {{ function f(signature s) {{ require(checkSig(s, k)); {body} }} }}");
        let error = common::project("main.ark", &[("main.ark", &main), ("cfg.ark", library)])
            .expect_err(body)
            .to_string();
        assert!(
            error.contains(expected) && !error.contains("cfg.ark"),
            "{body}: {error}"
        );
    }
}

#[test]
fn a_value_that_may_reach_a_builtin_is_checked() {
    let helpers = "private function g(int p) int { if (p > 0) { return 1; } return -5; }
        private function h(int p) { int x = 1; if (p > 0) { x = -5; return; } require(checkTime(x)); }";
    for compile in [compile, common::compile_unoptimized] {
        for body in [
            // Any path's value is checked.
            "int x = 1; if (v > 0) { x = -5; } require(checkTime(x));",
            "int x = -5; if (v > 0) { x = 5; } require(checkTime(x));",
            "require(checkTime(g(v)));",
            // An element binding reads the element at each use.
            "int[2] a = [1, 1]; for (i, item) in a { a[i] = -5; require(checkTime(item)); }",
            // A write at a known index keeps the other elements.
            "int[2] a = [-5, 1]; a[1] = 2; require(checkTime(a[0]));",
        ] {
            let source = format!(
                "contract C(pubkey k) {{ {helpers} function f(signature s, int v) {{ require(checkSig(s, k) && v != 0); {body} }} }}"
            );
            let error = compile(&source).expect_err(body).to_string();
            assert!(
                error.contains("checkTime timestamp must be at least 0, got -5"),
                "{body}: {error}"
            );
        }
        for body in [
            "int x = 1; if (v > 0) { x = 2; } require(checkTime(x));",
            "h(v);",
            "int[2] a = [-5, -5]; for (i, item) in a { a[i] = 1; require(checkTime(item)); }",
        ] {
            let source = format!(
                "contract C(pubkey k) {{ {helpers} function f(signature s, int v) {{ require(checkSig(s, k) && v != 0 && g(v) != 0); {body} }} }}"
            );
            compile(&source).unwrap_or_else(|error| panic!("{body}: {error}"));
        }
    }
    // Each subexpression is evaluated once, so a long chain checks in linear time.
    let chain: Vec<_> = (1..=64).map(|n| format!("v == {n}")).collect();
    let source = format!(
        "contract C() {{ function f(int v) {{ require({}); }} }}",
        chain.join(" || ")
    );
    compile(&source).unwrap();
}

#[test]
fn nonnegative_operand_domains_accept_integers_beyond_i128() {
    let large = "170141183460469231731687303715884105728";
    for compile in [compile, common::compile_unoptimized] {
        for body in [
            format!("require(!checkTime({large}));"),
            format!("require(modExp(n, {large}, 3) == 1);"),
            format!("require(modExp(n, 2, {large}) == 4);"),
            format!("require(modExp(n, 2, --{large}) == 4);"),
        ] {
            let source =
                format!("contract C() {{ function f(int n) {{ {body} require(n > 0); }} }}");
            compile(&source).unwrap_or_else(|error| panic!("{body}: {error}"));
        }
        for body in [
            format!("require(checkTime(-{large}));"),
            format!("require(modExp(n, -{large}, 3) == 1);"),
            format!("require(modExp(n, 2, -{large}) == 4);"),
            format!("require(size(digest(d, {large})) > 0);"),
        ] {
            let source = format!("contract C() {{ function f(int n, bytes d) {{ {body} require(n + size(d) > 0); }} }}");
            assert!(compile(&source).is_err(), "{body}");
        }
    }
}

#[test]
fn constant_expression_operands_are_checked_in_both_modes() {
    for compile in [compile, common::compile_unoptimized] {
        for (body, expected) in [
            (
                "require(size(digest(d, 4 + 5)) > 0);",
                "digest hashType must be 1 to 5, got 9",
            ),
            (
                "require(sighash(4 - 4 + 7) == h);",
                "sighash hashType must be 0 to 3 or 129 to 131, got 7",
            ),
            (
                "require(size(tx.packet(128 * 2)) > 0);",
                "tx.packet packet type must be 0 to 255, got 256",
            ),
            (
                "require(size(int2bytes(n, 520 + 1)) > 0);",
                "int2bytes size must be 0 to 520, got 521",
            ),
            (
                "require(checkTime(0 - 1));",
                "checkTime timestamp must be at least 0, got -1",
            ),
            (
                "require(modExp(n, 2 - 3, 7) == 1);",
                "modExp exponent must be at least 0, got -1",
            ),
            (
                "require(modExp(n, 2, 1 - 1) == 1);",
                "modExp modulus must be at least 1, got 0",
            ),
        ] {
            let source = format!("contract C(bytes32 h) {{ function f(bytes d, int n) {{ {body} require(size(d) + n > 0); }} }}");
            let error = compile(&source).expect_err(body).to_string();
            assert!(error.contains(expected), "{body}: {error}");
        }
        for body in [
            "require(size(digest(d, 2 + 3)) > 0);",
            "require(size(digest(d, n)) > 0);",
            "require(size(int2bytes(n, 500 + 20)) > 0);",
        ] {
            let source = format!("contract C() {{ function f(bytes d, int n) {{ {body} require(size(d) + n > 0); }} }}");
            compile(&source).unwrap_or_else(|error| panic!("{body}: {error}"));
        }
    }
}

#[test]
fn mod_exp_constant_operands_fit_the_vms_64_byte_limit() {
    for compile in [compile, common::compile_unoptimized] {
        for (hex, accepted) in [
            (format!("7f{}", "ff".repeat(63)), true),
            (format!("80{}", "00".repeat(63)), false),
            (format!("01{}", "00".repeat(64)), false),
        ] {
            let value = format!("int(0x{hex})");
            for (label, expression) in [
                ("base", format!("modExp({value}, 1, n)")),
                ("base", format!("modExp(-{value}, 1, n)")),
                ("exponent", format!("modExp(n, {value}, 3)")),
                ("modulus", format!("modExp(n, 2, {value})")),
            ] {
                let source = format!(
                    "contract C() {{ function f(int n) {{ require({expression} >= 0); }} }}"
                );
                let result = compile(&source);
                if accepted {
                    result.expect("64-byte modExp operand");
                } else {
                    let error = result.expect_err("65-byte modExp operand").to_string();
                    assert!(
                        error.contains(&format!(
                            "modExp {label} must fit in 64 Script-number bytes"
                        )),
                        "{error}"
                    );
                }
            }
        }
    }
}

#[test]
fn pairing_only_accepts_the_bn254_curve() {
    for compile in [compile, common::compile_unoptimized] {
        for curve in ["0", "1", "2", "1 + 1"] {
            let source = format!("contract C() {{ function f(ECPoint[1] p, G2Point[1] q) {{ require(ecPairing(p, q, {curve})); }} }}");
            if matches!(curve, "0" | "1") {
                let error = compile(&source).expect_err(curve).to_string();
                assert!(
                    error.contains(&format!("ecPairing curveId must be 2, got {curve}")),
                    "{error}"
                );
            } else {
                compile(&source).unwrap_or_else(|error| panic!("{curve}: {error}"));
            }
        }
        for curve in [0, 1, 2] {
            let source = format!("contract C() {{ function f(ECPoint p, ECPoint q, int k) {{ ECPoint sum = ecAdd(p, q, {curve}); ECPoint product = ecMul(p, k, {curve}); require(sum.x == product.x); }} }}");
            compile(&source).unwrap_or_else(|error| panic!("{curve}: {error}"));
        }
    }
}

fn signatures(keys: usize, body: &str) -> String {
    format!(
        "contract C(pubkey[{keys}] keys) {{ function f(signature[{keys}] sigs, int n) {{ {body} }} }}"
    )
}

const EACH_KEY: &str = "for (i, key) in keys { require(checkSig(sigs[i], key)); }";

#[test]
fn opcode_counts_do_not_enforce_emulator_compute_limits() {
    let count = |source: &str, opcode: &str| {
        let output = compile(source).unwrap();
        output.functions[0]
            .arkade
            .as_ref()
            .unwrap()
            .costs
            .iter()
            .filter(|cost| cost.name == opcode)
            .map(|cost| cost.used)
            .sum::<usize>()
    };
    let checks = |source: &str| count(source, "OP_CHECKSIGVERIFY") + count(source, "OP_CHECKSIG");
    for keys in [50, 51] {
        assert_eq!(
            checks(&signatures(keys, &format!("require(n > 0); {EACH_KEY}"))),
            keys
        );
    }
    // The first key uses OP_CHECKSIG; the rest use OP_CHECKSIGADD.
    for keys in [51, 52] {
        assert_eq!(
            count(
                &signatures(keys, "require(n > 0); require(checkMultisig(keys, sigs));"),
                "OP_CHECKSIGADD"
            ),
            keys - 1
        );
    }
    let branches = format!("if (n > 0) {{ {EACH_KEY} }} else {{ {EACH_KEY} }}");
    assert_eq!(checks(&signatures(30, &branches)), 30);
    // Pairs each key with a different signature, so no check repeats one of `EACH_KEY`.
    let reversed = "for (i, key) in keys { require(checkSig(sigs[29 - i], key)); }";
    assert_eq!(
        checks(&signatures(
            30,
            &format!("require(n > 0); {EACH_KEY} {reversed}")
        )),
        60
    );
}

#[test]
fn pushes_above_the_vm_element_size_do_not_compile() {
    let source = |bytes: usize| {
        format!(
            "contract C(bytes32 h) {{ function f() {{ require(sha256(0x{}) == h); }} }}",
            "ab".repeat(bytes)
        )
    };
    compile(&source(520)).unwrap();
    let error = compile_error(&source(521));
    assert!(
        error.contains("pushes a value above the VM element limit of 520"),
        "{error}"
    );
}

#[test]
fn numeric_pushes_respect_the_element_limit_and_sign_byte() {
    for compile in [compile, common::compile_unoptimized] {
        for (hex, accepted) in [
            (format!("7f{}", "ff".repeat(519)), true),
            (format!("80{}", "00".repeat(519)), false),
            (format!("01{}", "00".repeat(520)), false),
        ] {
            for sign in ["", "-"] {
                let source = format!(
                    "contract C() {{ function f(int n) {{ require(n == {sign}int(0x{hex})); }} }}"
                );
                let result = compile(&source);
                if accepted {
                    result.expect("520-byte numeric push");
                } else {
                    let error = result.expect_err("521-byte numeric push").to_string();
                    assert!(
                        error.contains("above the VM element limit of 520"),
                        "{error}"
                    );
                }
            }
        }
        let source = format!(
            "contract C() {{ function f(int n) {{ require(n == {}); }} }}",
            "9".repeat(10_000)
        );
        let error = compile(&source)
            .expect_err("oversized decimal literal")
            .to_string();
        assert!(
            error.contains("above the VM element limit of 520"),
            "{error}"
        );
    }
}

#[test]
fn signature_checks_that_may_be_false_warn() {
    let warnings = |body: &str| {
        let source = format!(
            "contract C(pubkey a, pubkey b) {{ function f(signature x, signature y, int n) {{ require(n > 0); {body} }} }}"
        );
        compile(&source)
            .unwrap_or_else(|error| panic!("{body}: {error}"))
            .warnings
            .iter()
            .filter(|warning| warning.contains("invalid non-empty signature"))
            .count()
    };
    for (body, expected) in [
        ("require(checkSig(x, a)); require(checkSig(y, b));", 0),
        ("require(checkSig(x, a) && checkSig(y, b));", 0),
        (
            "bool ok = checkSig(x, a); require(ok && checkSig(y, b));",
            0,
        ),
        ("require(checkSig(x, a) || checkSig(y, b));", 2),
        (
            "if (checkSig(x, a)) { require(n > 1); } require(checkSig(y, b));",
            1,
        ),
        ("require(!checkSig(x, a) && checkSig(y, b));", 1),
        ("require(checkSig(x, a) == checkSig(y, b));", 2),
    ] {
        assert_eq!(warnings(body), expected, "{body}");
    }
}

#[test]
fn multisig_thresholds_are_checked_in_both_modes_where_folding_removes_the_call() {
    for compile in [compile, common::compile_unoptimized] {
        for body in [
            "if (false) { require(checkMultisig(k, s, 5)); }",
            "require(false && checkMultisig(k, s, 1 + 4));",
            "require(x == 1 || checkMultisig(k, s, 0));",
            "for (i, key) in k { require(i == 0 || checkMultisig(k, s, i + 4)); }",
        ] {
            let source = format!("contract C() {{ function f(pubkey[2] k, signature[2] s, int x) {{ require(x == 1); {body} }} }}");
            let error = compile(&source).expect_err(body).to_string();
            assert!(
                error.contains(
                    "checkMultisig threshold must be between 1 and the number of public keys"
                ),
                "{body}: {error}"
            );
        }
        for body in [
            "if (false) { require(checkMultisig(k, s, 1 + 1)); }",
            "for (i, key) in k { if (i == 5) { require(checkMultisig(k, s, i)); } }",
        ] {
            let source = format!("contract C() {{ function f(pubkey[2] k, signature[2] s, int x) {{ require(x == 1); {body} }} }}");
            compile(&source).expect(body);
        }
    }
}

#[test]
fn helpers_that_inline_to_more_than_the_expansion_limit_do_not_compile() {
    let helpers = |depth: usize| {
        let mut source = String::from("private function h0(int x) int { return x * 3; }\n");
        for i in 1..=depth {
            source += &format!(
                "private function h{i}(int x) int {{ return h{j}(x) + h{j}(x + 1); }}\n",
                j = i - 1
            );
        }
        format!("contract C(int k) {{ {source} function spend(int a) {{ require(h{depth}(a) == k); }} }}")
    };
    compile(&helpers(8)).expect("8 levels");
    // Rejected before inlining, which would not finish.
    for depth in [14, 60] {
        let error = compile_error(&helpers(depth));
        assert!(
            error.contains("expressions once inlined and unrolled, above the limit of 100000"),
            "{error}"
        );
    }
}

#[test]
fn source_nested_past_the_limit_is_rejected_before_its_ast_is_built() {
    let source =
        |body: String| format!("contract C(int k) {{ function spend(int a) {{ {body} }} }}");
    let brackets = |depth: usize| {
        let ifs = "if (a > 0) {".repeat(depth) + "s = 1;" + &"}".repeat(depth);
        let elses = vec!["if (a == 0) { s = 1; }"; depth].join(" else ");
        [
            format!("require({}a{} == k);", "(".repeat(depth), ")".repeat(depth)),
            format!(
                "require({}a{} == k);",
                "abs(".repeat(depth),
                ")".repeat(depth)
            ),
            format!("int s = 0; {ifs} require(s == k);"),
            format!("int s = 0; {elses} require(s == k);"),
        ]
    };
    let chains = |length: usize| {
        [
            format!("require({}a == k);", "-".repeat(length)),
            format!("require({} == k);", vec!["a"; length + 1].join(" + ")),
        ]
    };
    // The limit keeps a release build within a thread's default 2 MiB; debug frames are larger.
    let stack = if cfg!(debug_assertions) { 16 } else { 2 } << 20;
    let run = move || {
        for body in brackets(190).into_iter().chain(chains(1000)) {
            compile(&source(body)).expect("within the limit");
        }
        for body in brackets(205).into_iter().chain(chains(1300)) {
            let error = compile_error(&source(body));
            assert!(error.contains("nested too deeply"), "{error}");
        }
        // Pest may give up on these first, but they must fail rather than overflow the stack.
        for body in brackets(100_000).into_iter().chain(chains(100_000)) {
            compile_error(&source(body));
        }
    };
    let thread = thread::Builder::new().stack_size(stack).spawn(run);
    thread.expect("a thread").join().expect("no panic");
}

#[test]
fn a_witness_past_the_vm_stack_limit_does_not_compile() {
    let source = |ty: &str| {
        format!(
            "struct P {{ int a; bytes b; }}
            contract C(int k) {{ function spend({ty} xs, int i) {{ require(xs[i] != xs[0]); }} }}"
        )
    };
    compile(&source("int[990]")).expect("990 items and the index fit");
    for (ty, items) in [("int[1000]", 1001), ("P[600]", 1201)] {
        let error = compile_error(&source(ty));
        let expected = format!("witness of {items} items, above the VM limit of 1000");
        assert!(error.contains(&expected), "{error}");
    }
}

#[test]
fn a_constructor_parameter_past_the_vm_stack_limit_does_not_compile() {
    let source = "struct A { int[100] a; } struct B { A[100] b; }
        contract C(B big, pubkey owner) { function spend(signature s) { require(checkSig(s, owner)); } }";
    let error = compile_error(source);
    assert!(
        error.contains("'big' holds 10000 stack items, above the VM limit of 1000"),
        "{error}"
    );
}

#[test]
fn a_constructor_value_is_not_pushed_at_each_read_to_fit_the_stack() {
    // 999 pushes of `owner` would fit the stack, but as 32-byte keys they pass the script size
    // limit, which counts a `pubkey` as its shortest push.
    let source = "contract C(pubkey owner) { function spend(pubkey[999] keys) {
        for (i, k) in keys { require(k != owner); } } }";
    let error = compile_error(source);
    assert!(
        error.contains("stack items, above the VM limit of 1000"),
        "{error}"
    );
}

#[test]
fn a_huge_declared_length_is_rejected_without_expanding_it() {
    let check = "require(checkSig(s, owner));";
    for (source, expected) in [
        (
            format!("contract C(pubkey owner) {{ function spend(signature s, int[10000000] xs) {{ {check} }} }}"),
            "witness of 10000001 items",
        ),
        (
            format!("contract C(pubkey owner) {{ function spend(signature s, pubkey[9223372036854775807] xs) {{ {check} }} }}"),
            "witness of 9223372036854775808 items",
        ),
        (
            format!("struct M {{ int a; int b; }} contract C(pubkey owner) {{ function spend(signature s, M[499999999] xs) {{ {check} }} }}"),
            "witness of 999999999 items",
        ),
        (
            format!("contract C(pubkey owner, int[2147483648] xs) {{ function spend(signature s) {{ {check} }} }}"),
            "'xs' holds 2147483648 stack items",
        ),
        (
            format!("contract C(pubkey owner) {{ function spend(signature s, int i) {{ int[10000000] xs; require(xs[i] == 0); {check} }} }}"),
            "once inlined and unrolled",
        ),
    ] {
        let error = compile_error(&source);
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn helper_calls_nested_past_the_limit_do_not_compile() {
    let chain = |depth: usize| {
        let mut helpers = String::from("private function h0(int x) int { return x + 1; }\n");
        for i in 1..depth {
            let callee = i - 1;
            helpers +=
                &format!("private function h{i}(int x) int {{ return h{callee}(x) + 1; }}\n");
        }
        let top = depth - 1;
        format!("contract C(pubkey owner) {{ {helpers} function spend(signature s, int a) {{ require(h{top}(a) > 0); require(checkSig(s, owner)); }} }}")
    };
    let stack = if cfg!(debug_assertions) { 16 } else { 2 } << 20;
    let run = move || {
        compile(&chain(256)).expect("256 nested helpers compile");
        for depth in [257, 5000] {
            let error = compile_error(&chain(depth));
            assert!(
                error.contains("nests helper calls past the limit of 256"),
                "{error}"
            );
        }
    };
    let thread = thread::Builder::new().stack_size(stack).spawn(run);
    thread.expect("a thread").join().expect("no panic");
}

/// A leaf of `n` keys, the operator's among them, each signed by its own witness signature.
fn multisig_leaf(n: usize) -> String {
    let params: Vec<String> = (1..n).map(|i| format!("pubkey k{i}")).collect();
    let inputs: Vec<String> = (0..n).map(|i| format!("signature s{i}")).collect();
    let keys: Vec<String> = (1..n).map(|i| format!("k{i}")).collect();
    format!(
        "contract C({}) {{ function t({}) tapscript {{ require(checkMultisig([operator, {}], [{}])); }} }}",
        params.join(", "),
        inputs.join(", "),
        keys.join(", "),
        (0..n).map(|i| format!("s{i}")).collect::<Vec<_>>().join(", "),
    )
}

#[test]
fn a_leaf_whose_stack_passes_the_vm_limit_does_not_compile() {
    // The witness and the key pushed above it are on the stack at once.
    assert!(
        compile(&multisig_leaf(999)).is_ok(),
        "a peak of 1000 items compiles"
    );
    let error = compile_error(&multisig_leaf(1000));
    assert!(error.contains("1001 stack items"), "{error}");
}

/// `S0` holds `leaf`; each of `S1..=S{depth}` wraps the one below once, or twice if `twice`.
fn struct_chain(leaf: &str, depth: usize, twice: bool) -> String {
    let mut structs = format!("struct S0 {{ {leaf} }}\n");
    for i in 1..=depth {
        let second = if twice {
            format!(" S{} b;", i - 1)
        } else {
            String::new()
        };
        structs += &format!("struct S{i} {{ S{} a;{second} }}\n", i - 1);
    }
    structs
}

/// `depth` helpers, each adding 1 a thousand times to the one below, called by `spend`.
fn deep_helpers(depth: usize) -> String {
    let ones = " + 1".repeat(1000);
    let mut helpers = format!("private function h0(int x) int {{ return x{ones}; }}\n");
    for i in 1..depth {
        helpers += &format!(
            "private function h{i}(int x) int {{ return h{}(x){ones}; }}\n",
            i - 1
        );
    }
    let top = depth - 1;
    format!("contract C(pubkey owner) {{ {helpers} function spend(signature s, int a) {{ require(h{top}(a) > 0); require(checkSig(s, owner)); }} }}")
}

#[test]
fn nesting_counts_the_helpers_a_function_inlines() {
    let stack = if cfg!(debug_assertions) { 16 } else { 2 } << 20;
    let run = move || {
        assert!(
            compile(&deep_helpers(1)).is_ok(),
            "one deep helper compiles"
        );
        for depth in [2, 20] {
            let error = compile_error(&deep_helpers(depth));
            assert!(error.contains("once its helpers are inlined"), "{error}");
            assert!(error.contains("past 200 brackets and blocks"), "{error}");
        }
    };
    let thread = thread::Builder::new().stack_size(stack).spawn(run);
    thread.expect("a thread").join().expect("no panic");
}

#[test]
fn an_index_computed_from_unrolled_counters_counts_one_element() {
    let source = "contract C(pubkey owner, int[500] ks) { function spend(signature s, int a) {
        for (j) in 0..10 { for (i) in 0..50 { require(ks[j * 50 + i] != a); } }
        require(checkSig(s, owner)); } }";
    compile(source).expect("one element per access");
}

// Wall-clock bounds: CI runs these alone, since a busy runner slows parallel tests.
mod timed {
    use super::*;

    #[test]
    fn nested_conditional_writes_in_a_loop_validate_without_doubling() {
        let source = "contract Flags() { function spend(int x, bool[30] cs, bool[30] ds) {
            bool ok = x > 0;
            for (i, c) in cs { if (c) { if (ds[i]) { ok = false; } } }
            require(!ok);
        } }";
        let started = Instant::now();
        compile(source).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_struct_doubling_at_each_level_is_rejected_without_expanding_it() {
        let mut source = String::from("struct S0 { int a; }\n");
        for level in 1..40 {
            let inner = level - 1;
            source += &format!("struct S{level} {{ S{inner} a; S{inner} b; }}\n");
        }
        source += "contract C(pubkey owner) { function spend(S39 x, signature s) { require(checkSig(s, owner)); } }";
        let started = Instant::now();
        let error = compile_error(&source);
        assert!(error.contains("witness of 549755813889 items"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_thousand_sequential_ifs_compile_in_bounded_time() {
        let ifs: String = (0..1000)
            .map(|i| format!("if (x == {i}) {{ y = y + {i}; }} else {{ y = y - 1; }} "))
            .collect();
        let source = format!(
            "contract C(pubkey owner) {{ function f(int x, signature s) {{ int y = 0; {ifs}require(y > 0); require(checkSig(s, owner)); }} }}"
        );
        let started = Instant::now();
        let error = compile_error(&source);
        assert!(error.contains("assembles to at least"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_type_nested_past_64_levels_is_counted_whole() {
        let deep = struct_chain("int[2000] x;", 70, false);
        let parameter = format!(
            "{deep}contract C(S70 x, pubkey owner) {{ function spend(signature s) {{ require(checkSig(s, owner)); }} }}"
        );
        let error = compile_error(&parameter);
        assert!(error.contains("'x' holds 2000 stack items"), "{error}");
        let witness = format!(
            "{deep}contract C(pubkey owner) {{ function spend(S70 x, signature s) {{ require(checkSig(s, owner)); }} }}"
        );
        let error = compile_error(&witness);
        assert!(error.contains("witness of 2001 items"), "{error}");
        // Doubling 40 times below a deep wrapper is measured, not expanded.
        let mut wide = struct_chain("int a;", 40, true);
        wide += "struct T0 { S40 a; }\n";
        for i in 1..=60 {
            wide += &format!("struct T{i} {{ T{} a; }}\n", i - 1);
        }
        let started = Instant::now();
        let error = compile_error(&format!(
            "{wide}contract C(T60 big, pubkey owner) {{ function spend(signature s) {{ require(checkSig(s, owner)); }} }}"
        ));
        assert!(error.contains("above the VM limit"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_array_indexed_past_the_vm_stack_limit_fails_before_scheduling() {
        let elements = vec!["7"; 20000].join(", ");
        let source = format!(
            "contract C() {{ function spend(int a, int i) {{ int[20000] ks = [{elements}]; require(ks[i] == a); }} }}"
        );
        let started = Instant::now();
        let error = compile_error(&source);
        assert!(error.contains("can hold 20001 stack items"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn indexing_by_value_counts_the_whole_array_toward_the_expansion_limit() {
        let zeros = vec!["0"; 990].join(", ");
        let source = |index: &str| {
            format!("contract C(pubkey owner) {{ function spend(signature s, int a, int b) {{ int[990] v = [{zeros}]; for (j) in 0..10 {{ for (i) in 0..990 {{ v[{index}] = a + i; }} }} require(v[b] > 0); require(checkSig(s, owner)); }} }}")
        };
        let started = Instant::now();
        let error = compile_error(&source("b"));
        assert!(error.contains("once inlined and unrolled"), "{error}");
        let error = compile_error(&source("i"));
        assert!(!error.contains("once inlined and unrolled"), "{error}");
        // Without optimizing too, the counter indexes as the expansion limit counted it.
        let files = BTreeMap::from([("main.ark".to_string(), source("i"))]);
        let unoptimized = common::options(false);
        assert!(
            arkade_compiler::compile_sources_with_options("main.ark", &files, unoptimized).is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn many_functions_beside_many_constants_check_in_bounded_time() {
        let constants: String = (0..6000)
            .map(|i| format!("const int K{i} = {i};\n"))
            .collect();
        let functions: String = (0..6000)
            .map(|i| format!("function f{i}(int a) {{ require(a > K{i}); }}\n"))
            .collect();
        let source = format!("contract C() {{\n{constants}{functions}}}");
        let started = Instant::now();
        let files = BTreeMap::from([("main.ark".to_string(), source)]);
        let diagnostics = arkade_compiler::check("main.ark", &files);
        assert!(diagnostics.iter().all(|d| d.severity == Severity::Warning));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
