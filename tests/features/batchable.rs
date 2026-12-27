//! `batchable` functions, and the check that rejects a proof in every other Arkade Script.

use crate::common::{arkade_asm, compile_unoptimized, group, options, project, PROOF_GUARD};
use arkade_compiler::{compile, compile_sources_with_options};

/// The error of compiling `sources`, whose first file is the entry.
fn error(sources: &[(&str, &str)]) -> String {
    match project(sources[0].0, sources) {
        Ok(_) => panic!("{} compiles", sources[0].1),
        Err(error) => error.to_string(),
    }
}

const BASE: &str = "abstract contract Base(pubkey k) {
  virtual function parent(signature s) { require(checkSig(s, k)); }
  function inherited(signature s) { require(checkSig(s, k)); }
}";
const LIBRARY: &str = "library Checks { function positive(int n) { require(n > 0); } }";

#[test]
fn a_spend_group_rejects_a_proof_once_unless_it_is_batchable() {
    let main = |marker: &str| {
        format!(
            "import \"base.ark\"; import \"checks.ark\";
contract Main(pubkey owner) is Base(owner) {{
  private function helper(int n) {{ Checks.positive(n); Checks.positive(n + 1); }}
  {marker} function calls(signature s, int n) {{ helper(n); helper(n + 2); tweaked(s); }}
  override function parent(signature s) {{ super.parent(s); require(tx.numInputs == 1); }}
  {marker} private function tweaked(signature s) {{ require(checkSig(s, owner)); }}
  function leaf(signature o) tapscript {{ require(checkSig(o, tweak(operator, tweaked))); }}
}}"
        )
    };
    let compiled = |marker: &str, optimize: bool| {
        let sources = [
            ("main.ark".to_string(), main(marker)),
            ("base.ark".to_string(), BASE.to_string()),
            ("checks.ark".to_string(), LIBRARY.to_string()),
        ];
        compile_sources_with_options("main.ark", &sources.into(), options(optimize)).unwrap()
    };
    for optimize in [true, false] {
        let (unmarked, marked) = (compiled("", optimize), compiled("batchable", optimize));
        for name in ["calls", "parent", "tweaked", "inherited"] {
            let asm = arkade_asm(&unmarked, name);
            assert_eq!(asm.matches(PROOF_GUARD).count(), 1, "{name}: {asm}");
            assert_eq!(asm.matches("OP_INSPECTINTENTMESSAGE").count(), 1, "{asm}");
            if !optimize {
                assert!(asm.starts_with(PROOF_GUARD), "{name}: {asm}");
            }
        }
        for name in ["calls", "tweaked"] {
            let asm = arkade_asm(&marked, name);
            assert!(!asm.contains("OP_INSPECTINTENTMESSAGE"), "{name}: {asm}");
            if !optimize {
                let guarded = format!("{PROOF_GUARD} {asm}");
                assert_eq!(arkade_asm(&unmarked, name), guarded);
            }
            // The marker changes the script only.
            let (unmarked, marked) = (group(&unmarked, name), group(&marked, name));
            assert_eq!(
                serde_json::to_value(&unmarked.leaves).unwrap(),
                serde_json::to_value(&marked.leaves).unwrap()
            );
        }
    }
}

#[test]
fn a_hand_written_guard_compiles_to_the_automatic_one() {
    let source = |marker: &str, check: &str| {
        format!("contract C(pubkey k) {{ {marker} function f(signature s) {{ {check} require(checkSig(s, k)); }} }}")
    };
    let written = source("batchable", "require(!tx.proof.has(\"type\"));");
    for compile in [compile, compile_unoptimized] {
        assert_eq!(
            arkade_asm(&compile(&written).unwrap(), "f"),
            arkade_asm(&compile(&source("", "")).unwrap(), "f")
        );
    }
}

#[test]
fn a_function_that_reads_the_proof_must_be_batchable() {
    let library = "library Proofs {
  private function kind() bytes { return tx.proof.field(\"type\"); }
  function registers() { require(kind() == \"register\"); }
}";
    let base = "abstract contract Reads(pubkey k) {
  virtual private function proven() bool { return tx.proof.has(\"type\"); }
  virtual private function checked() bool { return true; }
  batchable virtual function f(signature s) { require(proven()); require(checkSig(s, k)); }
}";
    let plain = "abstract contract Plain(pubkey k) {
  virtual private function checked() bool { return true; }
  function g(signature s) { require(checked()); require(checkSig(s, k)); }
}";
    let sources = |main: &str| {
        let main = format!("import \"proofs.ark\"; import \"reads.ark\"; import \"plain.ark\";\ncontract Main(pubkey k) {main}");
        [
            ("main.ark".to_string(), main),
            ("proofs.ark".to_string(), library.to_string()),
            ("reads.ark".to_string(), base.to_string()),
            ("plain.ark".to_string(), plain.to_string()),
        ]
    };
    for (function, body) in [
        ("f", "{ @ function f() { require(tx.proof.field(\"type\") == \"register\"); } }"),
        ("f", "{ @ function f() { require(!tx.proof.has(\"type\")); } }"),
        ("f", "{ @ function f() { requireRenewal(); } }"),
        ("f", "{ @ function f(bool b) { if (b) { for (2) { requireRenewal(); } } else { require(!b); } } }"),
        ("f", "{ @ function f() { outer(); } private function outer() { inner(); } private function inner() { requireRenewal(); } }"),
        ("f", "{ @ function f() { Proofs.registers(); } }"),
        // The private function a tapscript tweaks a key to has a script of its own.
        ("f", "{ @ private function f() { requireRenewal(); } function leaf(signature o) tapscript { require(checkSig(o, tweak(operator, f))); } }"),
    ] {
        let unmarked = sources(&body.replace('@', ""));
        let unmarked = arkade_compiler::compile_sources("main.ark", &unmarked.into());
        let error = unmarked.map(|_| ()).expect_err(body).to_string();
        let message = format!("function '{function}' reads `tx.proof`");
        assert!(error.contains(&message), "{body}: {error}");
        assert!(error.contains("mark it `batchable`, or remove the read, since an unmarked function already rejects every proof"), "{error}");
        assert_eq!(error.matches("mark it").count(), 1, "{error}");
        let marked = sources(&body.replace('@', "batchable"));
        arkade_compiler::compile_sources("main.ark", &marked.into())
            .unwrap_or_else(|error| panic!("{body}: {error}"));
    }
    // A `super` call runs the body it names, and an inherited body the helpers its contract keeps.
    for (file, body) in [
        ("main.ark", "is Reads(k) { batchable override function f(signature s) { super.f(s); } function other() { require(proven()); } }"),
        ("plain.ark", "is Plain(k) { override private function checked() bool { return tx.proof.has(\"type\"); } }"),
        ("main.ark", "is Reads(k) { function h() { require(checked()); } override private function checked() bool { return !super.checked() && tx.proof.has(\"type\"); } }"),
        ("main.ark", "is Reads(k) { function h() { require(proven()); } override private function proven() bool { return super.proven(); } }"),
    ] {
        let error = arkade_compiler::compile_sources("main.ark", &sources(body).into())
            .map(|_| ())
            .expect_err(body)
            .to_string();
        assert!(error.starts_with(file) && error.contains("reads `tx.proof`"), "{body}: {error}");
    }
    for body in [
        "is Reads(k) {}",
        // The override leaves nothing that reads the proof.
        "is Reads(k) { override private function proven() bool { return true; } function h() { require(proven()); } }",
        // A private function without a script of its own reads it for whoever calls it.
        "{ private function unused() { requireRenewal(); } function f(signature s) { require(checkSig(s, k)); } }",
    ] {
        arkade_compiler::compile_sources("main.ark", &sources(body).into())
            .unwrap_or_else(|error| panic!("{body}: {error}"));
    }
}

#[test]
fn an_override_keeps_the_marker_of_what_it_overrides() {
    let base = |marker: &str, body: &str| {
        format!("abstract contract Base(pubkey k) {{ {marker} virtual function f(signature s){body} function g(signature s) {{ require(checkSig(s, k)); }} }}")
    };
    let main = |marker: &str| {
        format!("import \"base.ark\";\ncontract Main(pubkey o) is Base(o) {{ {marker} override function f(signature s) {{ require(checkSig(s, o)); }} }}")
    };
    for body in [";", " { require(checkSig(s, k)); }"] {
        for (declared, own) in [("batchable", ""), ("", "batchable")] {
            let (base, main) = (base(declared, body), main(own));
            let error = error(&[("main.ark", &main), ("base.ark", &base)]);
            let signature = |marker: &str| format!("{marker} (signature)").trim().to_string();
            let expected = format!(
                "function 'f' takes {} in 'Main' but {} in 'Base'",
                signature(own),
                signature(declared)
            );
            assert!(error.contains(&expected), "{error}");
        }
        for marker in ["batchable", ""] {
            let (base, main) = (base(marker, body), main(marker));
            project("main.ark", &[("main.ark", &main), ("base.ark", &base)]).unwrap();
        }
    }
    // So do the bases that `override(A, B)` names.
    let base = |name: &str, marker: &str| {
        format!("abstract contract {name}() {{ {marker} virtual function f(signature s); }}")
    };
    let main = "import \"a.ark\"; import \"b.ark\";\ncontract Main(pubkey o) is A, B { batchable override(A, B) function f(signature s) { require(checkSig(s, o)); } }";
    let sources = |marker: &str| [base("A", "batchable"), base("B", marker)];
    let [a, b] = sources("");
    let mismatch = error(&[("main.ark", main), ("a.ark", &a), ("b.ark", &b)]);
    assert!(
        mismatch.contains("takes (signature) in 'B' but batchable (signature) in 'A'"),
        "{mismatch}"
    );
    let [a, b] = sources("batchable");
    project(
        "main.ark",
        &[("main.ark", main), ("a.ark", &a), ("b.ark", &b)],
    )
    .unwrap();
}

#[test]
fn batchable_is_rejected_where_it_has_no_effect() {
    let used = "function f(signature s) { h(s); }";
    for source in [
        format!("contract C(pubkey k) {{ batchable private function h(signature s) {{ require(checkSig(s, k)); }} {used} }}"),
        "contract C() { batchable static function h(int n) { require(n > 0); } function f(int n) { h(n); } }".to_string(),
        "library L { batchable function h(int n) { require(n > 0); } }".to_string(),
        "library L { batchable private function h(int n) { require(n > 0); } function f(int n) { h(n); } }".to_string(),
        "abstract contract C() { batchable virtual static function h(int n) { require(n > 0); } function f(int n) { h(n); } }".to_string(),
        "abstract contract C() { batchable virtual private function h(int n) bool; function f(int n) { require(h(n)); } }".to_string(),
    ] {
        let files = [("main.ark".to_string(), source.clone())].into();
        let errors: Vec<_> = arkade_compiler::check("main.ark", &files)
            .into_iter()
            .filter(|d| d.severity == arkade_compiler::Severity::Error)
            .map(|d| d.message)
            .collect();
        assert_eq!(
            errors,
            ["`batchable` has no effect on 'h', which has no Arkade Script of its own; mark the function that calls it instead"],
            "{source}"
        );
    }
    // An extending contract or a base may tweak a key to these.
    let base = format!("abstract contract Base(pubkey k) {{ batchable virtual private function h(signature s) {{ require(checkSig(s, k)); }} {used} }}");
    let main = "import \"base.ark\";
contract Main(pubkey o) is Base(o) {
  batchable override private function h(signature s) { require(checkSig(s, o)); }
}";
    let plain = project("main.ark", &[("main.ark", main), ("base.ark", &base)]).unwrap();
    assert_eq!(plain.functions.len(), 1);
    let tweaking = main.replace("(o) {\n", "(o) {\n  function t(signature s) tapscript { require(checkSig(s, tweak(operator, h))); }\n");
    let tweaked = project("main.ark", &[("main.ark", &tweaking), ("base.ark", &base)]).unwrap();
    assert_eq!(arkade_asm(&tweaked, "h"), "<o> OP_CHECKSIG");
}

#[test]
fn the_proof_check_is_no_requirement_of_its_own() {
    for body in ["", "if (n > 0) { require(n < 9); }"] {
        for function in ["function f", "batchable function f"] {
            let error = compile(&format!(
                "contract C() {{ {function}(int n) {{ {body} }} }}"
            ))
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("function 'f' has a spending path with no require()"),
                "{error}"
            );
        }
    }
}
