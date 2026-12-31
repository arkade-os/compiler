use crate::common;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use std::time::Instant;

use crate::common::{arkade_asm_tokens, leaf_asm_tokens, project};
use arkade_compiler::diagnostics::position;
use arkade_compiler::{
    analyze_file_with_include_paths, compile, compile_file, compile_sources,
    compile_sources_with_options, CompileOptions, ContractJson,
};

#[test]
fn pragmas_preserve_scripts_and_sources_across_compilation_entry_points() {
    let contract = "contract C(pubkey owner, int delay) { function spend(signature sig) { require(checkSig(sig, owner)); } function exit(signature sig) tapscript { require(older(delay)); require(checkSig(sig, owner)); } }";
    let source = format!("pragma arkade ^0.3.0;\n{contract}");
    let standalone = compile(&source).unwrap();
    assert_eq!(
        standalone.source.as_ref().unwrap().files["main.ark"],
        source
    );

    let entry = format!("pragma arkade >=0.3.0 <0.4.0;\nimport \"helper.ark\";\n{contract}");
    let helper =
        "pragma arkade ^0.3.0 || ^1.0.0; import \"types.ark\"; library Helper { const int VALUE = 1; }";
    let types = "pragma arkade ~0.3.0; struct Policy { int maximum; }";
    let output = project(
        "main.ark",
        &[
            ("main.ark", &entry),
            ("helper.ark", helper),
            ("types.ark", types),
        ],
    )
    .unwrap();
    let expected = serde_json::to_value(compile(contract).unwrap().functions).unwrap();
    for compiled in [&standalone, &output] {
        assert_eq!(serde_json::to_value(&compiled.functions).unwrap(), expected);
    }
    let bundle = output.source.as_ref().unwrap();
    assert_eq!(bundle.files["main.ark"], entry);
    assert_eq!(bundle.files["helper.ark"], helper);
    assert_eq!(bundle.files["types.ark"], types);
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in &bundle.files {
        fs::write(dir.path().join(path), source).unwrap();
    }
    let mut rebuilt = compile_file(dir.path().join("main.ark")).unwrap();
    rebuilt.updated_at = output.updated_at.clone();
    assert_eq!(
        serde_json::to_value(rebuilt).unwrap(),
        serde_json::to_value(&output).unwrap()
    );
    let error = project(
        "main.ark",
        &[
            ("main.ark", &entry),
            ("helper.ark", "pragma arkade ^0.1; library Helper {}"),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("Parse error"), "{error}");
    assert!(error.contains("helper.ark"), "{error}");
}

#[test]
fn an_unsatisfied_pragma_fails_in_the_file_that_declares_it() {
    let pragma = "pragma arkade >=99.0.0 || <0.0.1;";
    let helper = format!("// helper\n{pragma}\nlibrary Helper {{}}");
    let files = BTreeMap::from([
        (
            "main.ark".to_string(),
            "pragma arkade >=0.0.0; import \"helper.ark\"; contract C() { function f() { require(true); } }".to_string(),
        ),
        ("helper.ark".to_string(), helper.clone()),
    ]);
    let message = format!(
        "pragma requires arkade >=99.0.0 || <0.0.1, but this compiler is version {}",
        env!("CARGO_PKG_VERSION")
    );
    let error = compile_sources("main.ark", &files).unwrap_err().to_string();
    assert_eq!(error, format!("helper.ark: line 2, column 1: {message}"));
    let diagnostics = arkade_compiler::check("main.ark", &files);
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let span = diagnostics[0].span.unwrap();
    assert_eq!(diagnostics[0].file, "helper.ark");
    assert_eq!(diagnostics[0].message, message);
    assert_eq!(&helper[span.start..span.end], pragma);
}

#[test]
fn an_unsatisfied_pragma_is_reported_before_unknown_syntax() {
    let main = "import \"future.ark\"; contract M() { function f() { require(true); } }";
    for (pragma, expected) in [
        (
            ">=99.0.0",
            "line 1, column 1: pragma requires arkade >=99.0.0",
        ),
        (">=0.0.0", "Parse error"),
    ] {
        let future = format!("pragma arkade {pragma};\ncontract C() {{ future syntax; }}");
        for (entry, files) in [
            ("future.ark", vec![("future.ark", future.as_str())]),
            (
                "main.ark",
                vec![("main.ark", main), ("future.ark", &future)],
            ),
        ] {
            let error = project(entry, &files).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("future.ark: {expected}")),
                "{error}"
            );
        }
    }
}

#[test]
fn library_calls_compile_alike_however_spelled() {
    // A library function may share a member's name, such as `length`.
    let library = "library Lib { function length(int x) int { return x + 1; } function check(int x) { require(x > 0); } }";
    let compiled = |body: &str| {
        let entry = format!("import \"lib.ark\";\ncontract C(pubkey owner) {{ function spend(signature sig, int i) {{ {body} require(checkSig(sig, owner)); }} }}");
        let output = project("main.ark", &[("main.ark", &entry), ("lib.ark", library)]).unwrap();
        serde_json::to_value(output.functions).unwrap()
    };
    assert_eq!(
        compiled("Lib . check(i); require(Lib /* l */ . length (i) == 2);"),
        compiled("Lib.check(i); require(Lib.length(i) == 2);")
    );
}

#[test]
fn libraries_inline_private_helpers_and_preserve_artifacts() {
    let source = r#"import "fees.ark";
contract Vault(Policy policy, int amount, pubkey owner) {
    function spend(int value) {
        Fees.check(value);
        require(Fees.calculate(value) <= policy.maximum);
    }
    function exit(signature sig) tapscript {
        require(older(blocks(Fees.DELAY)));
        require(checkSig(sig, owner));
    }
}"#;
    let library = r#"// Shared fee policy.
struct Policy { int maximum; }
library Fees {
    const int DELAY = 144;
    const int SIZE = 2;
    function calculate(int amount) int { return Fees.twice(amount); }
    private function twice(int amount) int { return amount * 2; }
    function check(int amount) {
        int[SIZE] bounds = [0, amount];
        require(tx.outputs[0].value >= bounds[1]);
    }
}"#;
    let output = project("vault.ark", &[("vault.ark", source), ("fees.ark", library)])
        .expect("library compiles");
    let equivalent = library
        .replace("library Fees {", "contract Fees() {")
        .replace("\n    private function ", "\n    static function ")
        .replace("\n    function ", "\n    static function ");
    let flat = project(
        "vault.ark",
        &[("vault.ark", source), ("fees.ark", &equivalent)],
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&output.functions).unwrap(),
        serde_json::to_value(&flat.functions).unwrap()
    );
    assert_eq!(output.functions.len(), 2);
    assert_eq!(output.structs.len(), 1);
    assert_eq!(
        common::feature_warnings(&output),
        ["warning[unused-parameter]: line 2, column 35: constructor parameter 'amount' is never used (vault.ark)"]
    );
    let asm = arkade_asm_tokens(&output, "spend");
    assert!(asm.contains(&"OP_INSPECTOUTPUTVALUE".to_string()));
    assert!(!asm.contains(&"<amount>".to_string()));
    assert!(
        leaf_asm_tokens(&output, "exit", "exit").contains(&"OP_CHECKSEQUENCEVERIFY".to_string())
    );
    let bundle = output.source.as_ref().unwrap();
    assert_eq!(bundle.files["fees.ark"], library);
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in &bundle.files {
        fs::write(dir.path().join(path), source).unwrap();
    }
    for mut rebuilt in [
        compile_sources(&bundle.entry, &bundle.files).unwrap(),
        compile_file(dir.path().join(&bundle.entry)).unwrap(),
    ] {
        rebuilt.updated_at = output.updated_at.clone();
        assert_eq!(
            serde_json::to_value(rebuilt).unwrap(),
            serde_json::to_value(&output).unwrap()
        );
    }
}

#[test]
fn libraries_keep_private_and_transitive_defining_scope() {
    let libraries = [
        (
            "a.ark",
            r#"import "b.ark";
library A {
    const int VALUE = B.VALUE + 1;
    function value(int x) int { return hidden(x); }
    private function hidden(int x) int { return B.value(x) + VALUE; }
}"#,
        ),
        (
            "b.ark",
            r#"library B {
    const int VALUE = 7;
    function value(int x) int { return B.hidden(x); }
    private function hidden(int x) int { return x + VALUE; }
}"#,
        ),
    ];
    let source = r#"import "a.ark"; import "b.ark";
contract Main() {
    const int VALUE = 999;
    function spend(int value) { require(A.value(value) == B.value(value) + 8); }
}"#;
    let output = project(
        "main.ark",
        &[[("main.ark", source)].as_slice(), &libraries].concat(),
    )
    .unwrap();
    assert!(
        common::feature_warnings(&output).is_empty(),
        "{:?}",
        output.warnings
    );
    assert_eq!(output.source.unwrap().files.len(), 3);
    for (imports, call, expected) in [
        (
            r#"import "a.ark";"#,
            "A.hidden(1)",
            "library function 'A.hidden' is private",
        ),
        (r#"import "a.ark";"#, "B.value(1)", "unknown contract 'B'"),
        (
            r#"import "a.ark";"#,
            "A.nope(1)",
            "unknown function 'A.nope'",
        ),
        (
            r#"import "a.ark"; import "b.ark";"#,
            "B.hidden(1)",
            "library function 'B.hidden' is private",
        ),
    ] {
        let source =
            format!("{imports} contract Main() {{ function spend() {{ require({call} > 0); }} }}");
        let error = project(
            "main.ark",
            &[[("main.ark", source.as_str())].as_slice(), &libraries].concat(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn libraries_reject_invalid_declarations_and_helpers() {
    for (library, expected) in [
        ("library Helper() {}", "Parse error"),
        ("library Helper {} contract Other() {}", "Parse error"),
        ("library Helper { function exit() tapscript {} }", "libraries cannot declare tapscript"),
        ("library Helper { static function value() int { return 1; } }", "helper.ark: line 1, column 18: `static` marks a contract's stateless helper; library functions need no modifier"),
        ("library Helper { function value() int { return secret; } }", "binding 'secret' is undefined"),
        ("library Helper { function value(int x) int { if (x > 0) { return x; } } }", "must return a value on every path"),
        ("library Helper { function sha256(int x) int { return x; } }", "reserved"),
        ("library Helper { function check() { require(tx.outputs[0].script == new Helper()); } }", "library 'Helper' cannot be instantiated"),
    ] {
        let error = project("main.ark", &[
            ("main.ark", r#"import "helper.ark"; contract Main(int secret) { function spend() { require(true); } }"#),
            ("helper.ark", library),
        ]).unwrap_err().to_string();
        assert!(error.contains(expected), "{library}: {error}");
    }
    let error = compile("library Helper { function value() int { return 1; } }")
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("entry file must declare a contract"),
        "{error}"
    );
}

#[test]
fn imports_inline_helpers_fold_constants_and_preserve_sources() {
    let source = r#"// Original source and comments are embedded.
import "../shared/types.ark";
import "../shared/fees.ark";
contract Vault(Policy policy, int amount, pubkey owner) {
    function spend(int value) {
        require(Fees.calculate(value) <= policy.maximum);
        require(value >= Fees.MINIMUM);
        require(value != amount);
    }
    function exit(signature sig) tapscript { require(older(blocks(Fees.DELAY))); require(checkSig(sig, owner)); }
}"#;
    let types = "struct Policy { int maximum; } // end of file comment";
    let fees = r#"contract Fees() {
        const int MINIMUM = 10;
        const int DELAY = 144;
        static function twice(int amount) int { return amount * 2; }
        static function calculate(int amount) int { return twice(amount) + MINIMUM; }
    }"#;
    let output = project(
        "contracts/vault.ark",
        &[
            ("contracts/vault.ark", source),
            ("shared/types.ark", types),
            ("shared/fees.ark", fees),
            ("unused.ark", "invalid unused source"),
        ],
    )
    .expect("imports compile");
    let flat = compile(
        r#"struct Policy { int maximum; }
contract Vault(Policy policy, int amount, pubkey owner) {
    function spend(int value) {
        require(calculate(value) <= policy.maximum);
        require(value >= 10);
        require(value != amount);
    }
    static function twice(int n) int { return n * 2; }
    static function calculate(int n) int { return twice(n) + 10; }
    function exit(signature sig) tapscript { require(older(blocks(144))); require(checkSig(sig, owner)); }
}"#,
    )
    .unwrap();
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&flat, "spend")
    );
    assert_eq!(
        leaf_asm_tokens(&output, "exit", "exit"),
        leaf_asm_tokens(&flat, "exit", "exit")
    );
    assert_eq!(output.functions.len(), 2);
    assert_eq!(output.structs.len(), 1);
    assert!(
        common::feature_warnings(&output).is_empty(),
        "{:?}",
        output.warnings
    );
    let bundle = output.source.as_ref().unwrap();
    assert_eq!(bundle.entry, "contracts/vault.ark");
    assert_eq!(bundle.files.len(), 3);
    assert_eq!(bundle.files["contracts/vault.ark"], source);
    assert_eq!(bundle.files["shared/types.ark"], types);
    let restored: ContractJson =
        serde_json::from_str(&serde_json::to_string(&output).unwrap()).unwrap();
    let bundle = restored.source.unwrap();
    let mut rebuilt = compile_sources(&bundle.entry, &bundle.files).unwrap();
    rebuilt.updated_at = output.updated_at.clone();
    assert_eq!(
        serde_json::to_value(rebuilt).unwrap(),
        serde_json::to_value(output).unwrap()
    );
}

#[test]
fn transitive_imports_keep_defining_scope_and_deduplicate_diamonds() {
    let output = project("main.ark", &[
        ("main.ark", r#"import "a.ark"; import "b.ark";
contract Main() { const int VALUE = 999; function spend() { require(A.value() == B.VALUE); } }"#),
        ("a.ark", r#"import "./b.ark"; contract A() { static function value() int { return B.VALUE; } }"#),
        ("b.ark", "contract B() { const int VALUE = 7; }"),
    ]).unwrap();
    assert_eq!(output.source.unwrap().files.len(), 3);
    let error = project("main.ark", &[
        ("main.ark", r#"import "a.ark"; contract Main() { function spend() { require(B.value() == 7); } }"#),
        ("a.ark", r#"import "b.ark"; contract A() {}"#),
        ("b.ark", "contract B() { static function value() int { return 7; } }"),
    ]).unwrap_err().to_string();
    assert!(error.contains("unknown contract 'B'"), "{error}");
}

#[test]
fn imported_struct_dependencies_are_available_for_layout_but_not_declaration() {
    for (ty, succeeds) in [("Policy", true), ("Hidden", false)] {
        let source = format!(
            r#"import "policy.ark"; contract Main({ty} policy) {{ function spend() {{ require(true); }} }}"#
        );
        let result = project(
            "main.ark",
            &[
                ("main.ark", &source),
                (
                    "policy.ark",
                    r#"import "hidden.ark"; struct Policy { Hidden value; }"#,
                ),
                ("hidden.ark", "struct Hidden { int number; }"),
            ],
        );
        assert_eq!(result.is_ok(), succeeds, "{result:?}");
    }
}

const SELECTABLE: &str = r#"import "inner.ark";
struct Policy { Inner inner; int maximum; }
struct Other { int x; }
library Fees {
    const int MIN = 10;
    function calculate(int amount) int { return amount / 100; }
}"#;

fn selecting(imports: &str, body: &str) -> BTreeMap<String, String> {
    [
        ("main.ark", format!("{imports}\n{body}")),
        ("lib.ark", SELECTABLE.to_string()),
        ("inner.ark", "struct Inner { int number; }".to_string()),
        ("wrap.ark", r#"import "lib.ark"; struct Wrap { Policy p; }"#.to_string()),
        (
            "child.ark",
            "struct Terms { int x; } contract Child(pubkey k) { function spend(signature s, Terms t) { require(t.x > 0); require(checkSig(s, k)); } }".to_string(),
        ),
    ]
    .map(|(path, source)| (path.to_string(), source))
    .into()
}

#[test]
fn selective_imports_compile_like_importing_everything() {
    let body = "contract Main(Policy policy, pubkey k) { function spend(int amount) { require(amount >= Fees.MIN); require(Fees.calculate(amount) <= policy.maximum + policy.inner.number); require(tx.outputs[0].script == new Child(k)); } }";
    let compile = |imports: &str| {
        let mut output = compile_sources("main.ark", &selecting(imports, body)).unwrap();
        output.source = None;
        output.updated_at = None;
        output.fingerprint = None;
        serde_json::to_value(output).unwrap()
    };
    let everything = compile(r#"import "lib.ark"; import "child.ark";"#);
    for imports in [
        r#"import { Policy, Fees } from "lib.ark"; import { Child } from "child.ark";"#,
        r#"import { Fees, Policy, } from "./lib.ark"; import { Child } from "child.ark";"#,
        r#"import { Policy } from "lib.ark"; import { Fees } from "lib.ark"; import { Child } from "child.ark";"#,
        r#"import "lib.ark"; import { Policy } from "lib.ark"; import { Child } from "child.ark";"#,
    ] {
        assert_eq!(compile(imports), everything, "{imports}");
    }
}

#[test]
fn selective_imports_hide_the_names_they_do_not_list() {
    // Each error starts where `at` does in the importing file.
    for (imports, body, at, expected) in [
        (
            r#"import { Fees } from "lib.ark";"#,
            "contract Main(Policy p) { function spend() { require(p.maximum > 0); } }",
            "p)",
            "'Policy' is not in the list of names imported from 'lib.ark'",
        ),
        (
            r#"import { Policy } from "lib.ark";"#,
            "contract Main(Policy p) { function spend(int a) { require(Fees.calculate(a) > p.maximum); } }",
            "Fees.calculate",
            "'Fees' is not in the list of names imported from 'lib.ark'",
        ),
        (
            r#"import { Policy } from "./lib.ark";"#,
            "contract Main(Policy p) { function spend(int a) { require(a > Fees.MIN + p.maximum); } }",
            "Fees.MIN",
            "'Fees' is not in the list of names imported from './lib.ark'",
        ),
        (
            r#"import { Policy } from "lib.ark";"#,
            "contract Main(Policy p, bytes32 id) { function spend(int a) { require(Fees.controlIs(id)); require(a > p.maximum); } }",
            "Fees.controlIs",
            "'Fees' is not in the list of names imported from 'lib.ark'",
        ),
        (
            r#"import { Policy } from "lib.ark";"#,
            "contract Main(Other o) { function spend() { require(o.x > 0); } }",
            "o)",
            "'Other' is not in the list of names imported from 'lib.ark'",
        ),
        (
            r#"import { Policy } from "lib.ark";"#,
            "contract Main() { function spend(int a) { let o = Other { x: a }; require(o.x > 0); } }",
            "Other {",
            "'Other' is not in the list of names imported from 'lib.ark'",
        ),
        (
            r#"import { Policy } from "lib.ark";"#,
            "contract Main(Inner i) { function spend() { require(i.number > 0); } }",
            "i)",
            "unknown type 'Inner'; import its defining file",
        ),
        (
            r#"import { Terms } from "child.ark";"#,
            "contract Main(pubkey k) { function spend() { require(tx.outputs[0].script == new Child(k)); } }",
            "new Child",
            "'Child' is not in the list of names imported from 'child.ark'",
        ),
        (
            r#"import { Policy, Fees } from "lib.ark";"#,
            "struct Policy { int a; } contract Main() { function spend() { require(true); } }",
            "Policy {",
            "duplicate declaration 'Policy' in 'lib.ark' and 'main.ark'; import one of them under another name with `as`",
        ),
        (
            r#"import { Other as Policy } from "lib.ark";"#,
            "struct Policy { int a; } contract Main() { function spend() { require(true); } }",
            "Policy {",
            "duplicate name 'Policy' for 'Other' in 'lib.ark' and 'Policy' in 'main.ark'; import one of them under another name with `as`",
        ),
        (
            r#"import { Policy as Terms } from "lib.ark";"#,
            "contract Main(Policy p) { function spend() { require(p.maximum > 0); } }",
            "p)",
            "'Policy' is imported from 'lib.ark' as 'Terms'",
        ),
        (
            r#"import { Policy, Fees as Costs } from "lib.ark";"#,
            "contract Main(Policy p) { function spend(int a) { require(a > Fees.MIN + p.maximum); } }",
            "Fees.MIN",
            "'Fees' is imported from 'lib.ark' as 'Costs'",
        ),
        (
            r#"import "wrap.ark"; import { Policy } from "lib.ark";"#,
            "contract Main(Wrap w, Other o) { function spend() { require(w.p.maximum > o.x); } }",
            "o)",
            "'Other' is not in the list of names imported from 'lib.ark'",
        ),
    ] {
        let files = selecting(imports, body);
        let diagnostics = arkade_compiler::check("main.ark", &files);
        let error = diagnostics
            .iter()
            .find(|d| d.severity == arkade_compiler::Severity::Error)
            .unwrap_or_else(|| panic!("{body}: {diagnostics:?}"));
        assert_eq!(error.message, expected, "{body}");
        let start = files["main.ark"].find(at).unwrap();
        assert_eq!(error.span.unwrap().start, start, "{body}");
    }
    // A binding may take a name its import leaves out, and a declaration a name the file does
    // not see.
    let body = "contract Main(Policy p) { function spend(int a) { let Fees = a + 1; require(Fees > p.maximum); } }";
    let files = selecting(r#"import { Policy } from "lib.ark";"#, body);
    compile_sources("main.ark", &files).unwrap();
    let body = "struct Policy { int a; } contract Main(Policy p) { function spend(int a) { require(a > Fees.MIN + p.a); } }";
    let files = selecting(r#"import { Fees } from "lib.ark";"#, body);
    compile_sources("main.ark", &files).unwrap();
}

#[test]
fn selective_imports_reject_names_the_file_does_not_declare_where_they_are_listed() {
    let body = "contract Main() { function spend() { require(true); } }";
    // Each error spans `text`, which starts where `at` does in the import.
    for (imports, at, text, message) in [
        (
            r#"import { Policy, Polcy } from "lib.ark";"#,
            "Polcy",
            "Polcy",
            "'lib.ark' declares no struct, contract or library 'Polcy'; did you mean 'Policy'?",
        ),
        (
            r#"import { Inner } from "./lib.ark";"#,
            "Inner",
            "Inner",
            "'./lib.ark' declares no struct, contract or library 'Inner'",
        ),
        (
            r#"import { MIN } from "lib.ark";"#,
            "MIN",
            "MIN",
            "'lib.ark' declares no struct, contract or library 'MIN'",
        ),
        (
            r#"import { Policy as int } from "lib.ark";"#,
            "int",
            "int",
            "alias 'int' is reserved",
        ),
        (
            r#"import { Policy as P, Other as P } from "lib.ark";"#,
            "P }",
            "P",
            "duplicate name 'P' for 'Policy' in 'lib.ark' and 'Other' in 'lib.ark'; import one of them under another name with `as`",
        ),
        (
            r#"import { Policy } from "lib.ark"; import { Policy as P } from "./lib.ark";"#,
            "P }",
            "P",
            "'Policy' from 'lib.ark' is already imported as 'Policy'",
        ),
        (
            r#"import { Wrap as Policy } from "wrap.ark"; import "lib.ark";"#,
            r#"import "lib"#,
            r#"import "lib.ark";"#,
            "duplicate name 'Policy' for 'Wrap' in 'wrap.ark' and 'Policy' in 'lib.ark'; import one of them under another name with `as`",
        ),
        (
            r#"import { Fees, Fees } from "lib.ark";"#,
            "Fees }",
            "Fees",
            "duplicate import 'Fees'",
        ),
        (
            r#"import { } from "lib.ark";"#,
            "} from",
            "}",
            "expected a name",
        ),
        (
            r#"import { Fees } "lib.ark";"#,
            "\"lib",
            "\"",
            "expected 'from'",
        ),
        ("import ;", ";", ";", "expected '{' or a string"),
        (
            r#"import { Policy Fees } from "lib.ark";"#,
            "Fees",
            "F",
            "expected ',', '}' or 'as'",
        ),
        (r#"import { Policy } from ;"#, ";", ";", "expected a string"),
        (
            r#"import "inner.ark"; import Policy from "lib.ark";"#,
            "Policy",
            "P",
            "expected '{' or a string",
        ),
    ] {
        let files = selecting(imports, body);
        let [diagnostic]: [_; 1] = arkade_compiler::check("main.ark", &files)
            .try_into()
            .unwrap();
        assert_eq!(diagnostic.file, "main.ark");
        assert_eq!(diagnostic.message, message);
        let span = diagnostic.span.unwrap();
        assert_eq!(span.start, imports.find(at).unwrap(), "{imports}");
        assert_eq!(&files["main.ark"][span.start..span.end], text, "{imports}");
    }
}

/// Whether `fingerprint` is the SHA-256 of the rest of `output`, apart from `updatedAt`.
fn assert_fingerprint(output: &ContractJson) {
    use sha2::Digest;
    let mut copy = output.clone();
    copy.fingerprint = None;
    copy.updated_at = None;
    let digest = sha2::Sha256::digest(serde_json::to_vec(&copy).unwrap());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(output.fingerprint, Some(format!("sha256:{hex}")));
}

/// Each struct's name, each constructor input's type and each `contracts` key, space-separated.
fn artifact_names(output: &ContractJson) -> [String; 3] {
    let structs = output.structs.iter().map(|s| s.name.clone());
    let inputs = output.parameters.iter().map(|p| p.param_type.to_string());
    let contracts = output.contracts.keys().cloned();
    [
        structs.collect::<Vec<_>>().join(" "),
        inputs.collect::<Vec<_>>().join(" "),
        contracts.collect::<Vec<_>>().join(" "),
    ]
}

#[test]
fn aliases_name_imports_in_the_artifact_and_keep_the_code_hash() {
    let spell = "struct Inner { int n; }
struct Policy { Inner inner; int cap; }
library Spell {
    const int MIN = 3;
    function check(Policy p, int amount) { Policy q = p; require(amount <= q.cap + q.inner.n); }
}";
    let child = "contract Child(pubkey k, int limit) { function spend(signature s) { require(tx.outputs[0].value >= limit); require(checkSig(s, k)); } }";
    // The file's own struct is `own`, and it imports `Policy`, `Spell` and `Child` as the rest.
    let compile = |own: &str, policy: &str, library: &str, contract: &str| {
        let alias = |declared: &str, local: &str| match declared == local {
            true => declared.to_string(),
            false => format!("{declared} as {local}"),
        };
        let main = format!(
            r#"import {{ {}, {} }} from "spell.ark";
import {{ {} }} from "child.ark";
struct {own} {{ int maximum; }}
contract Vault({own} own, {policy} spell, pubkey k) {{
    function spend(signature sig, int amount) {{
        require(amount >= {library}.MIN);
        {library}.check(spell, amount);
        require(amount <= own.maximum);
        require(tx.outputs[1].script == new {contract}(k, 7));
        require(checkSig(sig, k));
    }}
}}"#,
            alias("Policy", policy),
            alias("Spell", library),
            alias("Child", contract)
        );
        let files = [
            ("main.ark", &*main),
            ("spell.ark", spell),
            ("child.ark", child),
        ];
        project("main.ark", &files).unwrap()
    };
    let plain = compile("Own", "Policy", "Spell", "Child");
    let child_hash = project("child.ark", &[("child.ark", child)])
        .unwrap()
        .code_hash;
    for (own, policy, library, contract) in [
        ("Own", "Policy", "Spell", "Child"),
        ("Own", "Terms", "Spell", "Child"),
        ("Own", "Policy", "Rules", "Child"),
        ("Own", "Policy", "Spell", "Box"),
        // The motivating case: a file's own `Policy` beside a library's, aliased.
        ("Policy", "SpellPolicy", "S", "C"),
    ] {
        let aliased = compile(own, policy, library, contract);
        assert_eq!(
            aliased.code_hash, plain.code_hash,
            "{policy} {library} {contract}"
        );
        assert_eq!(
            artifact_names(&aliased),
            [
                format!("{own} Inner {policy}"),
                format!("{own} {policy} pubkey"),
                contract.to_string()
            ]
        );
        assert_eq!(aliased.contracts[contract], child_hash.clone().unwrap());
        let tokens = arkade_asm_tokens(&aliased, "spend");
        let placeholder = format!("<CONTRACT:{contract}(<k>,7)>");
        assert!(tokens.contains(&placeholder), "{tokens:?}");
        assert_fingerprint(&aliased);
    }
}

#[test]
fn files_may_declare_the_same_names_when_one_file_sees_them_apart() {
    let library = |dust: u32, version: &str| {
        format!(
            "struct Terms {{ {version}int fee; }}
library Outputs {{
    const int DUST = {dust};
    function pays(int index, int amount) {{ require(tx.outputs[index].value >= amount + DUST); }}
}}"
        )
    };
    let vault = |check: &str| {
        format!(
            r#"import "./lib.ark";
contract Vault(pubkey owner, Terms terms) {{
    function spend(signature sig) {{
        Outputs.pays(0, terms.fee);{check}
        require(checkSig(sig, owner));
    }}
}}"#
        )
    };
    let (a, b) = (library(330, ""), library(546, "bytes32 id; "));
    let (a_vault, b_vault) = (
        vault(""),
        vault("\n        require(tx.outputs[1].script == tx.input.current.script);"),
    );
    let router = |imports: &str| {
        format!(
            "{imports}
contract Router(pubkey owner, ATerms a, BTerms b) {{
    function spend(signature sig, int amount) {{
        AOutputs.pays(0, amount + AOutputs.DUST);
        BOutputs.pays(1, amount + BOutputs.DUST);
        require(tx.outputs[2].script == new AVault(owner, a));
        require(tx.outputs[3].script == new BVault(owner, b));
        require(checkSig(sig, owner));
    }}
}}"
        )
    };
    let compile = |imports: &str| {
        let main = router(imports);
        project(
            "main.ark",
            &[
                ("main.ark", &main),
                ("a/lib.ark", &a),
                ("a/vault.ark", &a_vault),
                ("b/lib.ark", &b),
                ("b/vault.ark", &b_vault),
            ],
        )
    };
    let output = compile(
        r#"import { Outputs as AOutputs, Terms as ATerms } from "./a/lib.ark";
import { Outputs as BOutputs, Terms as BTerms } from "./b/lib.ark";
import { Vault as AVault } from "./a/vault.ark";
import { Vault as BVault } from "./b/vault.ark";"#,
    )
    .unwrap();
    assert_eq!(
        artifact_names(&output),
        [
            "ATerms BTerms".to_string(),
            "pubkey ATerms BTerms".to_string(),
            "AVault BVault".to_string()
        ]
    );
    // Each pin is the `codeHash` its contract has compiled alone.
    let standalone = |dir: &str, vault: &str, library: &str| {
        let (vault_path, library_path) = (format!("{dir}/vault.ark"), format!("{dir}/lib.ark"));
        let files = [(&*vault_path, vault), (&*library_path, library)];
        project(&vault_path, &files).unwrap().code_hash.unwrap()
    };
    let (a_hash, b_hash) = (standalone("a", &a_vault, &a), standalone("b", &b_vault, &b));
    assert_ne!(a_hash, b_hash);
    assert_eq!(output.contracts["AVault"], a_hash);
    assert_eq!(output.contracts["BVault"], b_hash);
    let tokens = arkade_asm_tokens(&output, "spend");
    for expected in [
        "<CONTRACT:AVault(<owner>,<a.fee>)>",
        "<CONTRACT:BVault(<owner>,<b.id>,<b.fee>)>",
    ] {
        assert!(
            tokens.iter().any(|t| t == expected),
            "{expected}: {tokens:?}"
        );
    }
    // Each library's constant is its own.
    for dust in ["330", "546"] {
        assert!(tokens.iter().any(|t| t == dust), "{dust}: {tokens:?}");
    }
    // Seen together, the two files' names clash where the second import brings them in.
    let main = router(r#"import "./a/lib.ark"; import "./b/lib.ark";"#);
    let files = [
        ("main.ark", main.clone()),
        ("a/lib.ark", a.clone()),
        ("b/lib.ark", b.clone()),
    ]
    .map(|(path, source)| (path.to_string(), source))
    .into();
    let [diagnostic]: [_; 1] = arkade_compiler::check("main.ark", &files)
        .try_into()
        .unwrap();
    assert_eq!(
        diagnostic.message,
        "duplicate declaration 'Terms' in 'a/lib.ark' and 'b/lib.ark'; import one of them under another name with `as`"
    );
    let span = diagnostic.span.unwrap();
    assert_eq!(&main[span.start..span.end], r#"import "./b/lib.ark";"#);
}

#[test]
fn the_artifact_names_what_the_entry_does_not_see_by_its_declared_name() {
    const KEY: &str = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let wrap = "struct P { int x; } struct Wrap { P p; }";
    let rules = "struct P { bytes32 y; } library Rules { function next(int n) int { P q = P { y: sha256(bytes(n)) }; require(q.y != 0x00); return n + 1; } }";
    let single =
        "contract Vault(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }";
    let timed = "contract Vault(pubkey k, int delay) { function spend(signature s) { require(checkSig(s, k)); } function exit(signature s) tapscript { require(older(delay)); require(checkSig(s, k)); } }";
    let pays = format!(
        r#"import "./single.ark"; library Pays {{ function single(int i) {{ require(tx.outputs[i].script == new Vault({KEY})); }} }}"#
    );
    let compile = |main: &str| {
        let files = [
            ("main.ark", main),
            ("wrap.ark", wrap),
            ("rules.ark", rules),
            ("single.ark", single),
            ("timed.ark", timed),
            ("pays.ark", &pays),
        ];
        let files = files.map(|(path, source)| (path.to_string(), source.to_string()));
        let files: BTreeMap<_, _> = files.into();
        let diagnostics = arkade_compiler::check("main.ark", &files);
        (compile_sources("main.ark", &files), diagnostics)
    };
    let spend = |checks: &str| {
        format!("function spend(signature s) {{ {checks} require(checkSig(s, k)); }}")
    };
    // `P` in `wrap.ark` reaches the artifact through `Wrap`, under its declared name, though the
    // entry's own `P` takes that name in the entry, or `rules.ark`'s `P` reached it first.
    for main in [
        format!(
            r#"import {{ Wrap }} from "wrap.ark"; struct P {{ int z; }} contract C(Wrap w, pubkey k) {{ {} }}"#,
            spend("P mine = P { z: 1 }; require(w.p.x > mine.z);")
        ),
        format!(
            r#"import {{ Rules }} from "rules.ark"; import {{ Wrap }} from "wrap.ark"; contract C(Wrap w, pubkey k) {{ {} }}"#,
            spend("require(Rules.next(w.p.x) > 0);")
        ),
    ] {
        let output = compile(&main).0.unwrap();
        assert_eq!(
            artifact_names(&output),
            [
                "P Wrap".to_string(),
                "Wrap pubkey".to_string(),
                String::new()
            ]
        );
        assert_eq!(output.structs[1].fields[0].param_type.to_string(), "P");
        assert_fingerprint(&output);
    }
    // A child that only a library helper instantiates is named as declared, beside one the entry
    // imports under an alias, even when the entry contract takes that name itself.
    let main = format!(
        r#"import {{ Pays }} from "pays.ark"; import {{ Vault as Timed }} from "timed.ark"; contract Vault(pubkey k) {{ {} }}"#,
        spend("Pays.single(0); require(tx.outputs[1].script == new Timed(k, 10));")
    );
    let output = compile(&main).0.unwrap();
    assert_eq!(artifact_names(&output)[2], "Timed Vault");
    let tokens = arkade_asm_tokens(&output, "spend");
    let single_child = format!("<CONTRACT:Vault({KEY})>");
    assert!(tokens.contains(&single_child), "{tokens:?}");
    assert!(
        tokens.contains(&"<CONTRACT:Timed(<k>,10)>".to_string()),
        "{tokens:?}"
    );
    assert_fingerprint(&output);
    // Two declarations that would share a name in the artifact are an error at the import that
    // reaches the one the entry does not see.
    for (main, at, message) in [
        (
            format!(
                r#"import {{ Wrap }} from "wrap.ark"; struct P {{ int z; }} contract C(Wrap w, P mine, pubkey k) {{ {} }}"#,
                spend("require(w.p.x > mine.z);")
            ),
            r#"import { Wrap } from "wrap.ark";"#,
            "two structs would be named 'P' in the artifact: 'P' in 'wrap.ark' and 'P' in 'main.ark'; import one of them in this file under another name with `as`",
        ),
        (
            format!(
                r#"import {{ Pays }} from "pays.ark"; import {{ Vault }} from "timed.ark"; contract C(pubkey k) {{ {} }}"#,
                spend("Pays.single(0); require(tx.outputs[1].script == new Vault(k, 10));")
            ),
            r#"import { Pays } from "pays.ark";"#,
            "two contracts would be named 'Vault' in the artifact: 'Vault' in 'timed.ark' and 'Vault' in 'single.ark'; import one of them in this file under another name with `as`",
        ),
    ] {
        let (output, diagnostics) = compile(&main);
        assert!(output.is_err());
        let [diagnostic]: [_; 1] = diagnostics.try_into().unwrap();
        assert_eq!(diagnostic.message, message);
        let span = diagnostic.span.unwrap();
        assert_eq!(&main[span.start..span.end], at);
    }
}

#[test]
fn messages_name_a_struct_the_file_reaches_through_an_import_by_that_import() {
    let spell = "struct Policy { int cap; }
library Spell {
    function mk(int c) Policy { return Policy { cap: c }; }
    function check(Policy p, int amount) { require(amount <= p.cap); }
}";
    let child = r#"import "./spell.ark"; contract Kid(pubkey k, Policy p) { function spend(signature s) { require(p.cap > 0); require(checkSig(s, k)); } }"#;
    // The file's own `Policy` takes the name, so `spell.ark`'s is a stand-in in it.
    for (body, expected) in [
        (
            "S.check(own, a);",
            "argument 'p' to 'S.check': expected 'Policy' from './spell.ark', got 'Policy'",
        ),
        (
            "Policy made = S.mk(a); require(made.maximum > 0);",
            "binding 'made' declares type 'Policy' but initializer has type 'Policy' from './spell.ark'",
        ),
        (
            "require(S.mk(a) == own);",
            "comparison '==' is not defined between 'Policy' from './spell.ark' and 'Policy'",
        ),
        (
            "require(tx.outputs[0].script == new Kid(k, own));",
            "constructor 'Kid' argument 'p' expects 'Policy' from './spell.ark', got Policy",
        ),
    ] {
        let main = format!(
            r#"import {{ Spell as S }} from "./spell.ark"; import {{ Kid }} from "./child.ark";
struct Policy {{ int maximum; }}
contract Vault(Policy own, pubkey k) {{ function spend(signature s, int a) {{ {body} require(checkSig(s, k)); }} }}"#
        );
        let files: BTreeMap<_, _> = [("main.ark", &*main), ("spell.ark", spell), ("child.ark", child)]
            .map(|(path, source)| (path.to_string(), source.to_string()))
            .into();
        let messages: Vec<_> = arkade_compiler::check("main.ark", &files)
            .into_iter()
            .map(|diagnostic| diagnostic.message)
            .collect();
        assert_eq!(messages, [expected], "{body}");
        let error = compile_sources("main.ark", &files).unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn imported_helpers_cannot_capture_callers_state_or_call_private_functions() {
    for (body, expected) in [
        (
            "static function value() int { return amount; }",
            "binding 'amount' is undefined",
        ),
        (
            "private function value() int { return 1; }",
            "not a static function",
        ),
        (
            "function value() { require(true); }",
            "not a static function",
        ),
    ] {
        let dependency = format!("contract Helper() {{ {body} }}");
        let error = project("main.ark", &[
            ("main.ark", r#"import "helper.ark"; contract Main(int amount) { function spend() { require(Helper.value() == amount); } }"#),
            ("helper.ark", &dependency),
        ]).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn imports_validate_paths_cycles_and_name_collisions() {
    for (files, expected) in [
        (
            vec![("main.ark", r#"import "missing.ark"; contract Main() {}"#)],
            "missing.ark",
        ),
        (
            vec![("main.ark", r#"import "main.ark"; contract Main() {}"#)],
            "circular import",
        ),
        (
            vec![
                ("main.ark", r#"import "a.ark"; contract Main() {}"#),
                ("a.ark", r#"import "main.ark"; contract A() {}"#),
            ],
            "circular import",
        ),
        (
            vec![("main.ark", r#"import "../a.ark"; contract Main() {}"#)],
            "escapes the source root",
        ),
        (
            vec![("main.ark", r#"import "/a.ark"; contract Main() {}"#)],
            "relative .ark path",
        ),
        (
            vec![("main.ark", r#"import "a.txt"; contract Main() {}"#)],
            ".ark extension",
        ),
        (
            vec![
                ("main.ark", r#"import "a.ark"; contract Main() {}"#),
                ("a.ark", "contract Main() {}"),
            ],
            "duplicate declaration 'Main'",
        ),
        (
            vec![
                (
                    "main.ark",
                    r#"import "a.ark"; struct Policy { int a; } contract Main() {}"#,
                ),
                ("a.ark", "struct Policy { int b; }"),
            ],
            "duplicate declaration 'Policy'",
        ),
    ] {
        let error = project("main.ark", &files).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        assert!(error.contains("main.ark"), "{error}");
    }
    let error = compile(r#"import "a.ark"; contract Main() {}"#)
        .unwrap_err()
        .to_string();
    assert!(error.contains("imports require source files"), "{error}");
}

#[test]
fn import_depth_limit_includes_the_entry_file() {
    for count in [128, 129] {
        let files = (0..count)
            .map(|index| {
                let import = if index + 1 < count {
                    format!("import \"{}.ark\";", index + 1)
                } else {
                    String::new()
                };
                (
                    format!("{index}.ark"),
                    format!(
                        "{import} contract C{index}() {{ function spend() {{ require(true); }} }}"
                    ),
                )
            })
            .collect();
        let result = compile_sources("0.ark", &files);
        if count == 128 {
            assert_eq!(result.unwrap().source.unwrap().files.len(), count);
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("import depth exceeds 128 files"));
        }
    }
}

#[test]
fn constructors_require_visible_contracts_and_matching_signatures() {
    for (call, expected) in [
        ("Other(owner, burn)", None),
        (
            "Other(owner)",
            Some("constructor 'Other' expects 2 arguments, got 1"),
        ),
        (
            "Other(1, burn)",
            Some("constructor 'Other' argument 'owner' expects pubkey, got int"),
        ),
        ("Missing(owner)", Some("unknown contract 'Missing'")),
        (
            "Main(owner, burn)",
            Some("contract 'Main' cannot instantiate itself"),
        ),
    ] {
        let source = format!(
            r#"import "other.ark"; contract Main(pubkey owner, ScriptPubKey burn) {{ function spend() {{ require(tx.outputs[0].script == new {call}); }} }}"#
        );
        let result = project(
            "main.ark",
            &[
                ("main.ark", &source),
                (
                    "other.ark",
                    "contract Other(pubkey owner, ScriptPubKey burn) { function spend() { require(true); } }",
                ),
            ],
        );
        match expected {
            // A script argument counts once and expands to its program and version.
            None => assert!(arkade_asm_tokens(&result.unwrap(), "spend")
                .contains(&"<CONTRACT:Other(<owner>,<burn.program>,<burn.version>)>".to_string())),
            Some(expected) => {
                let error = result.unwrap_err().to_string();
                assert!(error.contains(expected), "{call}: {error}");
            }
        }
    }
}

#[test]
fn instantiated_contracts_must_compile_as_entries() {
    let main = r#"import "other.ark"; contract Main(pubkey owner) { function spend(signature s) { require(checkSig(s, owner)); require(tx.outputs[0].script == new Other(owner)); } }"#;
    let push = format!(
        "contract Other(pubkey owner) {{ function spend(signature s, bytes32 h) {{ require(checkSig(s, owner)); require(sha256(0x{}) == h); }} }}",
        "ab".repeat(521)
    );
    for (other, expected) in [
        (
            "contract Other(pubkey owner) {}",
            "other.ark: line 1, column 10: contract must declare at least one Arkade Script or tapscript function",
        ),
        // The child's own attributes decide its lints, as when it is the entry.
        (
            "@deny(self-comparison)\ncontract Other(pubkey owner) { function spend() { require(owner == owner); } }",
            "other.ark: error[self-comparison]: line 2, column 59:",
        ),
        (
            &push,
            "other.ark: line 1, column 41: function 'spend' pushes a value above the VM element limit",
        ),
    ] {
        let files = [("main.ark", main), ("other.ark", other)]
            .map(|(path, source)| (path.to_string(), source.to_string()))
            .into();
        let diagnostics = arkade_compiler::check("main.ark", &files);
        let error = diagnostics
            .iter()
            .find(|d| d.severity == arkade_compiler::Severity::Error)
            .unwrap_or_else(|| panic!("{other}: {diagnostics:?}"));
        let span = error.span.expect("located at the instantiation");
        assert_eq!(&main[span.start..span.end], "new Other(owner)");
        assert!(
            error.message.contains(&format!(
                "contract 'Other' does not compile on its own: {expected}"
            )),
            "{}",
            error.message
        );
    }
}

#[test]
fn a_grandchild_change_reaches_the_parent_pin() {
    let pin = |grand: &str| {
        let output = project(
            "main.ark",
            &[
                ("main.ark", r#"import "child.ark"; contract Main(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new Child(k)); } }"#),
                ("child.ark", r#"import "grand.ark"; contract Child(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new Grand(k)); } }"#),
                ("grand.ark", grand),
            ],
        )
        .unwrap();
        assert_eq!(output.contracts.keys().collect::<Vec<_>>(), ["Child"]);
        output.contracts["Child"].clone()
    };
    assert_ne!(
        pin("contract Grand(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }"),
        pin("contract Grand(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.numOutputs == 1); } }")
    );
}

#[test]
fn native_and_virtual_compilation_match_and_bundle_is_portable() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("contracts")).unwrap();
    let source = r#"import "../helper.ark"; contract Main(int unused) { function spend() { require(Helper.VALUE == 1); } }"#;
    let helper =
        "contract Helper(int unused) { const int VALUE = 1; function spend() { require(true); } }";
    fs::write(dir.path().join("contracts/main.ark"), source).unwrap();
    fs::write(dir.path().join("helper.ark"), helper).unwrap();
    let output = compile_file(dir.path().join("contracts/main.ark")).unwrap();
    assert_eq!(common::feature_warnings(&output).len(), 2);
    for path in ["contracts/main.ark", "helper.ark"] {
        assert!(
            output.warnings.iter().any(|warning| {
                warning.starts_with("warning[unused-parameter]:")
                    && warning.ends_with(&format!(" ({path})"))
            }),
            "{:?}",
            output.warnings
        );
    }
    let mut virtual_output = project(
        "contracts/main.ark",
        &[("contracts/main.ark", source), ("helper.ark", helper)],
    )
    .unwrap();
    virtual_output.updated_at = output.updated_at.clone();
    assert_eq!(
        serde_json::to_value(output).unwrap(),
        serde_json::to_value(virtual_output).unwrap()
    );
    let files = BTreeMap::from([
        ("./main.ark".to_string(), source.to_string()),
        ("main.ark".to_string(), source.to_string()),
    ]);
    assert!(compile_sources("main.ark", &files)
        .unwrap_err()
        .to_string()
        .contains("duplicate source path"));
}

#[test]
fn imported_constants_work_in_named_indices_and_multisig_thresholds() {
    let output = project("main.ark", &[
        ("main.ark", r#"import "limits.ark";
contract Main(pubkey[2] keys, pubkey owner) {
    function spend(signature sig) {
        require(checkMultisig([keys[Limits.INDEX]], [sig], Limits.THRESHOLD));
    }
    function exit(signature sig) tapscript {
        require(older(Limits.DELAY));
        require(checkMultisig([owner], [sig]));
    }
}"#),
        ("limits.ark", "contract Limits() { const int INDEX = 1; const int THRESHOLD = 1; const int DELAY = 144; }"),
    ]).unwrap();
    assert!(arkade_asm_tokens(&output, "spend").contains(&"<keys.1>".to_string()));
    assert!(
        leaf_asm_tokens(&output, "exit", "exit").contains(&"OP_CHECKSEQUENCEVERIFY".to_string())
    );
}

#[test]
fn imported_helpers_do_not_retain_unreferenced_caller_parameters() {
    let output = project("main.ark", &[
        ("main.ark", r#"import "helper.ark"; contract Main(int value) { function spend(int input) { require(Helper.double(input) > 0); } }"#),
        ("helper.ark", "contract Helper() { static function double(int value) int { return value * 2; } }"),
    ]).unwrap();
    assert!(!arkade_asm_tokens(&output, "spend").contains(&"<value>".to_string()));
}

#[test]
fn imported_helpers_check_returns_recursion_and_namespace_shadowing() {
    for (entry, helper, expected) in [
        (
            "contract Main() { function spend() { require(Helper.value(1) == 1); } }",
            "contract Helper() { static function value(int x) int { if (x > 0) { return x; } } }",
            "must return a value on every path",
        ),
        (
            "contract Main() { function spend() { require(Helper.value() == 1); } }",
            "contract Helper() { static function value() int { return value(); } }",
            "recursive",
        ),
        (
            "contract Main(int Helper) { function spend() { require(Helper.VALUE > 0); } }",
            "contract Helper() { const int VALUE = 1; }",
            "shadows a contract namespace",
        ),
        (
            "contract Main() { function spend() { int Helper = 1; require(Helper.VALUE > 0); } }",
            "contract Helper() { const int VALUE = 1; }",
            "shadows a contract namespace",
        ),
        (
            "contract Main() { function spend() { require(Helper.MISSING > 0); } }",
            "contract Helper() { const int VALUE = 1; }",
            "unknown constant",
        ),
    ] {
        let source = format!("import \"helper.ark\"; {entry}");
        let error = project("main.ark", &[("main.ark", &source), ("helper.ark", helper)])
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn qualified_static_calls_are_distinct_from_group_methods() {
    project("main.ark", &[
        ("main.ark", r#"import "helper.ark"; contract Main(bytes32 txid) { function spend(int index) { require(Helper.controlIs(txid, index)); require(Helper.controlIs(sha256(txid), index)); } }"#),
        ("helper.ark", "contract Helper() { static function controlIs(bytes32 txid, int index) bool { return index == size(txid) - 32; } }"),
    ]).unwrap();
    for import in [
        r#"import "helper.ark";"#,
        r#"import { Helper as H } from "helper.ark";"#,
    ] {
        let helper = if import.contains(" as H") {
            "H"
        } else {
            "Helper"
        };
        let main = format!("{import} contract Main(bytes32 txid) {{ function spend(int index) {{ require({helper}.controlIs({{ txid: txid, gidx: index }})); }} }}");
        project("main.ark", &[
            ("main.ark", &main),
            ("helper.ark", "contract Helper() { static function controlIs(AssetId id) bool { return id.gidx == size(id.txid) - 32; } }"),
        ]).unwrap();
    }
}

#[test]
fn qualified_constants_in_builtin_operands_and_transaction_indices_match_literals() {
    let body = r#"contract Main(bytes32 txid) {
        function spend() {
            require(size(int2bytes(Limits.VALUE, Limits.WIDTH)) == Limits.WIDTH);
            require(size(tx.inputs[Limits.INDEX].packet(Limits.PACKET)) >= 0);
            require(size(tx.packet(Limits.PACKET)) >= 0);
            require(tx.inputs[Limits.INDEX].value >= Limits.VALUE);
            require(tx.outputs[Limits.INDEX].value >= Limits.VALUE);
            require(tx.outputs[Limits.INDEX].assets.length >= Limits.INDEX);
            require(tx.outputs[Limits.INDEX].assets[Limits.INDEX].amount >= Limits.VALUE);
            require(tx.inputs[Limits.INDEX].assets.lookup({ txid: txid, gidx: Limits.INDEX }) >= Limits.VALUE);
            require(tx.outputs[Limits.INDEX].script == new Limits(Limits.VALUE));
        }
    }"#;
    let helper = "contract Limits(int value) { const int INDEX = 0; const int VALUE = 7; const int WIDTH = 8; const int PACKET = 16; function spend() { require(true); } }";
    let source = format!("import \"limits.ark\"; {body}");
    let output = project("main.ark", &[("main.ark", &source), ("limits.ark", helper)]).unwrap();
    let literal_source = source
        .replace("Limits.INDEX", "0")
        .replace("Limits.VALUE", "7")
        .replace("Limits.WIDTH", "8")
        .replace("Limits.PACKET", "16");
    let literal = project(
        "main.ark",
        &[("main.ark", &literal_source), ("limits.ark", helper)],
    )
    .unwrap();
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
}

#[test]
fn computed_constants_and_array_sizes_keep_their_defining_import_scope() {
    let output = project("main.ark", &[
        ("base.ark", "contract Base() { const int COUNT = 4; }"),
        ("config.ark", r#"import "base.ark";
            struct Limits { int[Config.SIZE] values; }
            contract Config() {
                const int SIZE = Base.COUNT / 2;
                const int DELAY = SIZE * 72;
                static function check(int[SIZE] values) { int[SIZE] copy = [values[0], values[1]]; require(copy[1] > 0); }
            }"#),
        ("main.ark", r#"import "config.ark";
            contract Vault(pubkey[Config.SIZE] keys) {
                const int SIZE = 3;
                const int LOCAL = Config.SIZE + 1;
                const int WAIT = Config.DELAY / 2;
                function spend(int[Config.SIZE] values, Limits limits) { Config.check(values); require(limits.values[1] < LOCAL); }
                function exit(signature sig) tapscript { require(older(WAIT)); require(checkSig(sig, keys[1])); }
            }"#),
    ]).unwrap();
    let literal = compile(r#"
        struct Limits { int[2] values; }
        contract Vault(pubkey[2] keys) {
            static function check(int[2] values) { int[2] copy = [values[0], values[1]]; require(copy[1] > 0); }
            function spend(int[2] values, Limits limits) { check(values); require(limits.values[1] < 3); }
            function exit(signature sig) tapscript { require(older(72)); require(checkSig(sig, keys[1])); }
        }
    "#).unwrap();
    assert_eq!(output.parameters[0].param_type.to_string(), "pubkey[2]");
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
    assert_eq!(
        leaf_asm_tokens(&output, "exit", "exit"),
        leaf_asm_tokens(&literal, "exit", "exit")
    );
    assert_eq!(
        serde_json::to_value(&output.structs).unwrap(),
        serde_json::to_value(&literal.structs).unwrap()
    );
    let bundle = output.source.as_ref().unwrap();
    let mut rebuilt = compile_sources(&bundle.entry, &bundle.files).unwrap();
    rebuilt.updated_at = output.updated_at.clone();
    assert_eq!(
        serde_json::to_value(rebuilt).unwrap(),
        serde_json::to_value(output).unwrap()
    );
}

const PACKAGE_ENTRY: &str = r#"import "../shared/types.ark";
import "@scope/pkg/lib/x.ark";
contract Main(Policy policy, pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
        require(X.value() == policy.maximum);
    }
}"#;
const PACKAGE_X: &str = r#"import "./y.ark"; import "@scope/other/z.ark";
library X { function value() int { return Y.VALUE + Z.ONE; } }"#;
const PACKAGE_Y: &str = "library Y { const int VALUE = 1; }";
const PACKAGE_Z: &str = "library Z { const int ONE = 1; }";
const TYPES: &str = "struct Policy { int maximum; }";

/// `Fees.VALUE == 1` checked by a contract importing `import`.
fn fees_user(import: &str) -> String {
    format!(
        r#"import "{import}"; contract Main() {{ function spend() {{ require(Fees.VALUE == 1); }} }}"#
    )
}

#[test]
fn non_relative_imports_fall_back_to_the_root_of_files() {
    let files: BTreeMap<_, _> = [
        ("contracts/main.ark", PACKAGE_ENTRY),
        ("shared/types.ark", TYPES),
        ("@scope/pkg/lib/x.ark", PACKAGE_X),
        ("@scope/pkg/lib/y.ark", PACKAGE_Y),
        ("@scope/other/z.ark", PACKAGE_Z),
    ]
    .map(|(path, source)| (path.to_string(), source.to_string()))
    .into();
    let output = compile_sources("contracts/main.ark", &files).unwrap();
    assert_eq!(output.source.unwrap().files, files);
    assert_eq!(arkade_compiler::check("contracts/main.ark", &files), vec![]);
    let analysis = arkade_compiler::analyze("contracts/main.ark", &files);
    let value = PACKAGE_ENTRY.find("value()").unwrap();
    let definition = analysis
        .symbols()
        .definition_at("contracts/main.ark", value)
        .unwrap();
    assert_eq!(definition.file, "@scope/pkg/lib/x.ark");

    // A file next to the importer shadows the root file of the same path.
    let output = project(
        "contracts/main.ark",
        &[
            ("contracts/main.ark", &fees_user("fees.ark")),
            (
                "contracts/fees.ark",
                "library Fees { const int VALUE = 1; }",
            ),
            ("fees.ark", "library Fees { const int VALUE = 2; }"),
        ],
    )
    .unwrap();
    let bundle = output.source.unwrap().files;
    assert!(bundle.contains_key("contracts/fees.ark") && !bundle.contains_key("fees.ark"));

    // `./` and `../` imports never fall back to the root.
    for (entry, import) in [
        ("contracts/main.ark", "./fees.ark"),
        ("contracts/sub/main.ark", "../fees.ark"),
    ] {
        let fees = "library Fees { const int VALUE = 1; }";
        let error = project(entry, &[(entry, &fees_user(import)), ("fees.ark", fees)])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("source file 'contracts/fees.ark' not found"),
            "{error}"
        );
    }

    // A file found at the root imports relatively within the root.
    let error = project(
        "main.ark",
        &[
            ("main.ark", &fees_user("pkg/fees.ark")),
            (
                "pkg/fees.ark",
                r#"import "../../fees.ark"; library Fees {}"#,
            ),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("escapes the source root"), "{error}");
}

#[test]
fn include_paths_resolve_imports_on_disk_and_bundle_files_by_their_path_under_it() {
    let dir = tempfile::tempdir().unwrap();
    let write = |path: &str, source: &str| {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    };
    write("contracts/main.ark", PACKAGE_ENTRY);
    write("shared/types.ark", TYPES);
    write("node_modules/@scope/pkg/lib/x.ark", PACKAGE_X);
    write("node_modules/@scope/pkg/lib/y.ark", PACKAGE_Y);
    // The first include path that has a file wins.
    write("inc/@scope/other/z.ark", PACKAGE_Z);
    write("node_modules/@scope/other/z.ark", "library Decoy {}");
    let entry = dir.path().join("contracts/main.ark");
    let error = compile_file(&entry).unwrap_err().to_string();
    assert!(error.contains("cannot read"), "{error}");

    let include_paths = [dir.path().join("inc"), dir.path().join("node_modules")];
    let compile = |path: &Path| {
        analyze_file_with_include_paths(path, &include_paths)
            .compile(CompileOptions::default())
            .map_err(|errors| format!("{errors:?}"))
    };
    let output = compile(&entry).unwrap();
    let bundle = output.source.clone().unwrap();
    assert_eq!(bundle.entry, "contracts/main.ark");
    assert_eq!(
        bundle.files.keys().collect::<Vec<_>>(),
        [
            "@scope/other/z.ark",
            "@scope/pkg/lib/x.ark",
            "@scope/pkg/lib/y.ark",
            "contracts/main.ark",
            "shared/types.ark"
        ]
    );
    let recorded = output.compiler.as_ref().unwrap().options.unwrap();
    let mut rebuilt = compile_sources_with_options(&bundle.entry, &bundle.files, recorded).unwrap();
    rebuilt.updated_at = output.updated_at.clone();
    assert_eq!(
        serde_json::to_value(rebuilt).unwrap(),
        serde_json::to_value(&output).unwrap()
    );

    // A file next to the importer shadows the file under an include path.
    write("contracts/shadow.ark", &fees_user("fees.ark"));
    write(
        "contracts/fees.ark",
        "library Fees { const int VALUE = 1; }",
    );
    write(
        "node_modules/fees.ark",
        "library Fees { const int VALUE = 2; }",
    );
    let shadow = dir.path().join("contracts/shadow.ark");
    let files = compile(&shadow).unwrap().source.unwrap().files;
    assert_eq!(files.keys().collect::<Vec<_>>(), ["fees.ark", "shadow.ark"]);
    assert_eq!(files["fees.ark"], "library Fees { const int VALUE = 1; }");

    let error_of = |path: &str, source: &str| {
        write(path, source);
        compile(&dir.path().join(path)).unwrap_err()
    };
    // An import found nowhere names every place it looked.
    let error = error_of("contracts/missing.ark", &fees_user("@scope/none/fees.ark"));
    for looked in [
        "contracts/@scope/none/fees.ark'",
        "inc/@scope/none/fees.ark'",
        "node_modules/@scope/none/fees.ark'",
    ] {
        assert!(error.contains(looked), "{error}");
    }
    // `./` and `../` imports never look under an include path.
    write(
        "node_modules/lib/fees.ark",
        "library Fees { const int VALUE = 1; }",
    );
    for (path, import) in [
        ("contracts/relative.ark", "./lib/fees.ark"),
        ("contracts/sub/relative.ark", "../lib/fees.ark"),
    ] {
        let error = error_of(path, &fees_user(import));
        assert!(error.contains("contracts/lib/fees.ark"), "{error}");
    }

    // A root lookup, and a relative import in an included file, stay under the include path.
    write("secret.ark", "library Secret {}");
    let error = error_of(
        "contracts/sub/escape.ark",
        r#"import "lib/../../secret.ark"; contract E() { function spend() { require(true); } }"#,
    );
    assert!(error.contains("contracts/secret.ark"), "{error}");
    write(
        "node_modules/@scope/pkg/lib/escape.ark",
        r#"import "../../../../secret.ark"; library Escape {}"#,
    );
    let error = error_of(
        "contracts/escape.ark",
        r#"import "@scope/pkg/lib/escape.ark"; contract E() { function spend() { require(true); } }"#,
    );
    assert!(error.contains("escapes the source root"), "{error}");

    // A file reached both through an include path and relatively would load twice from the
    // bundle, as it does in memory.
    let twice = r#"import "../node_modules/@scope/pkg/lib/x.ark"; import "@scope/pkg/lib/x.ark"; contract T() { function spend() { require(X.value() == 2); } }"#;
    let error = error_of("contracts/twice.ark", twice);
    assert!(
        error.contains("import '../node_modules/@scope/pkg/lib/x.ark' reaches")
            && error.contains("which is '@scope/pkg/lib/x.ark' in the artifact's source"),
        "{error}"
    );
    let error = project(
        "contracts/twice.ark",
        &[
            ("contracts/twice.ark", twice),
            ("node_modules/@scope/pkg/lib/x.ark", PACKAGE_X),
            ("node_modules/@scope/pkg/lib/y.ark", PACKAGE_Y),
            ("@scope/pkg/lib/x.ark", PACKAGE_X),
            ("@scope/pkg/lib/y.ark", PACKAGE_Y),
            ("@scope/other/z.ark", PACKAGE_Z),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("duplicate declaration"), "{error}");

    // A project file and an included file that would share a bundle path are rejected.
    write("lib/v.ark", "library V1 {}");
    write("inc/lib/v.ark", "library V2 {}");
    let error = error_of(
        "contracts/clash.ark",
        r#"import "../lib/v.ark"; import "lib/v.ark"; contract C() { function spend() { require(true); } }"#,
    );
    assert!(
        error.contains("is also 'lib/v.ark' in the artifact's source"),
        "{error}"
    );
}

const SPELL: &str = "struct Policy { int cap; }
library Spell { function check(Policy p, int amount) { require(amount <= p.cap); } }";
const VAULT_A: &str =
    "contract Vault(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }";
const VAULT_B: &str = "contract Vault(pubkey k) { function spend(signature s) { require(tx.outputs[0].value >= 1); require(checkSig(s, k)); } }";

/// A contract with its own `Policy` that imports the names `spell` lists from one package, and
/// each of two packages' `Vault` under an alias.
fn package_aliases(spell: &str) -> String {
    format!(
        r#"import {{ {spell} }} from "@scope/pkg/lib/x.ark";
import {{ Vault as AVault }} from "@a/vault.ark";
import {{ Vault as BVault }} from "@b/vault.ark";
struct Policy {{ int maximum; }}
contract Main(Policy policy, SpellPolicy spell, pubkey owner) {{
    function spend(signature sig, int amount) {{
        Spell.check(spell, amount);
        require(amount <= policy.maximum);
        require(tx.outputs[0].script == new AVault(owner));
        require(tx.outputs[1].script == new BVault(owner));
        require(checkSig(sig, owner));
    }}
}}"#
    )
}

#[test]
fn package_imports_select_and_alias_names_from_the_root_and_include_paths() {
    let entry = package_aliases("Policy as SpellPolicy, Spell");
    // Each package's path, and the include path that holds it on disk.
    let packages = [
        ("@scope/pkg/lib/x.ark", "node_modules", SPELL),
        ("@a/vault.ark", "inc", VAULT_A),
        ("@b/vault.ark", "node_modules", VAULT_B),
    ];
    let mut files: BTreeMap<_, _> = packages
        .map(|(path, _, source)| (path.to_string(), source.to_string()))
        .into();
    files.insert("contracts/main.ark".to_string(), entry.clone());
    let output = compile_sources("contracts/main.ark", &files).unwrap();
    assert_eq!(
        artifact_names(&output),
        [
            "Policy SpellPolicy",
            "Policy SpellPolicy pubkey",
            "AVault BVault"
        ]
        .map(String::from)
    );
    // Each pin is the `codeHash` its contract has compiled alone.
    let alone = |vault| project("vault.ark", &[("vault.ark", vault)]).unwrap();
    let pins = [VAULT_A, VAULT_B].map(|vault| alone(vault).code_hash.unwrap());
    assert_ne!(pins[0], pins[1]);
    assert_eq!(
        [&output.contracts["AVault"], &output.contracts["BVault"]],
        pins.each_ref()
    );
    let tokens = arkade_asm_tokens(&output, "spend");
    for placeholder in ["<CONTRACT:AVault(<owner>)>", "<CONTRACT:BVault(<owner>)>"] {
        assert!(tokens.iter().any(|t| t == placeholder), "{tokens:?}");
    }
    assert_fingerprint(&output);
    assert_eq!(output.source.as_ref().unwrap().files, files);

    let dir = tempfile::tempdir().unwrap();
    let write = |path: &Path, source: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    };
    for (path, folder, source) in packages {
        write(&dir.path().join(folder).join(path), source);
    }
    let main = dir.path().join("contracts/main.ark");
    let include_paths = [dir.path().join("inc"), dir.path().join("node_modules")];
    let arkadec = |args: &[&str]| {
        let flags = ["--include-path", "inc", "--include-path", "node_modules"];
        Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(flags.iter().chain(args).chain(&["contracts/main.ark"]))
            .output()
            .unwrap()
    };
    write(&main, &entry);
    let on_disk = analyze_file_with_include_paths(&main, &include_paths)
        .compile(CompileOptions::default())
        .unwrap();
    assert_eq!(artifact_names(&on_disk), artifact_names(&output));
    assert_eq!(on_disk.contracts, output.contracts);
    assert_eq!(on_disk.code_hash, output.code_hash);
    let bundle = on_disk.source.clone().unwrap();
    assert_eq!(
        bundle.files.keys().collect::<Vec<_>>(),
        [
            "@a/vault.ark",
            "@b/vault.ark",
            "@scope/pkg/lib/x.ark",
            "main.ark"
        ]
    );
    // The bundle recompiles to the same artifact, `codeHash` and `fingerprint` included, and
    // `arkadec` writes it too.
    let recorded = on_disk.compiler.as_ref().unwrap().options.unwrap();
    let rebuilt = compile_sources_with_options(&bundle.entry, &bundle.files, recorded).unwrap();
    assert!(arkadec(&["-o", "main.json"]).status.success());
    let written = fs::read_to_string(dir.path().join("main.json")).unwrap();
    for mut artifact in [rebuilt, serde_json::from_str(&written).unwrap()] {
        artifact.updated_at = on_disk.updated_at.clone();
        assert_eq!(
            serde_json::to_value(artifact).unwrap(),
            serde_json::to_value(&on_disk).unwrap()
        );
    }

    // An unknown or unlisted name is an error in the entry, where it is listed or used.
    for (spell, at, message) in [
        (
            "Policy as SpellPolicy, Spel",
            "Spel }",
            "'@scope/pkg/lib/x.ark' declares no struct, contract or library 'Spel'; did you mean 'Spell'?",
        ),
        (
            "Policy as SpellPolicy",
            "Spell.check",
            "'Spell' is not in the list of names imported from '@scope/pkg/lib/x.ark'",
        ),
    ] {
        let entry = package_aliases(spell);
        let start = entry.find(at).unwrap();
        files.insert("contracts/main.ark".to_string(), entry.clone());
        write(&main, &entry);
        let in_memory = arkade_compiler::check("contracts/main.ark", &files);
        let on_disk = analyze_file_with_include_paths(&main, &include_paths).diagnostics();
        for diagnostics in [in_memory, on_disk] {
            let [diagnostic]: [_; 1] = diagnostics.try_into().unwrap();
            assert!(diagnostic.file.ends_with("contracts/main.ark"), "{diagnostic:?}");
            assert_eq!(diagnostic.message, message);
            assert_eq!(diagnostic.span.unwrap().start, start, "{spell}");
        }
        let (line, column) = position(&entry, start).unwrap();
        let checked = String::from_utf8(arkadec(&["--check"]).stdout).unwrap();
        let location = format!("contracts/main.ark:{line}:{column}: error");
        assert!(checked.starts_with(&location), "{checked}");
        assert!(checked.ends_with(&format!(": {message}\n")), "{checked}");
    }
}

#[test]
fn a_literal_of_a_struct_an_import_does_not_list_is_checked() {
    let library = "struct Pair { int a; int b; } library L { function sum(Pair p) int { return p.a + p.b; } }";
    for (literal, expected) in [
        ("{a: 1, b: 2, bogus: 3}", "unknown field 'bogus'"),
        ("{a: 1, b: true}", "expected 'int', got 'bool'"),
        ("{a: 1, b: 2, a: 5}", "duplicate field 'a'"),
    ] {
        let main = format!(
            "import {{ L }} from \"lib.ark\"; contract C() {{ function f(int x) {{ require(L.sum({literal}) == x); }} }}"
        );
        let error = project("main.ark", &[("main.ark", &main), ("lib.ark", library)]).unwrap_err();
        assert!(error.to_string().contains(expected), "{literal}: {error}");
    }
}

#[test]
fn a_nested_literal_is_checked_against_the_struct_its_declaring_file_names() {
    let inner = "struct Inner { int n; }";
    let aliased = "import { Inner as Q } from \"inner.ark\"; struct Pair { Q item; } library L { function value(Pair p) int { return p.item.n; } }";
    let shadowed = "struct Inner { int n; } struct Pair { Inner item; } library L { function value(Pair p) int { return p.item.n; } }";
    for (library, local) in [(aliased, "Q"), (shadowed, "Inner")] {
        let main = format!(
            "import {{ L }} from \"lib.ark\"; struct {local} {{ bool other; }} contract C() {{ function f(int x, {local} q) {{ require(q.other); require(L.value({{item: {{n: 1}}}}) == x); }} }}"
        );
        let files = [
            ("main.ark", main.as_str()),
            ("lib.ark", library),
            ("inner.ark", inner),
        ];
        project("main.ark", &files).unwrap();
    }
}

#[test]
fn a_struct_only_file_reports_an_unknown_field_type_where_it_is_written() {
    let types = "struct Bad { Missing value; }";
    let main = "import \"./types.ark\"; contract C(Bad b, pubkey owner) { function spend(signature s) { require(checkSig(s, owner)); } }";
    let files = [("main.ark", main), ("types.ark", types)];
    for entry in ["main.ark", "types.ark"] {
        let error = project(entry, &files).unwrap_err().to_string();
        let expected = "line 1, column 22: unknown type 'Missing'; import its defining file";
        assert!(error.contains(expected), "{entry}: {error}");
        assert!(
            !error.contains("contract name must not be empty"),
            "{entry}: {error}"
        );
    }
}

// Wall-clock bounds: CI runs these alone, since a busy runner slows parallel tests.
mod timed {
    use super::*;

    #[test]
    fn shared_instantiations_compile_once() {
        // Every contract of a level instantiates both of the next, so compiling each path again
        // would take 2^LEVELS compilations.
        const LEVELS: usize = 16;
        let contract = |name: String, next: Option<usize>| {
            let (imports, outputs) = next.map_or_else(Default::default, |n| {
                (
                    format!(r#"import "X{n}.ark"; import "Y{n}.ark";"#),
                    format!(" require(tx.outputs[0].script == new X{n}(k)); require(tx.outputs[1].script == new Y{n}(k));"),
                )
            });
            format!("{imports} contract {name}(pubkey k) {{ function spend(signature s) {{ require(checkSig(s, k));{outputs} }} }}")
        };
        let mut files = vec![("r.ark".to_string(), contract("R".to_string(), Some(1)))];
        for level in 1..=LEVELS {
            let next = (level < LEVELS).then_some(level + 1);
            for side in ["X", "Y"] {
                let name = format!("{side}{level}");
                files.push((format!("{name}.ark"), contract(name, next)));
            }
        }
        let files: Vec<_> = files
            .iter()
            .map(|(p, s)| (p.as_str(), s.as_str()))
            .collect();
        let started = Instant::now();
        assert_eq!(project("r.ark", &files).unwrap().contracts.len(), 2);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}
