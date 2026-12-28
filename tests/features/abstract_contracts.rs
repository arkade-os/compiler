//! Abstract contracts: `abstract contract`, `is` clauses, declarations and `override`.

use std::collections::BTreeMap;

use crate::common::{arkade_asm, leaf_asm, project, witness_names, PROOF_GUARD};
use arkade_compiler::ast::Statement;
use arkade_compiler::diagnostics::{Diagnostic, Severity};
use arkade_compiler::lints::{Level, Levels};
use arkade_compiler::{analyze, check, compile_sources, ContractJson, Span};

const MUTUAL_EXIT: &str = r#"abstract contract MutualExit(pubkey keyA, pubkey keyB) {
  virtual function settle(signature aSig, signature bSig) {
    require(checkSig(aSig, keyA));
    require(checkSig(bSig, keyB));
  }
  function unilateral(signature aSig, signature bSig) tapscript {
    require(older(operatorExitDelay));
    require(checkMultisig([keyA, keyB], [aSig, bSig]));
  }
}
"#;

const TIMEOUT_REFUND: &str = r#"abstract contract TimeoutRefund(ScriptPubKey refundScript, int timeoutAt) {
  virtual function complete(bytes32 oracleMsg, signature oracleSig);
  function cancel() {
    require(tx.numInputs == 1, "single-input spend required");
    require(checkTime(timeoutAt), "timeout not reached");
    require(tx.outputs[0].value >= tx.input.current.value, "refund underpaid");
    require(tx.outputs[0].script == refundScript, "output 0 not the refund script");
  }
}
"#;

const ESCROW: &str = r#"import "mutual_exit.ark";
import "timeout_refund.ark";
contract Escrow(
  pubkey partyAPk, pubkey partyBPk, pubkey oraclePk, bytes32 oracleMessageHash,
  ScriptPubKey partyAScript, ScriptPubKey partyBScript, int amount, int timeoutAt
) is MutualExit(partyAPk, partyBPk), TimeoutRefund(partyAScript, timeoutAt) {
  override function complete(bytes32 oracleMsg, signature oracleSig) {
    require(sha256(oracleMsg) == oracleMessageHash, "unexpected attestation");
    require(checkSigFromStack(oracleSig, oraclePk, oracleMsg), "invalid oracle signature");
    require(tx.outputs[0].value >= amount, "party B underpaid");
    require(tx.outputs[0].script == partyBScript, "output 0 not party B");
  }
  override function settle(signature aSig, signature bSig) {
    require(checkSig(aSig, partyAPk));
    require(checkSig(bSig, partyBPk));
    require(tx.outputs[0].value >= amount, "party B underpaid");
  }
}
"#;

fn files(sources: &[(&str, &str)]) -> BTreeMap<String, String> {
    sources
        .iter()
        .map(|(path, source)| (path.to_string(), source.to_string()))
        .collect()
}

fn compile(sources: &[(&str, &str)]) -> Result<ContractJson, String> {
    project(sources[0].0, sources).map_err(|error| error.to_string())
}

fn escrow(escrow: &str) -> Result<ContractJson, String> {
    compile(&[
        ("escrow.ark", escrow),
        ("mutual_exit.ark", MUTUAL_EXIT),
        ("timeout_refund.ark", TIMEOUT_REFUND),
    ])
}

#[test]
fn escrow_inherits_its_spend_paths_in_walk_order() {
    let output = escrow(ESCROW).unwrap();
    let groups: Vec<_> = output.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(groups, ["cancel", "complete", "settle", "unilateral"]);
    let parameters: Vec<_> = output.parameters.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        parameters,
        [
            "partyAPk",
            "partyBPk",
            "oraclePk",
            "oracleMessageHash",
            "partyAScript",
            "partyBScript",
            "amount",
            "timeoutAt"
        ]
    );
    assert_eq!(
        leaf_asm(&output, "unilateral", "unilateral"),
        "<OPERATOR_EXIT_DELAY> OP_CHECKSEQUENCEVERIFY OP_DROP <partyAPk> OP_CHECKSIGVERIFY <partyBPk> OP_CHECKSIG"
    );
    assert_eq!(
        witness_names(&output, "unilateral", "unilateral"),
        ["aSig", "bSig"]
    );
    let cancel = arkade_asm(&output, "cancel");
    assert!(cancel.contains("<timeoutAt> OP_CHECKTIME"), "{cancel}");
    assert!(cancel.contains("<partyAScript.program>"), "{cancel}");
    // The override replaces the inherited body.
    let settle = arkade_asm(&output, "settle");
    assert!(
        settle.contains("<partyAPk> OP_CHECKSIGVERIFY")
            && settle.contains("<partyBPk> OP_CHECKSIGVERIFY")
            && settle.contains("<amount>"),
        "{settle}"
    );
    let json = serde_json::to_string(&output.functions).unwrap();
    for base in ["keyA", "keyB", "refundScript"] {
        assert!(!json.contains(&format!("<{base}")), "{base}: {json}");
    }
}

#[test]
fn escrow_inherited_members_stay_in_their_files() {
    let files = files(&[
        ("escrow.ark", ESCROW),
        ("mutual_exit.ark", MUTUAL_EXIT),
        ("timeout_refund.ark", TIMEOUT_REFUND),
    ]);
    let analysis = analyze("escrow.ark", &files);
    let symbols = analysis.symbols();
    let defined = |file: &str, name: &str| {
        let definitions = symbols.definitions();
        definitions.iter().any(|d| d.file == file && d.name == name)
    };
    assert!(defined("mutual_exit.ark", "unilateral") && defined("timeout_refund.ark", "cancel"));
    for inherited in ["unilateral", "cancel", "refundScript"] {
        assert!(!defined("escrow.ark", inherited), "{inherited}");
    }
    let debug = analysis.compile(Default::default()).unwrap().debug_info();
    // An inherited function's statements are in another file, so the map leaves them out.
    assert_eq!(
        debug["functions"]["cancel"]["sourceMap"],
        serde_json::json!([])
    );
    let complete = &debug["functions"]["complete"]["sourceMap"];
    assert_eq!(complete[0]["message"], "unexpected attestation");
    // An abstract contract is checked on its own, declarations included.
    for abstract_file in ["mutual_exit.ark", "timeout_refund.ark"] {
        assert_eq!(check(abstract_file, &files), vec![], "{abstract_file}");
    }
    let error = compile_sources("timeout_refund.ark", &files)
        .unwrap_err()
        .to_string();
    assert!(error.contains("not an abstract contract"), "{error}");
}

#[test]
fn the_analyzed_contract_lists_only_its_own_members() {
    let files = files(&[
        ("escrow.ark", ESCROW),
        ("mutual_exit.ark", MUTUAL_EXIT),
        ("timeout_refund.ark", TIMEOUT_REFUND),
    ]);
    let analysis = analyze("escrow.ark", &files);
    let contract = analysis.contract().expect("analyzed");
    let names: Vec<_> = contract.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["complete", "settle"]);
    assert!(contract.tapscripts.is_empty());
    let text = |span: Span| &ESCROW[span.start..span.end];
    for function in &contract.functions {
        assert_eq!(text(function.span), function.name);
        let declaration = text(function.declaration);
        let header = format!("function {}(", function.name);
        assert!(declaration.contains(&header) && declaration.ends_with('}'));
    }
    let statement = &contract.functions[1].statements[0].statement;
    assert!(matches!(statement, Statement::Require(_)));
}

const ROOT: &str = "abstract contract Root(pubkey owner) {
  function spend(signature sig) { require(checkSig(sig, owner)); }
}";
const LEFT: &str = "import \"root.ark\";
abstract contract Left(pubkey l) is Root {
  function west(signature sig) { require(checkSig(sig, l)); }
}";
const RIGHT: &str = "import \"root.ark\";
abstract contract Right(pubkey r) is Root {
  function east(signature sig) { require(checkSig(sig, r)); }
}";
const DIAMOND: &str = "import \"root.ark\"; import \"left.ark\"; import \"right.ark\";
contract Main(pubkey a, pubkey b, pubkey c) is Left(b), Right(c), Root(a) {}";

fn diamond(main: &str, left: &str) -> Result<ContractJson, String> {
    compile(&[
        ("main.ark", main),
        ("root.ark", ROOT),
        ("left.ark", left),
        ("right.ark", RIGHT),
    ])
}

#[test]
fn a_diamond_inherits_its_shared_base_once() {
    let output = diamond(DIAMOND, LEFT).unwrap();
    let groups: Vec<_> = output.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(groups, ["spend", "west", "east"]);
    for (group, key) in [("spend", "<a>"), ("west", "<b>"), ("east", "<c>")] {
        assert!(arkade_asm(&output, group).contains(key), "{group}");
    }
    for (main, left, message) in [
        (
            DIAMOND.replace(", Root(a)", ", Root"),
            LEFT,
            "base 'Root' is never bound; pass its arguments, as in `Root(...)`",
        ),
        (
            DIAMOND.to_string(),
            &LEFT.replace("is Root", "is Root(l)"),
            "base 'Root' is bound more than once",
        ),
        (
            DIAMOND.replace("is Left(b)", "is Root(a), Left(b)"),
            LEFT,
            "'Root' is extended twice",
        ),
        // Only a directly imported contract can be named.
        (
            "import \"left.ark\"; contract Main(pubkey a, pubkey b) is Left(b), Root(a) {}".into(),
            LEFT,
            "unknown contract 'Root'; import its defining file",
        ),
    ] {
        let error = diamond(&main, left).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

const DELAYED: &str = "abstract contract Delayed(pubkey owner, int delay) {
  function exit(signature sig) tapscript {
    require(older(delay));
    require(checkSig(sig, owner));
  }
  function spend(signature sig, int n) {
    require(checkSig(sig, owner));
    require(n >= delay);
  }
}";

#[test]
fn a_constant_or_literal_argument_replaces_the_base_parameter() {
    let delayed = |main: &str| {
        let config = "library Config { const int DELAY = 144; }";
        // An abstract contract may bind its own base, through its own parameters.
        let mid =
            "import \"delayed.ark\"; abstract contract Mid(pubkey key) is Delayed(key, 144) {}";
        let sources = [
            ("main.ark", main),
            ("delayed.ark", DELAYED),
            ("config.ark", config),
            ("mid.ark", mid),
        ];
        let output = compile(&sources).unwrap();
        // The literal makes `older(delay)` a raw sequence; `Mid` reads `key` by passing it on.
        let [warning]: [_; 1] = check("main.ark", &files(&sources)).try_into().unwrap();
        assert_eq!(
            warning.code.as_deref(),
            Some("timelock-without-unit"),
            "{main}"
        );
        output
    };
    let literal = delayed(
        "import \"delayed.ark\"; contract Main(pubkey owner) is Delayed(owner, blocks144) { const int blocks144 = 144; }",
    );
    assert_eq!(
        leaf_asm(&literal, "exit", "exit"),
        "144 OP_CHECKSEQUENCEVERIFY OP_DROP <owner> OP_CHECKSIG"
    );
    assert!(arkade_asm(&literal, "spend").contains("144"));
    let parameters: Vec<_> = literal.parameters.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(parameters, ["owner"]);
    for main in [
        "import \"delayed.ark\"; contract Main(pubkey owner) is Delayed(owner, 144) {}",
        "import \"delayed.ark\"; contract Main(pubkey owner) is Delayed(owner, 12 * 12) {}",
        "import \"delayed.ark\"; import \"config.ark\"; contract Main(pubkey owner) is Delayed(owner, Config.DELAY) {}",
        "import \"mid.ark\"; contract Main(pubkey owner) is Mid(owner) {}",
    ] {
        assert_eq!(
            serde_json::to_value(&delayed(main).functions).unwrap(),
            serde_json::to_value(&literal.functions).unwrap(),
            "{main}"
        );
    }
}

#[test]
fn a_diagnostic_in_an_inherited_body_is_located_in_its_file() {
    let main = "import \"delayed.ark\";\ncontract Main(pubkey owner) is Delayed(owner, 144) {}";
    let sources = files(&[("main.ark", main), ("delayed.ark", DELAYED)]);
    // The literal makes the inherited `older(delay)` a raw sequence.
    let [warning]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(warning.code.as_deref(), Some("timelock-without-unit"));
    assert_eq!(warning.file, "delayed.ark");
    let span = warning.span.unwrap();
    assert_eq!(&DELAYED[span.start..span.end], "exit");
    // The compiled file's levels apply to what it inherits.
    let mut levels = Levels::default();
    levels
        .set_named("timelock-without-unit", Level::Deny)
        .unwrap();
    let [denied]: [_; 1] = analyze("main.ark", &sources)
        .compile_with(Default::default(), &levels)
        .unwrap_err()
        .try_into()
        .unwrap();
    assert_eq!(
        (denied.severity, denied.file.as_str()),
        (Severity::Error, "delayed.ark")
    );

    // An error the merge causes is in the inherited body too: here the argument makes the
    // inherited leaf's timelock negative.
    let negative = main.replace("Delayed(owner, 144)", "Delayed(owner, -1)");
    let sources = files(&[("main.ark", &negative), ("delayed.ark", DELAYED)]);
    let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(
        (error.severity, error.file.as_str()),
        (Severity::Error, "delayed.ark")
    );
    let span = error.span.unwrap();
    assert_eq!(&DELAYED[span.start..span.end], "exit");
    let message = compile_sources("main.ark", &sources)
        .unwrap_err()
        .to_string();
    assert!(
        message.starts_with("delayed.ark: validation error: line 2, column 12: "),
        "{message}"
    );
}

#[test]
fn an_inherited_body_resolves_names_in_its_own_file() {
    // A base's constant does not reach another base's body.
    let a = "abstract contract A(pubkey ka) {
  function pay(signature s, int fee) { require(checkSig(s, ka)); require(tx.outputs[0].value >= fee); }
}";
    let b = "abstract contract B(pubkey kb) {
  const int fee = 9;
  function take(signature s, int v) { require(checkSig(s, kb)); require(v > fee); }
}";
    let main =
        "import \"a.ark\"; import \"b.ark\"; contract M(pubkey x, pubkey y) is A(x), B(y) {}";
    let output = compile(&[("main.ark", main), ("a.ark", a), ("b.ark", b)]).unwrap();
    assert_eq!(output.functions.len(), 2);
    // The argument replacing a base parameter is never captured by a local or helper parameter
    // of the body.
    let root = "abstract contract Root(pubkey owner) {
  function spend(signature sig, int n) {
    require(checkSig(sig, owner));
    int total = n;
    require(positive(total));
  }
  private function positive(int amount) bool { return amount > 0; }
}";
    let main = "import \"root.ark\"; contract M(pubkey amount, pubkey total) is Root(amount) {
  function other(signature s) { require(checkSig(s, total)); }
}";
    let output = compile(&[("main.ark", main), ("root.ark", root)]).unwrap();
    let spend = arkade_asm(&output, "spend");
    assert!(spend.contains("<amount> OP_CHECKSIGVERIFY"), "{spend}");
    let flat = "contract M(pubkey owner, pubkey total) {
  function spend(signature sig, int n) {
    require(checkSig(sig, owner));
    int sum = n;
    require(positive(sum));
  }
  private function positive(int value) bool { return value > 0; }
  function other(signature s) { require(checkSig(s, total)); }
}";
    let flat = compile(&[("main.ark", flat)]).unwrap();
    assert_eq!(output.code_hash, flat.code_hash);
}

#[test]
fn a_constructor_parameter_cannot_share_a_name_with_an_inherited_input() {
    let root = "abstract contract Root(pubkey owner) {
  function spend(signature sig, int amount) { require(checkSig(sig, owner)); require(amount > 0); }
  function exit(signature k) tapscript { require(older(operatorExitDelay)); require(checkSig(k, owner)); }
  private function g(signature gs) { require(checkSig(gs, owner)); }
  function t(signature ts) tapscript { require(checkSig(ts, tweak(operator, g))); }
}";
    for (parameter, message) in [
        (
            "amount",
            "constructor parameter 'amount' shadows input 'amount' of function 'spend', inherited from 'Root' (root.ark)",
        ),
        (
            "k",
            "constructor parameter 'k' shadows input 'k' of tapscript 'exit', inherited from 'Root' (root.ark)",
        ),
        // A private function a kept tapscript tweaks to lists its inputs in the artifact.
        (
            "gs",
            "constructor parameter 'gs' shadows input 'gs' of private function 'g', inherited from 'Root' (root.ark)",
        ),
    ] {
        let main = format!("import \"root.ark\"; contract M(pubkey {parameter}) is Root({parameter}) {{}}");
        let sources = files(&[("main.ark", &main), ("root.ark", root)]);
        let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
        assert_eq!((error.file.as_str(), error.message.as_str()), ("main.ark", message));
        let span = error.span.unwrap();
        assert_eq!(&main[span.start..span.end], parameter);
    }
}

#[test]
fn no_diagnostic_shows_how_inherited_names_are_kept_apart() {
    // Each local and helper parameter here is also a parameter of the contract extending it.
    let indexed = "abstract contract B(pubkey owner, int a, int idx) {
  function f(signature sig) {
    require(checkSig(sig, owner));
    int[2] k = [a, a + 1];
    require(k[idx] > 0);
  }
}";
    let linted = "abstract contract B(pubkey owner, int a) {
  function g(signature sig) {
    require(checkSig(sig, owner));
    int unused = 1;
    require(check(a));
  }
  private function check(int a2) bool { return a2 == a2; }
}";
    let mut texts = Vec::new();
    for (base, main) in [
        (
            indexed,
            "import \"b.ark\"; contract M(pubkey owner, int k) is B(owner, k, 5) {}",
        ),
        (
            linted,
            "import \"b.ark\"; contract M(pubkey owner, int unused, int a2) is B(owner, unused) {
  function h(signature s) { require(checkSig(s, owner) && a2 > 0); }
}",
        ),
    ] {
        let sources = files(&[("main.ark", main), ("b.ark", base)]);
        texts.extend(check("main.ark", &sources).into_iter().map(|d| d.message));
        texts.push(
            compile_sources("main.ark", &sources)
                .unwrap_err()
                .to_string(),
        );
    }
    for expected in [
        "array index '5' is out of range for 'k[2]'",
        "variable 'unused' in function 'g' is never used",
        "both sides of this comparison are the same",
    ] {
        assert!(
            texts.iter().any(|t| t.contains(expected)),
            "{expected}: {texts:?}"
        );
    }
    for text in &texts {
        assert!(text.is_ascii() && !text.contains("''"), "{text}");
    }
}

#[test]
fn a_base_argument_meets_the_checks_of_the_builtins_it_reaches() {
    let renewal = "abstract contract B(int window) {
  batchable function renew() { requireRenewal(window); }
}";
    let main = "import \"b.ark\"; contract M() is B(0) {}";
    let sources = files(&[("main.ark", main), ("b.ark", renewal)]);
    let error = compile_sources("main.ark", &sources)
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("b.ark: ")
            && error.contains("requireRenewal window must be at least 1, got 0"),
        "{error}"
    );
    let keyed = "abstract contract K(pubkey key) {
  function exit(signature s) tapscript {
    require(older(operatorExitDelay));
    require(checkSig(s, key));
  }
}";
    let wide = format!("0x02{}", "ef".repeat(32));
    let main = format!("import \"k.ark\"; contract M() is K({wide}) {{}}");
    let error = compile(&[("main.ark", &main), ("k.ark", keyed)]).unwrap_err();
    assert!(
        error.starts_with("k.ark: ")
            && error.contains(&format!(
                "key {wide} is 33 bytes; tapscript keys are 32-byte"
            )),
        "{error}"
    );
    // At the require that uses the key, in the file that wrote it.
    let sources = files(&[("main.ark", &main), ("k.ark", keyed)]);
    let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    let span = error.span.unwrap();
    assert_eq!(
        (error.file.as_str(), &keyed[span.start..span.end]),
        ("k.ark", "checkSig(s, key)")
    );
    // A literal argument is a literal to the checks that take only one.
    let asset = "abstract contract A(pubkey k, bytes32 t, int g) {
  function f(signature s) { require(checkSig(s, k)); require(!tx.outputs[0].assets.has({ txid: t, gidx: g })); }
}";
    let main = "import \"a.ark\"; contract M(pubkey o, bytes32 tt) is A(o, tt, 70000) {}";
    let error = compile(&[("main.ark", main), ("a.ark", asset)]).unwrap_err();
    assert!(
        error.starts_with("a.ark: ")
            && error.contains("asset id gidx 70000 is out of range 0 to 65535"),
        "{error}"
    );
}

#[test]
fn a_literal_cannot_replace_a_tweak_base() {
    let base = "abstract contract Base(pubkey enclave) {
  function f(signature sig) { require(checkSig(sig, enclave)); }
  function t(signature opSig, signature sig) tapscript {
    require(checkMultisig([operator, tweak(enclave, f)], [opSig, sig]));
  }
}";
    let key = "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    // Main's own `enclave` must not stand in for the base's.
    let main = format!("import \"base.ark\"; contract Main(pubkey enclave) is Base({key}) {{}}");
    let sources = files(&[("main.ark", &main), ("base.ark", base)]);
    let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(error.file, "base.ark");
    assert_eq!(
        error.message,
        format!("tweak base 'enclave' is bound to {key}, not to a constructor pubkey")
    );
    let span = error.span.unwrap();
    assert_eq!(&base[span.start..span.end], "t");
    let message = compile(&[("main.ark", &main), ("base.ark", base)]).unwrap_err();
    assert!(
        message.starts_with("base.ark: validation error: line 3, column 12: tweak base 'enclave'"),
        "{message}"
    );
}

#[test]
fn a_declaration_binds_no_names() {
    let base = "abstract contract Base() {
  virtual function pay(signature sig, int amount);
  virtual function exit(signature owner) tapscript;
}";
    let mid = "import \"base.ark\";
abstract contract Mid(pubkey owner, int amount) is Base {
  function refund(signature s) { require(checkSig(s, owner)); require(tx.outputs[0].value >= amount); }
}";
    let main = "import \"mid.ark\";
contract Main(pubkey o, int a) is Mid(o, a) {
  override function pay(signature s, int value) { require(checkSig(s, o)); require(value >= a); }
  override function exit(signature sig) tapscript { require(older(operatorExitDelay)); require(checkSig(sig, o)); }
}";
    let sources = [("main.ark", main), ("mid.ark", mid), ("base.ark", base)];
    assert_eq!(check("mid.ark", &files(&sources)), vec![]);
    compile(&sources).unwrap();
}

#[test]
fn a_lint_in_an_inherited_body_is_reported_once() {
    let base = "abstract contract Base(pubkey owner) {
  function spend(signature sig, int x) {
    require(checkSig(sig, owner));
    require(x == x);
  }
}";
    let main = "import \"base.ark\"; contract Main(pubkey owner) is Base(owner) {}";
    let sources = files(&[("main.ark", main), ("base.ark", base)]);
    let [lint]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(lint.code.as_deref(), Some("self-comparison"));
    assert_eq!(lint.file, "base.ark");
    assert_eq!(check("base.ark", &sources).len(), 1);

    // A contract's attributes cover its members wherever they are inherited, and the inheriting
    // contract's cover everything it compiles.
    let allowed = format!("@allow(self-comparison, \"a test\")\n{base}");
    let sources = files(&[("main.ark", main), ("base.ark", &allowed)]);
    assert_eq!(check("main.ark", &sources), vec![]);
    let denied = main.replace("contract Main", "@deny(self-comparison)\ncontract Main");
    let sources = files(&[("main.ark", &denied), ("base.ark", base)]);
    let [lint]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(
        (lint.severity, lint.file.as_str()),
        (Severity::Error, "base.ark")
    );
    // What the compiled contract allows in a body it inherits is not reported from the base.
    let allows = main.replace(
        "contract Main",
        "@allow(self-comparison, \"on purpose\")\ncontract Main",
    );
    let sources = files(&[("main.ark", &allows), ("base.ark", base)]);
    assert_eq!(check("main.ark", &sources), vec![]);
    // A base's `@expect` is about its own text, such as a parameter its extender binds.
    let expects = "@expect(unused-parameter, \"reserved for a later version\")
abstract contract Base(pubkey owner, int reserved) {
  function spend(signature sig) { require(checkSig(sig, owner)); }
}";
    let main = "import \"base.ark\"; contract Main(pubkey owner) is Base(owner, 5) {}";
    let sources = files(&[("main.ark", main), ("base.ark", expects)]);
    assert_eq!(check("base.ark", &sources), vec![]);
    assert_eq!(check("main.ark", &sources), vec![]);
    // Once also where the extender's names spell the finding.
    let keyed = "abstract contract Base(pubkey k) {
  function t(signature a, signature b) tapscript { require(older(operatorExitDelay)); require(checkMultisig([k, k], [a, b])); }
}";
    let main = "import \"base.ark\"; contract Main(pubkey o) is Base(o) {}";
    let sources = files(&[("main.ark", main), ("base.ark", keyed)]);
    let [lint]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(lint.code.as_deref(), Some("duplicate-multisig-key"));
    assert!(
        lint.message.contains("lists 'o' more than once"),
        "{}",
        lint.message
    );
    // Two keys the base writes apart are one when the extender binds both to one parameter.
    let bound = "abstract contract Base(pubkey k1, pubkey k2) {
  function t(signature a, signature b, signature c) tapscript { require(checkMultisig([k1, k2, operator], [a, b, c])); }
}";
    let main = "import \"base.ark\"; contract Main(pubkey o) is Base(o, o) {}";
    let sources = files(&[("main.ark", main), ("base.ark", bound)]);
    let [lint]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert!(
        lint.message.contains("lists 'o' more than once"),
        "{}",
        lint.message
    );
    // Two findings of one file at one place are two.
    let shared = "abstract contract Base() {
  private function pay() { require(tx.outputs[0].value >= 100); }
  function f1() { require(tx.numInputs == 1); pay(); }
  function f2() { require(tx.numInputs == 2); pay(); }
}";
    let main = "import \"base.ark\"; contract Main() is Base {}";
    let sources = files(&[("main.ark", main), ("base.ark", shared)]);
    let lints = check("main.ark", &sources);
    let unchecked = |d: &&Diagnostic| d.code.as_deref() == Some("output-script-unchecked");
    assert_eq!(lints.iter().filter(unchecked).count(), 2, "{lints:?}");
}

#[test]
fn an_inherited_body_keeps_the_imports_of_its_file() {
    let fees = "library Fees { function atLeast(int value, int minimum) { require(value >= minimum, \"fee too low\"); } }";
    let child = "contract Child(pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";
    let types = "struct Cap { int maximum; }";
    let paid = "import \"fees.ark\"; import \"child.ark\"; import \"types.ark\";
abstract contract Paid(pubkey owner, int fee) {
  function pay(signature sig) {
    require(checkSig(sig, owner));
    Fees.atLeast(tx.outputs[0].value, fee);
    Cap cap = Cap { maximum: fee * 2 };
    require(tx.outputs[0].value <= cap.maximum);
    require(tx.outputs[0].script == new Child(owner));
  }
}";
    let main =
        "import \"paid.ark\"; contract Main(pubkey owner, int price) is Paid(owner, price) {}";
    let sources = |main: &str| {
        compile(&[
            ("main.ark", main),
            ("paid.ark", paid),
            ("fees.ark", fees),
            ("child.ark", child),
            ("types.ark", types),
        ])
    };
    let output = sources(main).unwrap();
    let pay = arkade_asm(&output, "pay");
    assert!(
        pay.contains("<price>") && pay.contains("<CONTRACT:Child(<owner>)>"),
        "{pay}"
    );
    assert!(output.contracts.contains_key("Child"));
    // The base's parameters are its own.
    let reads_base = main.replace(
        "{}",
        "{ function spend(signature sig) { require(checkSig(sig, owner)); require(fee > 0); } }",
    );
    let error = sources(&reads_base).unwrap_err();
    assert!(
        error.contains("main.ark") && error.contains("'fee'"),
        "{error}"
    );
}

#[test]
fn a_dependency_error_is_located_at_an_instantiation_the_contract_compiles() {
    let base = "import \"other.ark\"; abstract contract Base(pubkey k) {
  virtual private function paysOther() bool { return tx.outputs[0].script == new Other(k); }
  function g(signature s) { require(checkSig(s, k)); }
}";
    let main = |spend: &str| {
        format!("import \"base.ark\"; import \"other.ark\"; contract Main(pubkey o) is Base(o) {{\n  function spend(signature s) {{ require(checkSig(s, o)); {spend} }}\n}}")
    };
    for (spend, file, at) in [
        // The helper is never called, so only the spend path compiles `Other`.
        (
            "require(tx.outputs[0].script == new Other(o));",
            "main.ark",
            "new Other(o)",
        ),
        ("require(paysOther());", "base.ark", "new Other(k)"),
    ] {
        let main = main(spend);
        let sources = files(&[
            ("main.ark", &main),
            ("base.ark", base),
            ("other.ark", "contract Other(pubkey owner) {}"),
        ]);
        let diagnostics = check("main.ark", &sources);
        let error = (diagnostics.iter())
            .find(|d| d.severity == Severity::Error)
            .unwrap();
        assert!(
            error
                .message
                .contains("contract 'Other' does not compile on its own"),
            "{error:?}"
        );
        let source = if file == "main.ark" {
            main.as_str()
        } else {
            base
        };
        let span = error.span.unwrap();
        assert_eq!(
            (error.file.as_str(), &source[span.start..span.end]),
            (file, at)
        );
    }
}

#[test]
fn an_importer_calls_a_static_helper_as_the_contract_resolves_its_callees() {
    let base = "abstract contract Base(pubkey k) {
  virtual static function h(int x) int { return x + 1; }
  virtual static function f(int x) int { return h(x) * 2; }
  static function p(int x) int { return x - 3; }
  virtual static function q(int x) int { return p(x); }
  function spendB(signature s) { require(checkSig(s, k)); }
}";
    let extending = |modifier: &str, name: &str| {
        format!(
            "import \"base.ark\"; {modifier}contract {name}(pubkey o) is Base(o) {{
  override static function h(int x) int {{ return x + 9; }}
  static function g(int x) int {{ return f(x) + q(x); }}
  function spend(signature s) {{ require(checkSig(s, o)); }}
}}"
        )
    };
    let user = "import \"child.ark\"; import \"mid.ark\"; contract User(pubkey u) {
  function a(signature s, int x) { require(checkSig(s, u)); require(Child.g(x) > 5); }
  function b(signature s, int x) { require(checkSig(s, u)); require(Mid.g(x) > 5); }
}";
    let output = compile(&[
        ("user.ark", user),
        ("child.ark", &extending("", "Child")),
        ("mid.ark", &extending("abstract ", "Mid")),
        ("base.ark", base),
    ])
    .unwrap();
    // `f` runs the override of `h`, and `q` the helper that stays in Base's file.
    let calls = "OP_DUP OP_9 OP_ADD OP_2 OP_MUL OP_SWAP OP_3 OP_SUB OP_ADD OP_5 OP_GREATERTHAN";
    for function in ["a", "b"] {
        let asm = arkade_asm(&output, function);
        assert!(asm.contains(calls), "{function}: {asm}");
    }
}

#[test]
fn a_base_body_calls_a_helper_its_extender_implements() {
    let guarded = "abstract contract Guarded(pubkey owner) {
  virtual private function allowed(int value) bool;
  function spend(signature sig, int value) {
    require(checkSig(sig, owner));
    require(allowed(value));
  }
}";
    let main = "import \"guarded.ark\";
contract Main(pubkey owner, int limit) is Guarded(owner) {
  override private function allowed(int value) bool { return value <= limit; }
}";
    let output = compile(&[("main.ark", main), ("guarded.ark", guarded)]).unwrap();
    assert!(arkade_asm(&output, "spend").contains("<limit>"));
    let sources = files(&[("guarded.ark", guarded)]);
    assert_eq!(check("guarded.ark", &sources), vec![]);
    // The extender names inherited constants and helpers unqualified.
    let constant = guarded.replace("{\n  virtual", "{\n  const int CAP = 9;\n  virtual");
    let uses = main.replace(
        "{\n  override",
        "{\n  function check(int value) { require(allowed(value) && value < CAP); }\n  override",
    );
    let output = compile(&[("main.ark", &uses), ("guarded.ark", &constant)]).unwrap();
    let check = arkade_asm(&output, "check");
    assert!(
        check.contains("<limit>") && check.contains("OP_9 OP_LESSTHAN"),
        "{check}"
    );
}

#[test]
fn a_path_may_require_through_a_helper_without_a_body() {
    let delegating = "abstract contract A() {
  virtual private function check(signature s);
  function spend(signature s) { check(s); }
}";
    let main = "import \"a.ark\";
contract M(pubkey k) is A {
  override private function check(signature s) { require(checkSig(s, k)); }
}";
    let sources = [("main.ark", main), ("a.ark", delegating)];
    assert_eq!(check("a.ark", &files(&sources)), vec![]);
    let flat = "contract M(pubkey k) {
  private function check(signature s) { require(checkSig(s, k)); }
  function spend(signature s) { check(s); }
}";
    let flat = compile(&[("main.ark", flat)]).unwrap();
    assert_eq!(compile(&sources).unwrap().code_hash, flat.code_hash);
    // An abstract contract between the body and the call sees only a declaration.
    let root = "abstract contract Root(pubkey k) {
  virtual private function check(signature s) { require(checkSig(s, k)); }
}";
    let mid = "import \"root.ark\"; abstract contract Mid() is Root { function spend(signature s) { check(s); } }";
    let main = "import \"mid.ark\"; import \"root.ark\"; contract M(pubkey k) is Mid, Root(k) {}";
    let sources = [("main.ark", main), ("mid.ark", mid), ("root.ark", root)];
    assert_eq!(compile(&sources).unwrap().code_hash, flat.code_hash);
    // The merged body is checked as written.
    let unchecked = root.replace(
        "require(checkSig(s, k));",
        "if (checkSig(s, k)) { return; }",
    );
    let error = compile(&[
        ("main.ark", main),
        ("mid.ark", mid),
        ("root.ark", &unchecked),
    ])
    .unwrap_err();
    assert!(
        error.contains("mid.ark") && error.contains("has a spending path with no require()"),
        "{error}"
    );
}

#[test]
fn a_lint_does_not_judge_a_helper_without_a_body() {
    let guarded = "abstract contract G() {
  virtual private function authorized(signature s) bool;
  function spend(signature sig) { require(authorized(sig)); require(tx.outputs[0].value >= 1); }
}";
    let main = "import \"g.ark\";
contract M(pubkey owner) is G {
  override private function authorized(signature s) bool { return checkSig(s, owner); }
}";
    let mid = "import \"g.ark\"; abstract contract Mid() is G {}";
    let sources = files(&[("main.ark", main), ("g.ark", guarded), ("mid.ark", mid)]);
    for file in ["g.ark", "mid.ark", "main.ark"] {
        assert_eq!(check(file, &sources), vec![], "{file}");
    }
    // The merged body is linted as written.
    let unsigned = main.replace("return checkSig(s, owner);", "return size(s) == 64;");
    let sources = files(&[("main.ark", &unsigned), ("g.ark", guarded)]);
    let lints = check("main.ark", &sources);
    let unpinned = |d: &&Diagnostic| d.code.as_deref() == Some("output-script-unchecked");
    assert_eq!(lints.iter().filter(unpinned).count(), 1, "{lints:?}");
}

#[test]
fn a_call_in_an_inherited_body_runs_the_body_the_extender_keeps() {
    let base = "abstract contract B(pubkey k) {
  virtual private function g(int x) bool;
  virtual private function h(int x) bool { return g(x); }
  function f(signature s, int x) {
    require(checkSig(s, k));
    for (i) in 0..100 { require(h(x + i)); }
  }
}";
    let error = |g: &str| {
        let main = format!("import \"b.ark\"; contract M(pubkey k) is B(k) {{\n  {g}\n}}");
        let sources = files(&[("main.ark", &main), ("b.ark", base)]);
        let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
        (error.file, error.message)
    };
    let recursive = error("override private function g(int x) bool { return h(x); }");
    assert_eq!(
        recursive,
        (
            "main.ark".into(),
            "recursive function call: g -> h -> g".into()
        )
    );
    let looping =
        "override private function g(int x) bool { for (i) in 0..101 { require(x != i); } return true; }";
    let (file, message) = error(looping);
    assert!(
        file == "b.ark" && message.contains("loop unrolls 10100 iterations"),
        "{file}: {message}"
    );
}

#[test]
fn an_own_binding_cannot_shadow_an_inherited_constant() {
    let base = "abstract contract A(pubkey k) {
  const int LIMIT = 5;
  const bytes32 H = 0x0000000000000000000000000000000000000000000000000000000000000001;
  function f(signature s) { require(checkSig(s, k)); }
}";
    for (own, message) in [
        (
            "function g(signature s) { int LIMIT = tx.inputs[0].value; require(checkSig(s, o)); require(tx.outputs[0].value >= LIMIT); }",
            "binding 'LIMIT' in function 'g' shadows an in-scope binding",
        ),
        (
            "function g(signature s, int LIMIT) { require(checkSig(s, o)); require(tx.outputs[0].value >= LIMIT); }",
            "parameter 'LIMIT' in function 'g' shadows constant 'LIMIT'",
        ),
        (
            "function t(signature s, bytes32 H) tapscript { require(older(operatorExitDelay)); require(checkSig(s, o)); }",
            "input 'H' in tapscript 't' shadows constant 'H'",
        ),
    ] {
        let main = format!("import \"a.ark\"; contract M(pubkey o) is A(o) {{ {own} }}");
        let error = compile(&[("main.ark", &main), ("a.ark", base)]).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn a_private_function_has_its_own_script_where_a_kept_tapscript_tweaks_it() {
    let tweaked = "abstract contract A(pubkey k) {
  virtual private function g(signature s) { require(checkSig(s, k)); }
  function t(signature s) tapscript { require(checkSig(s, tweak(operator, g))); }
}";
    let declared = "abstract contract A(pubkey k) {
  virtual private function g(signature s);
  function t(signature s) tapscript { require(checkSig(s, tweak(operator, g))); }
}";
    for (base, g, message) in [
        (
            tweaked,
            "override private function g(signature s) { if (tx.numInputs == 1) { require(checkSig(s, o)); } }",
            "function 'g' has a spending path with no require()",
        ),
        (
            declared,
            "override private function g(signature s) { if (tx.numInputs == 1) { require(checkSig(s, o)); } }",
            "function 'g' has a spending path with no require()",
        ),
        (
            tweaked,
            "override private function g(signature s) { require(checkSig(s, o)); return; }",
            "return is only allowed in private functions that no tapscript tweaks a key to: 'g'",
        ),
    ] {
        let main = format!("import \"a.ark\"; contract M(pubkey o) is A(o) {{ {g} }}");
        let error = compile(&[("main.ark", &main), ("a.ark", base)]).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
    // Another contract's tapscript gives the body no script of its own here.
    let base = "abstract contract A(pubkey k) {
  virtual private function check(signature s);
  virtual private function g(signature s) { check(s); }
  function f(signature s) { require(checkSig(s, k)); g(s); }
}";
    let tweaking = "import \"a.ark\"; contract M1(pubkey x) is A(x) {
  override private function check(signature s) { require(checkSig(s, x)); }
  function t(signature s) tapscript { require(checkSig(s, tweak(operator, g))); }
}";
    let plain = "import \"a.ark\"; contract M2(pubkey x) is A(x) {
  override private function check(signature s) { if (tx.numInputs == 1) { require(checkSig(s, x)); } }
}";
    let both = "import \"m1.ark\"; import \"m2.ark\"; contract E(pubkey x) {
  function spend(signature s) { require(checkSig(s, x)); require(tx.outputs[0].script == new M1(x)); require(tx.outputs[1].script == new M2(x)); }
}";
    let sources = [
        ("e.ark", both),
        ("m1.ark", tweaking),
        ("m2.ark", plain),
        ("a.ark", base),
    ];
    compile(&sources).unwrap();
}

#[test]
fn overrides_declarations_and_bindings_follow_the_rules() {
    for (from, to, message) in [
        (
            "override function complete(",
            "function completed(",
            "function 'complete' declared in 'TimeoutRefund' (timeout_refund.ark) has no body",
        ),
        (
            "override function settle",
            "function settle",
            "function 'settle' overrides an inherited body or declaration; mark it `override`",
        ),
        (
            "override function complete",
            "function complete",
            "function 'complete' overrides an inherited body or declaration; mark it `override`",
        ),
        (
            "override function settle",
            "override function settles",
            "function 'settles' is marked `override` but inherits no body or declaration to override",
        ),
        (
            "function complete(bytes32 oracleMsg",
            "function complete(bytes oracleMsg",
            "function 'complete' takes (bytes, signature) in 'Escrow' but (bytes32, signature) in 'TimeoutRefund'",
        ),
        (
            "is MutualExit(partyAPk, partyBPk)",
            "is MutualExit(partyAPk)",
            "base 'MutualExit' expects 2 arguments, got 1",
        ),
        (
            "is MutualExit(partyAPk, partyBPk)",
            "is MutualExit(partyAPk, amount)",
            "base 'MutualExit' argument 'keyB' expects pubkey, got int",
        ),
        (
            "is MutualExit(partyAPk, partyBPk)",
            "is MutualExit(partyAPk, tx.inputs[0].value)",
            "base 'MutualExit' argument 'keyB' must be a constructor parameter, a constant or a literal",
        ),
        (
            "override function complete(",
            "const int cancel = 1;\n  override function complete(",
            "constant 'cancel' collides with function 'cancel' in 'TimeoutRefund'",
        ),
        (
            "override function complete(",
            "private function cancel() bool { return true; }\n  override function complete(",
            "'cancel' is both a function in 'TimeoutRefund' and a private function in 'Escrow'",
        ),
        (
            "override function complete(",
            "function placeholder() { require(tx.outputs[0].script == new MutualExit(partyAPk, partyBPk)); }\n  override function complete(",
            "abstract contract 'MutualExit' cannot be instantiated",
        ),
    ] {
        assert!(ESCROW.contains(from), "{from}");
        let error = escrow(&ESCROW.replacen(from, to, 1)).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn signatures_match_by_the_types_they_resolve_to() {
    let base = "import \"cap_a.ark\";
abstract contract A(pubkey k) {
  const int N = 2;
  virtual private function ok(Cap c, int[N] xs) bool;
  function f(signature s, int[2] xs) { require(checkSig(s, k)); require(ok(Cap { a: 1, b: 2 }, xs)); }
}";
    let main = |cap: &str| {
        format!(
            "import \"a.ark\"; import \"{cap}\"; contract M(pubkey o) is A(o) {{
  override private function ok(Cap c, int[2] xs) bool {{ return c.a == xs[0]; }}
}}"
        )
    };
    let cap_a = "struct Cap { int a; int b; }";
    let same = main("cap_a.ark");
    compile(&[("main.ark", &same), ("a.ark", base), ("cap_a.ark", cap_a)]).unwrap();
    // Another file's struct of one name is another type.
    let other = main("cap_b.ark");
    let error = compile(&[
        ("main.ark", &other),
        ("a.ark", base),
        ("cap_a.ark", cap_a),
        ("cap_b.ark", "struct Cap { int b; int a; }"),
    ])
    .unwrap_err();
    let message =
        "private function 'ok' takes (Cap, int[2]) bool in 'M' but (Cap, int[N]) bool in 'A'";
    assert!(error.contains(message), "{error}");
}

#[test]
fn a_qualified_call_runs_the_body_it_names() {
    let a = "abstract contract A(pubkey k) {
  virtual static function s(int x) { if (x > 0) { require(x < 10); } }
  function g(signature sig) { require(checkSig(sig, k)); }
}";
    let main = |f: &str| {
        format!(
            "import \"a.ark\"; contract M(pubkey o) is A(o) {{
  override static function s(int x) {{ require(x > 0); }}
  function f(int x) {{ {f} }}
}}"
        )
    };
    let unenforced = "function 'f' has a spending path with no require()";
    let error = compile(&[("main.ark", &main("A.s(x);")), ("a.ark", a)]).unwrap_err();
    assert!(error.contains(unenforced), "{error}");
    let output = compile(&[("main.ark", &main("s(x); A.s(x);")), ("a.ark", a)]).unwrap();
    let f = arkade_asm(&output, "f");
    assert!(
        f.contains("OP_0 OP_GREATERTHAN OP_DUP OP_VERIFY") && f.contains("OP_10 OP_LESSTHAN"),
        "{f}"
    );
    // No contract extending an abstract one replaces the body a qualified call names.
    let d =
        "import \"a.ark\"; abstract contract D(pubkey k) is A(k) { function f(int x) { A.s(x); } }";
    let sources = files(&[("d.ark", d), ("a.ark", a)]);
    let errors = check("d.ark", &sources);
    assert!(
        errors.iter().any(|e| e.message.contains(unenforced)),
        "{errors:?}"
    );
    // Within its own contract, a qualified call would name a body an extending contract may
    // replace.
    let own = a.replace(
        "function g(",
        "function h(int x) { A.s(x); }\n  function g(",
    );
    let error = compile(&[("main.ark", &main("s(x);")), ("a.ark", &own)]).unwrap_err();
    let message = "'A.s' names a virtual function of this contract, which a contract extending it may replace; call it as 's(...)'";
    assert!(
        error.contains("a.ark") && error.contains(message),
        "{error}"
    );
}

#[test]
fn bodies_from_unrelated_bases_need_an_override() {
    let a = "abstract contract A(pubkey ka) { virtual function f(signature s) { require(checkSig(s, ka)); } }";
    let b = "abstract contract B(pubkey kb) { virtual function f(signature s) { require(checkSig(s, kb)); } }";
    let declared = "abstract contract A(pubkey ka) { virtual function f(signature s); }";
    let main = "import \"a.ark\"; import \"b.ark\"; contract Main(pubkey x) is A(x), B(x) {}";
    let unresolved = "function 'f' is inherited along `is` paths from more than one base; override it in 'Main' with `override(A, B)`";
    let error = compile(&[("main.ark", main), ("a.ark", a), ("b.ark", b)]).unwrap_err();
    assert!(error.contains(unresolved), "{error}");
    // A body of one and a declaration of the other are overridden alike.
    let error = compile(&[("main.ark", main), ("a.ark", declared), ("b.ark", b)]).unwrap_err();
    assert!(error.contains(unresolved), "{error}");
    let resolved = main.replace(
        "{}",
        "{ override(A, B) function f(signature s) { require(checkSig(s, x)); } }",
    );
    compile(&[("main.ark", &resolved), ("a.ark", declared), ("b.ark", b)]).unwrap();
    // The list names the bases in any order, and the override is the body kept.
    let overriding = "import \"a.ark\"; import \"b.ark\";
contract Main(pubkey x, pubkey y) is A(x), B(y) {
  override(B, A) function f(signature s) { require(checkSig(s, y)); }
}";
    let output = compile(&[("main.ark", overriding), ("a.ark", a), ("b.ark", b)]).unwrap();
    assert_eq!(output.functions.len(), 1);
    let f = arkade_asm(&output, "f");
    assert!(f.contains("<y> OP_CHECKSIG") && !f.contains("<x>"), "{f}");
    // Passing `x` to `A` would read it only in the body `f` this override replaces.
    let sources = files(&[("main.ark", overriding), ("a.ark", a), ("b.ark", b)]);
    let [unused]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(
        (unused.file.as_str(), unused.message.as_str()),
        ("main.ark", "constructor parameter 'x' is never used")
    );
    let missing = "function 'f' is inherited along `is` paths from more than one base; mark it `override(A, B)`";
    for (list, message) in [
        ("override", missing),
        ("", missing),
        (
            "override(A, C)",
            "'C' is not one of the bases `override` names for function 'f'; mark it `override(A, B)`",
        ),
        (
            "override(A, B, C)",
            "'C' is not one of the bases `override` names for function 'f'; mark it `override(A, B)`",
        ),
        (
            "override(B)",
            "function 'f' also overrides 'A'; mark it `override(A, B)`",
        ),
        (
            "override(A, B, A)",
            "'A' is listed twice in the `override` of function 'f'",
        ),
    ] {
        let main = overriding.replace("override(B, A)", list);
        let sources = files(&[("main.ark", &main), ("a.ark", a), ("b.ark", b)]);
        let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
        assert_eq!(
            (error.file.as_str(), error.message.as_str()),
            ("main.ark", message),
            "{list}"
        );
        let span = error.span.unwrap();
        assert_eq!(&main[span.start..span.end], "f");
    }
    // A function inherited from a single base takes no list.
    let single = "import \"a.ark\"; contract Main(pubkey x) is A(x) {
  override(A) function f(signature s) { require(checkSig(s, x)); }
}";
    let error = compile(&[("main.ark", single), ("a.ark", a)]).unwrap_err();
    assert!(
        error.contains("function 'f' is not inherited along `is` paths from more than one base, so its `override` takes no list"),
        "{error}"
    );
    // An abstract contract extending both overrides it itself.
    let mid =
        "import \"a.ark\"; import \"b.ark\"; abstract contract Mid(pubkey k) is A(k), B(k) {}";
    let sources = files(&[("mid.ark", mid), ("a.ark", a), ("b.ark", b)]);
    let [error]: [_; 1] = check("mid.ark", &sources).try_into().unwrap();
    assert_eq!(
        error.message,
        "function 'f' is inherited along `is` paths from more than one base; override it in 'Mid' with `override(A, B)`"
    );
    let mid = mid.replace(
        "{}",
        "{ virtual override(A, B) function f(signature s) { require(checkSig(s, k)); } }",
    );
    let through = "import \"mid.ark\"; contract Main(pubkey x) is Mid(x) { override function f(signature s) { require(checkSig(s, x)); } }";
    let sources = [
        ("main.ark", through),
        ("mid.ark", &mid),
        ("a.ark", a),
        ("b.ark", b),
    ];
    assert_eq!(compile(&sources).unwrap().functions.len(), 1);
    assert_eq!(check("mid.ark", &files(&sources)), vec![]);
}

#[test]
fn an_override_lists_each_base_an_is_path_reaches_first() {
    let body = "abstract contract A(pubkey k) { virtual function f(signature s) { require(checkSig(s, k)); } }";
    let declared = "abstract contract A(pubkey k) { virtual function f(signature s); }";
    let side = |name: &str, base: &str, body: &str| {
        format!("import \"a.ark\"; abstract contract {name}(pubkey k) is {base} {{ {body} }}")
    };
    let over = "virtual override function f(signature s) { require(checkSig(s, k)); require(tx.numInputs == 1); }";
    let diamond = |a: &str, b: &str, c: &str, d: &str| {
        let main = format!(
            "import \"a.ark\"; import \"b.ark\"; import \"c.ark\"; contract D(pubkey x) is B(x), C(x) {{ {d} }}"
        );
        let (b, c) = (side("B", "A(k)", b), side("C", "A", c));
        compile(&[
            ("main.ark", &main),
            ("b.ark", &b),
            ("c.ark", &c),
            ("a.ark", a),
        ])
    };
    let own = |list: &str| format!("{list} function f(signature s) {{ require(checkSig(s, x)); }}");
    // Only `B` overrides `f`, and the path through `C` reaches `A`'s body or declaration.
    for a in [body, declared] {
        let error = diamond(a, over, "", "").unwrap_err();
        assert!(
            error.contains("function 'f' is inherited along `is` paths from more than one base; override it in 'D' with `override(A, B)`"),
            "{error}"
        );
        let error = diamond(a, over, "", &own("override")).unwrap_err();
        assert!(
            error.contains("function 'f' is inherited along `is` paths from more than one base; mark it `override(A, B)`"),
            "{error}"
        );
        let kept = arkade_asm(&diamond(a, over, "", &own("override(B, A)")).unwrap(), "f");
        assert!(!kept.contains("OP_INSPECTNUMINPUTS"), "{kept}");
    }
    // A base the list must name is imported where the list is written.
    let main = format!(
        "import \"b.ark\"; import \"c.ark\"; contract D(pubkey x) is B(x), C(x) {{ {} }}",
        own("override(A, B)")
    );
    let (b, c) = (side("B", "A(k)", over), side("C", "A", ""));
    let sources = [
        ("main.ark", &*main),
        ("b.ark", &b),
        ("c.ark", &c),
        ("a.ark", body),
    ];
    let error = compile(&sources).unwrap_err();
    assert!(
        error.contains("main.ark")
            && error.contains("unknown contract 'A'; import its defining file"),
        "{error}"
    );
    // Imported under another name, it is listed by that name.
    let main = main.replace(
        "import \"b.ark\";",
        "import \"a.ark\"; import { B as Bee } from \"b.ark\";",
    );
    let main = main.replace("is B(x)", "is Bee(x)");
    let error = compile(&[
        ("main.ark", &*main),
        ("b.ark", &b),
        ("c.ark", &c),
        ("a.ark", body),
    ])
    .unwrap_err();
    assert!(
        error.contains("'B' is not one of the bases `override` names for function 'f'"),
        "{error}"
    );
    // Both override it, and every path reaches `A` through one of them.
    let error = diamond(body, over, over, "").unwrap_err();
    assert!(
        error.contains("override it in 'D' with `override(B, C)`"),
        "{error}"
    );
    diamond(body, over, over, &own("override(C, B)")).unwrap();
    let error = diamond(body, over, over, &own("override(A, B, C)")).unwrap_err();
    assert!(
        error.contains(
            "'A' is not one of the bases `override` names for function 'f'; mark it `override(B, C)`"
        ),
        "{error}"
    );
    // A chain reaches `A` only through `B`.
    let chain = |d: &str| {
        let main =
            format!("import \"a.ark\"; import \"b.ark\"; contract D(pubkey x) is B(x) {{ {d} }}");
        let b = side("B", "A(k)", over);
        compile(&[("main.ark", &main), ("b.ark", &b), ("a.ark", body)])
    };
    let kept = arkade_asm(&chain("").unwrap(), "f");
    assert!(kept.contains("OP_INSPECTNUMINPUTS"), "{kept}");
    chain(&own("override")).unwrap();
    let error = chain(&own("override(A, B)")).unwrap_err();
    assert!(
        error.contains("function 'f' is not inherited along `is` paths from more than one base, so its `override` takes no list"),
        "{error}"
    );
}

#[test]
fn a_declaration_cannot_repeat_an_inherited_member() {
    let a = "abstract contract A(pubkey ka) {
  virtual function f(signature s);
  virtual function g(signature s) { require(checkSig(s, ka)); }
}";
    let b = "abstract contract B() { virtual function f(signature s); }";
    let mid = |own: &str| {
        format!("import \"a.ark\"; import \"b.ark\"; abstract contract Mid(pubkey k) is A(k), B {{ {own} }}")
    };
    let f = "virtual override(A, B) function f(signature s) { require(checkSig(s, k)); }";
    for (own, name) in [
        ("virtual function f(signature s);".to_string(), "f"),
        (format!("{f} virtual function g(signature s);"), "g"),
        (
            format!("{f} virtual function g(signature s) tapscript;"),
            "g",
        ),
    ] {
        let mid = mid(&own);
        let sources = files(&[("mid.ark", &mid), ("a.ark", a), ("b.ark", b)]);
        let [error]: [_; 1] = check("mid.ark", &sources).try_into().unwrap();
        let message = format!("declaration '{name}' repeats the one inherited from 'A'");
        assert_eq!(
            (error.file.as_str(), error.message.as_str()),
            ("mid.ark", message.as_str())
        );
        let span = error.span.unwrap();
        assert_eq!(&mid[span.start..span.end], name);
    }
    // Two unrelated declarations are implemented where they meet.
    let errors = check(
        "mid.ark",
        &files(&[("mid.ark", &mid("")), ("a.ark", a), ("b.ark", b)]),
    );
    assert_eq!(
        errors[0].message,
        "function 'f' is inherited along `is` paths from more than one base; override it in 'Mid' with `override(A, B)`"
    );
    let implemented = mid(f);
    let sources = files(&[("mid.ark", &implemented), ("a.ark", a), ("b.ark", b)]);
    assert_eq!(check("mid.ark", &sources), vec![]);
}

#[test]
fn a_function_and_a_tapscript_from_unrelated_bases_are_no_spend_group() {
    let a =
        "abstract contract A(pubkey ka) { function f(signature s) { require(checkSig(s, ka)); } }";
    let b = "abstract contract B(pubkey kb) { function f(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, kb)); } }";
    for main in [
        "import \"a.ark\"; import \"b.ark\"; contract Main(pubkey x) is A(x), B(x) {}",
        "import \"a.ark\"; import \"b.ark\"; abstract contract Main(pubkey x) is A(x), B(x) {}",
    ] {
        let sources = files(&[("main.ark", main), ("a.ark", a), ("b.ark", b)]);
        let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
        assert_eq!(
            (error.file.as_str(), error.message.as_str()),
            (
                "main.ark",
                "'f' is both a function in 'A' and a tapscript in 'B'"
            )
        );
    }
}

#[test]
fn sibling_bases_cannot_both_declare_a_constant() {
    let base = |name: &str, value: u32| {
        format!("abstract contract {name}(pubkey k) {{\n  const int TIMEOUT = {value};\n  function {}(signature s) {{ require(tx.locktime >= TIMEOUT); require(checkSig(s, k)); }}\n}}", name.to_lowercase())
    };
    let (a, b) = (base("A", 10), base("B", 20));
    let main =
        "import \"a.ark\"; import \"b.ark\";\ncontract C(pubkey owner) is A(owner), B(owner) {}";
    let error = compile(&[("main.ark", main), ("a.ark", &a), ("b.ark", &b)]).unwrap_err();
    assert_eq!(
        error,
        "main.ark: line 2, column 39: duplicate constant 'TIMEOUT'"
    );
}

#[test]
fn an_abstract_contract_tweaks_a_key_to_a_function_it_inherits() {
    let base = "abstract contract Base(pubkey k) {
  virtual private function g(signature s) { require(checkSig(s, k)); }
  virtual private function r(int x) bool { return x > 0; }
  private function kept(signature s) { require(checkSig(s, k)); }
  function b(signature s) { kept(s); }
}";
    let mid = |target: &str| {
        format!("import \"base.ark\"; abstract contract Mid() is Base {{\n  function t(signature s) tapscript {{ require(checkSig(s, tweak(operator, {target}))); }}\n}}")
    };
    let main =
        "import \"mid.ark\"; import \"base.ark\"; contract Main(pubkey o) is Mid, Base(o) {}";
    let output = compile(&[
        ("main.ark", main),
        ("mid.ark", &mid("g")),
        ("base.ark", base),
    ])
    .unwrap();
    let groups: Vec<_> = output.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(groups, ["g", "b"]);
    assert_eq!(leaf_asm(&output, "g", "t"), "<OPERATOR_KEY:g> OP_CHECKSIG");
    assert_eq!(
        arkade_asm(&output, "g"),
        format!("{PROOF_GUARD} <o> OP_CHECKSIG")
    );
    // Checked on its own, the abstract contract rejects what an instance would.
    for (target, message) in [
        ("g", None),
        ("nope", Some("no function named `nope`")),
        ("kept", Some("no function named `kept`")),
        ("r", Some("cannot bind to `r`, which returns a value")),
    ] {
        let mid = mid(target);
        let errors = check("mid.ark", &files(&[("mid.ark", &mid), ("base.ark", base)]));
        let errors: Vec<_> = (errors.iter())
            .filter(|d| d.severity == Severity::Error)
            .map(|d| format!("{}: {}", d.file, d.message))
            .collect();
        match message {
            None => assert!(errors.is_empty(), "{errors:?}"),
            Some(message) => assert!(
                errors
                    .iter()
                    .any(|e| e.starts_with("mid.ark") && e.contains(message)),
                "{message}: {errors:?}"
            ),
        }
    }
}

#[test]
fn a_constant_initializer_reads_an_inherited_constant() {
    let a = "abstract contract A(pubkey k) {
  const int N = 2;
  function f(signature s) { require(checkSig(s, k)); }
}";
    let mid = "import \"a.ark\"; abstract contract Mid() is A { const int M1 = N + 1; }";
    let main = |constant: &str, value: &str| {
        format!("import \"mid.ark\"; import \"a.ark\"; contract M(pubkey o) is Mid, A(o) {{\n  {constant}\n  function g(signature s) {{ require(checkSig(s, o)); require(tx.outputs[0].value >= {value}); }}\n}}")
    };
    let build = |main: &str| compile(&[("main.ark", main), ("mid.ark", mid), ("a.ark", a)]);
    let folded = build(&main("const int M2 = M1 + N;", "M2")).unwrap();
    let literal = build(&main("", "5")).unwrap();
    assert_eq!(arkade_asm(&folded, "g"), arkade_asm(&literal, "g"));
    for (constant, message) in [
        (
            "const int M2 = NOPE + 1;",
            "constant 'M2': unknown constant 'NOPE'",
        ),
        ("const int N = 3;", "duplicate constant 'N'"),
    ] {
        let error = build(&main(constant, "1")).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn only_an_abstract_contract_can_be_extended() {
    let child = "contract Child(pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";
    let fees = "library Fees { function positive(int value) { require(value > 0); } }";
    for (base, message) in [
        (
            "Child",
            "contract 'Child' is not abstract; only an abstract contract can be extended",
        ),
        (
            "Fees",
            "library 'Fees' cannot be extended; only an abstract contract can",
        ),
        (
            "Missing",
            "unknown contract 'Missing'; import its defining file",
        ),
        ("Main", "contract 'Main' cannot extend itself"),
    ] {
        let main = format!("import \"child.ark\"; import \"fees.ark\"; contract Main(pubkey o) is {base} {{ function spend(signature s) {{ require(checkSig(s, o)); }} }}");
        let error = compile(&[
            ("main.ark", &main),
            ("child.ark", child),
            ("fees.ark", fees),
        ])
        .unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn only_a_virtual_body_can_be_overridden() {
    let base = "abstract contract A(pubkey k) {
  function f(signature s) { require(checkSig(s, k)); }
  function t(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, k)); }
  private function g(int x) bool { return x > 0; }
  function h(signature s, int x) { require(checkSig(s, k)); require(g(x)); }
}";
    for (declared, name, own, message) in [
        (
            "function f(",
            "f",
            "override function f(signature s) { require(checkSig(s, o)); }",
            "function 'f' in 'A' is not virtual, so it cannot be overridden; mark it `virtual`",
        ),
        // An extender cannot replace the key of an exit path.
        (
            "function t(",
            "t",
            "override function t(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, operator)); }",
            "tapscript 't' in 'A' is not virtual, so it cannot be overridden; mark it `virtual`",
        ),
        (
            "private function g(",
            "g",
            "override private function g(int x) bool { return x > 1; }",
            "private function 'g' in 'A' is not virtual, so it cannot be overridden; mark it `virtual`",
        ),
    ] {
        let main = format!("import \"a.ark\"; contract M(pubkey o) is A(o) {{ {own} }}");
        let sources = files(&[("main.ark", &main), ("a.ark", base)]);
        let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
        assert_eq!((error.file.as_str(), error.message.as_str()), ("main.ark", message));
        let span = error.span.unwrap();
        assert_eq!(&main[span.start..span.end], name);
        let open = base.replacen(declared, &format!("virtual {declared}"), 1);
        compile(&[("main.ark", &main), ("a.ark", &open)]).unwrap();
    }
}

const SPEND_GROUPS: &str = "abstract contract R(pubkey k) {
  virtual function pay(signature s) { require(checkSig(s, k)); }
  function spend(signature s) { require(checkSig(s, k)); }
  function claim(signature s) { require(checkSig(s, k)); }
  function exit(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, k)); }
  virtual function out(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(k, spend))); }
}";

#[test]
fn only_a_virtual_spend_group_can_be_joined() {
    let not_virtual = |kind: &str, name: &str| {
        format!(
            "{kind} '{name}' in 'R' is not virtual, so it cannot be overridden; mark it `virtual`"
        )
    };
    for (own, name, message) in [
        // A leaf named after a function replaces its default leaf.
        (
            "function spend(signature s, signature op) tapscript { require(checkMultisig([o, tweak(operator, spend)], [s, op])); }",
            "spend",
            not_virtual("function", "spend"),
        ),
        (
            "function drain(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(o, spend))); }",
            "drain",
            not_virtual("function", "spend"),
        ),
        // An override of a leaf keeps it in the group it was in.
        (
            "override function out(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(o, claim))); }",
            "out",
            not_virtual("function", "claim"),
        ),
        (
            "function exit(signature s) { require(checkSig(s, o)); }",
            "exit",
            not_virtual("tapscript", "exit"),
        ),
        (
            "function pay(signature s, signature op) tapscript { require(checkMultisig([o, tweak(operator, pay)], [s, op])); }",
            "pay",
            "tapscript 'pay' overrides an inherited body or declaration; mark it `override`".into(),
        ),
    ] {
        for modifier in ["", "abstract "] {
            let main = format!("import \"r.ark\"; {modifier}contract M(pubkey o) is R(o) {{ {own} }}");
            let sources = files(&[("main.ark", &main), ("r.ark", SPEND_GROUPS)]);
            let errors: Vec<_> = (check("main.ark", &sources).into_iter())
                .filter(|d| d.severity == Severity::Error)
                .collect();
            let [error]: [_; 1] = errors.try_into().unwrap();
            assert_eq!((error.file.as_str(), error.message.as_str()), ("main.ark", message.as_str()));
            let span = error.span.unwrap();
            assert_eq!(&main[span.start..span.end], name);
        }
    }
    let main = "import \"r.ark\"; contract M(pubkey o) is R(o) {
  override function pay(signature s, signature op) tapscript { require(checkMultisig([o, tweak(operator, pay)], [s, op])); }
  function drain(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(o, pay))); }
  override function out(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(o, spend))); }
}";
    let output = compile(&[("main.ark", main), ("r.ark", SPEND_GROUPS)]).unwrap();
    let leaves = |group: &str| {
        let group = output.functions.iter().find(|g| g.name == group).unwrap();
        group
            .leaves
            .iter()
            .map(|leaf| leaf.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(leaves("pay"), ["pay", "drain"]);
    assert_eq!(leaves("spend"), ["spend", "out"]);
    assert_eq!(
        leaf_asm(&output, "pay", "pay"),
        "<o> OP_CHECKSIGVERIFY <OPERATOR_KEY:pay> OP_CHECKSIG"
    );
}

#[test]
fn a_tapscript_override_stays_in_the_group_of_the_tapscript_it_replaces() {
    let root = |f: &str| {
        format!("abstract contract Root(pubkey k) {{
  {f}function f(signature s) {{ require(checkSig(s, k)); }}
  virtual function t(signature s) tapscript {{ require(older(operatorExitDelay)); require(checkSig(s, tweak(k, f))); }}
}}")
    };
    let child = "import \"mid.ark\"; contract Child(pubkey o) is Mid(o) {
  override function t(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(o, f))); }
}";
    // Mid moves `t` to its own group, so Child cannot move it back to Root's final `f`.
    let mid = "import \"root.ark\"; abstract contract Mid(pubkey m) is Root(m) {
  function g(signature s) { require(checkSig(s, m)); }
  virtual override function t(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, tweak(m, g))); }
}";
    let error = compile(&[
        ("child.ark", child),
        ("mid.ark", mid),
        ("root.ark", &root("")),
    ]);
    let message =
        "function 'f' in 'Root' is not virtual, so it cannot be overridden; mark it `virtual`";
    assert!(error.unwrap_err().contains(message));
    // Root's `f` is Mid's final override in Child, so Child keeps `t` in the group it was in.
    let mid = "import \"root.ark\"; abstract contract Mid(pubkey m) is Root(m) {
  override function f(signature s) { require(checkSig(s, m)); require(tx.numInputs == 1); }
}";
    let output = compile(&[
        ("child.ark", child),
        ("mid.ark", mid),
        ("root.ark", &root("virtual ")),
    ]);
    assert_eq!(
        leaf_asm(&output.unwrap(), "f", "t"),
        "<OPERATOR_EXIT_DELAY> OP_CHECKSEQUENCEVERIFY OP_DROP <TWEAK:o:f> OP_CHECKSIG"
    );
}

#[test]
fn a_virtual_default_is_kept_or_overridden_once_unless_the_override_is_virtual() {
    let renewable = "abstract contract Renewable(pubkey owner) {
  batchable virtual function renew() { requireRenewal(); }
  function spend(signature s) { require(checkSig(s, owner)); }
}";
    let keep = "import \"renewable.ark\"; contract Keep(pubkey o) is Renewable(o) {}";
    let output = compile(&[("main.ark", keep), ("renewable.ark", renewable)]).unwrap();
    let renew = arkade_asm(&output, "renew");
    assert!(renew.contains("86400"), "{renew}");
    let custom = "import \"renewable.ark\"; contract Custom(pubkey o, int window) is Renewable(o) {
  batchable override function renew() { requireRenewal(window); }
}";
    let output = compile(&[("main.ark", custom), ("renewable.ark", renewable)]).unwrap();
    let renew = arkade_asm(&output, "renew");
    assert!(
        renew.contains("<window>") && !renew.contains("86400"),
        "{renew}"
    );

    let third = "import \"middle.ark\"; contract Third(pubkey o, int window) is Middle(o) {
  batchable override function renew() { requireRenewal(window); }
}";
    let through = |modifiers: &str| {
        let middle = format!(
            "import \"renewable.ark\"; abstract contract Middle(pubkey k) is Renewable(k) {{
  batchable {modifiers} function renew() {{ requireRenewal(3600); }}
}}"
        );
        let sources = [
            ("main.ark", third),
            ("middle.ark", &middle),
            ("renewable.ark", renewable),
        ];
        compile(&sources)
    };
    let renew = arkade_asm(&through("virtual override").unwrap(), "renew");
    assert!(
        renew.contains("<window>") && !renew.contains("3600"),
        "{renew}"
    );
    let error = through("override").unwrap_err();
    assert!(
        error.contains(
            "function 'renew' in 'Middle' is not virtual, so it cannot be overridden; mark it `virtual`"
        ),
        "{error}"
    );
}

#[test]
fn the_implementation_of_a_declaration_is_final_unless_virtual() {
    let declared = "abstract contract D() { virtual function f(signature s); }";
    let middle = |modifiers: &str| {
        format!("import \"d.ark\"; abstract contract Mid(pubkey k) is D {{ {modifiers}function f(signature s) {{ require(checkSig(s, k)); }} }}")
    };
    let main = "import \"mid.ark\"; contract Main(pubkey o) is Mid(o) {
  override function f(signature s) { require(checkSig(s, o)); }
}";
    let sources =
        |middle: &str| compile(&[("main.ark", main), ("mid.ark", middle), ("d.ark", declared)]);
    let error = sources(&middle("override ")).unwrap_err();
    assert!(
        error.contains(
            "function 'f' in 'Mid' is not virtual, so it cannot be overridden; mark it `virtual`"
        ),
        "{error}"
    );
    sources(&middle("virtual override ")).unwrap();
}

#[test]
fn only_an_abstract_contract_marks_a_function_virtual() {
    for source in [
        "contract M(pubkey o) { virtual function f(signature s) { require(checkSig(s, o)); } }",
        "contract M(pubkey o) { virtual function t(signature s) tapscript { require(checkSig(s, o)); } }",
        "library L { virtual function f(int x) { require(x > 0); } }",
    ] {
        let error = compile(&[("main.ark", source)]).unwrap_err();
        assert!(
            error.contains("only an abstract contract can mark a function `virtual`"),
            "{source}: {error}"
        );
    }
}

const VALID_A: &str = "abstract contract A(pubkey ka) {
  private function valid(int x) bool { return x > 0; }
  function fa(signature s, int x) { require(checkSig(s, ka)); require(valid(x)); }
}";
const VALID_B: &str = "abstract contract B(pubkey kb, int cap) {
  private function valid(int x) bool { return x < cap; }
  function fb(signature s, int x) { require(checkSig(s, kb)); require(valid(x)); }
}";

#[test]
fn a_helper_that_is_not_virtual_stays_in_its_file() {
    let sources = |main: &str, mid: &str| {
        compile(&[
            ("main.ark", main),
            ("a.ark", VALID_A),
            ("b.ark", VALID_B),
            ("mid.ark", mid),
        ])
    };
    let main =
        "import \"a.ark\"; import \"b.ark\"; contract M(pubkey p, pubkey q) is A(p), B(q, 10) {}";
    let output = sources(main, "").unwrap();
    let (fa, fb) = (arkade_asm(&output, "fa"), arkade_asm(&output, "fb"));
    assert!(
        fa.contains("0 OP_GREATERTHAN") && !fa.contains("OP_LESSTHAN"),
        "{fa}"
    );
    assert!(
        fb.contains("10 OP_LESSTHAN") && !fb.contains("OP_GREATERTHAN"),
        "{fb}"
    );
    let flat = "contract M(pubkey p, pubkey q) {
  private function validA(int x) bool { return x > 0; }
  function fa(signature s, int x) { require(checkSig(s, p)); require(validA(x)); }
  private function validB(int x) bool { return x < 10; }
  function fb(signature s, int x) { require(checkSig(s, q)); require(validB(x)); }
}";
    let flat = compile(&[("main.ark", flat)]).unwrap();
    assert_eq!(output.code_hash, flat.code_hash);
    // It reads a base parameter as what the contract binds it to.
    let bound = main
        .replace("pubkey q)", "pubkey q, int c)")
        .replace("B(q, 10)", "B(q, c)");
    let bound_files = files(&[("main.ark", &bound), ("a.ark", VALID_A), ("b.ark", VALID_B)]);
    assert_eq!(check("main.ark", &bound_files), vec![]);
    let fb = arkade_asm(&sources(&bound, "").unwrap(), "fb");
    assert!(fb.contains("<c> OP_LESSTHAN"), "{fb}");

    // A contract extending one has a helper of that name of its own, as may an abstract one
    // between them.
    let mid = "import \"a.ark\"; abstract contract Mid(pubkey km) is A(km) {
  private function valid(int x) bool { return x == 5; }
  function fm(signature s, int x) { require(checkSig(s, km)); require(valid(x)); }
}";
    let main =
        "import \"mid.ark\"; import \"b.ark\"; contract M(pubkey p, pubkey q) is Mid(p), B(q, 10) {
  private function valid(int x) bool { return x != 7; }
  function fo(signature s, int x) { require(checkSig(s, q)); require(valid(x)); }
}";
    let output = sources(main, mid).unwrap();
    let checks = [
        ("fa", "0 OP_GREATERTHAN"),
        ("fm", "5 OP_NUMEQUAL"),
        ("fb", "10 OP_LESSTHAN"),
        ("fo", "7 OP_NUMNOTEQUAL"),
    ];
    for (group, check) in checks {
        let asm = arkade_asm(&output, group);
        let mut others = checks.iter().filter(|(other, _)| *other != group);
        assert!(
            asm.contains(check) && others.all(|(_, other)| !asm.contains(other)),
            "{group}: {asm}"
        );
    }

    // Its own body is the one checked, whatever the contract's helper of that name takes.
    let checked = "abstract contract A(pubkey k) {
  private function check(signature s) { require(checkSig(s, k)); }
  function f(signature s) { check(s); }
}";
    let main = "import \"a.ark\"; contract M(pubkey o) is A(o) {
  private function check(int x) { if (x > 0) { require(x < 9); } }
  function g(signature s, int x) { require(checkSig(s, o)); check(x); }
}";
    compile(&[("main.ark", main), ("a.ark", checked)]).unwrap();

    // No contract extending it calls or overrides it.
    for (own, message) in [
        (
            "function fm(signature s, int x) { require(checkSig(s, p)); require(valid(x)); }",
            "private function 'valid' in 'A' is not virtual, so no contract extending 'A' inherits it; mark it `virtual`",
        ),
        (
            "override private function valid(int x) bool { return true; }",
            "private function 'valid' in 'A' is not virtual, so it cannot be overridden; mark it `virtual`",
        ),
    ] {
        let main = format!("import \"a.ark\"; contract M(pubkey p) is A(p) {{ {own} }}");
        let error = sources(&main, "").unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn a_virtual_or_declared_helper_is_a_hook() {
    let hooked = "abstract contract A(pubkey k) {
  virtual private function above(int x) bool { return x > 0; }
  virtual private function below(int x) bool;
  function f(signature s, int x) { require(checkSig(s, k)); require(above(x) && below(x)); }
}";
    let main = "import \"a.ark\"; contract M(pubkey o) is A(o) {
  override private function above(int x) bool { return x > 3; }
  override private function below(int x) bool { return x < 9; }
}";
    let output = compile(&[("main.ark", main), ("a.ark", hooked)]).unwrap();
    let f = arkade_asm(&output, "f");
    assert!(
        f.contains("3 OP_GREATERTHAN")
            && f.contains("9 OP_LESSTHAN")
            && !f.contains("0 OP_GREATERTHAN"),
        "{f}"
    );
}

#[test]
fn a_virtual_helper_is_overridden_beside_one_that_stays_in_its_file() {
    let x = "abstract contract X(pubkey ka) {
  private function valid(int v) bool { return v > 0; }
  function fx(signature s, int v) { require(checkSig(s, ka)); require(valid(v)); }
}";
    let y = "abstract contract Y(pubkey kb) {
  virtual private function valid(int v) bool { return v < 10; }
  function fy(signature s, int v) { require(checkSig(s, kb)); require(valid(v)); }
}";
    let main =
        "import \"x.ark\"; import \"y.ark\"; contract Main(pubkey a, pubkey b) is X(a), Y(b) {
  override private function valid(int v) bool { return v != 5; }
}";
    let output = compile(&[("main.ark", main), ("x.ark", x), ("y.ark", y)]).unwrap();
    let (fx, fy) = (arkade_asm(&output, "fx"), arkade_asm(&output, "fy"));
    assert!(
        fx.contains("0 OP_GREATERTHAN") && fy.contains("5 OP_NUMNOTEQUAL"),
        "{fx} | {fy}"
    );
}

#[test]
fn two_base_parameters_bound_to_one_key_are_one_key() {
    let base = "abstract contract Base(pubkey keyA, pubkey keyB) {
  function settle(signature aSig, signature bSig) { require(checkMultisig([keyA, keyB], [aSig, bSig])); }
  function exit(signature aSig, signature bSig) tapscript { require(older(operatorExitDelay)); require(checkMultisig([keyA, keyB], [aSig, bSig])); }
}";
    let main = "import \"base.ark\"; contract Main(pubkey a) is Base(a, a) {}";
    let lints = check(
        "main.ark",
        &files(&[("main.ark", main), ("base.ark", base)]),
    );
    let duplicate = |d: &&Diagnostic| d.code.as_deref() == Some("duplicate-multisig-key");
    assert_eq!(lints.iter().filter(duplicate).count(), 2, "{lints:?}");
}

#[test]
fn a_helper_a_kept_tapscript_tweaks_cannot_return() {
    let message =
        "return is only allowed in private functions that no tapscript tweaks a key to: 'pay'";
    // An instance's tapscript gives a helper it inherits a spend group.
    let base = "abstract contract Base(pubkey k) {
  virtual private function pay(int amount) { require(tx.outputs[0].value >= 1); if (amount > 5) { return; } require(tx.outputs[1].value >= 1); }
  function spend(signature s) { require(checkSig(s, k)); }
}";
    let main = "import \"base.ark\"; contract Main(pubkey a) is Base(a) {
  function exit(signature s) tapscript { require(checkSig(s, tweak(operator, pay))); }
}";
    let error = compile(&[("main.ark", main), ("base.ark", base)]).unwrap_err();
    assert!(
        error.contains("base.ark") && error.contains(message),
        "{error}"
    );
    // Checked on its own, an abstract contract tweaks to the body it keeps.
    let root = "abstract contract Root(pubkey k) {
  virtual private function pay(int amount) { require(tx.outputs[0].value >= amount); }
  function t(signature s) tapscript { require(checkSig(s, tweak(operator, pay))); }
}";
    let mid = "import \"root.ark\"; abstract contract Mid() is Root {
  override private function pay(int amount) { if (amount > 5) { return; } require(tx.outputs[0].value >= amount); }
}";
    let errors = check("mid.ark", &files(&[("mid.ark", mid), ("root.ark", root)]));
    assert!(
        errors
            .iter()
            .any(|e| e.file == "mid.ark" && e.message == message),
        "{errors:?}"
    );
}

#[test]
fn an_abstract_contract_judges_a_final_body_it_inherits() {
    let root = "abstract contract Root(pubkey k) {
  virtual private function h(int x) { require(x > 0); }
  function r(signature s) { require(checkSig(s, k)); }
}";
    let mid = "import \"root.ark\"; abstract contract Mid() is Root {
  override private function h(int x) { if (x > 0) { require(x < 10); } }
}";
    let d = "import \"mid.ark\"; abstract contract D() is Mid { function f(int x) { h(x); } }";
    let errors = check(
        "d.ark",
        &files(&[("d.ark", d), ("mid.ark", mid), ("root.ark", root)]),
    );
    assert!(
        errors.iter().any(|e| e.file == "d.ark"
            && e.message
                .contains("function 'f' has a spending path with no require()")),
        "{errors:?}"
    );
}

#[test]
fn a_parameter_bound_to_a_base_parameter_has_its_width() {
    let b = "abstract contract B(pubkey k, bytes msg) { function f(signature s) { require(checkSigFromStack(s, k, msg)); } }";
    let main = "import \"b.ark\"; contract M(pubkey o, bytes20 m) is B(o, m) {}";
    let error = compile(&[("main.ark", main), ("b.ark", b)]).unwrap_err();
    let message = "checkSigFromStack message must be 32 bytes, got 20";
    assert!(
        error.contains("b.ark") && error.contains(message),
        "{error}"
    );
    // Two parameters of fixed widths join unambiguously.
    let h = "abstract contract H(pubkey k, bytes a, bytes c) { function f(signature s, bytes32 h) { require(checkSig(s, k)); require(sha256(a + c) == h); } }";
    let main = "import \"h.ark\"; @deny(ambiguous-hash-concat, \"both parts are bytes32\")
contract M(pubkey o, bytes32 x, bytes32 y) is H(o, x, y) {}";
    compile(&[("main.ark", main), ("h.ark", h)]).unwrap();
}

#[test]
fn a_value_bound_to_a_base_parameter_has_its_width() {
    let b = "abstract contract B(pubkey k, bytes msg) { function f(signature s) { require(checkSigFromStack(s, k, msg)); } }";
    let main = "import \"b.ark\"; contract M(pubkey o) is B(o, 0x01) {}";
    let error = compile(&[("main.ark", main), ("b.ark", b)]).unwrap_err();
    let message = "checkSigFromStack message must be 32 bytes, got 1";
    assert!(
        error.contains("b.ark") && error.contains(message),
        "{error}"
    );
    // Two values of known lengths join unambiguously.
    let h = "abstract contract H(pubkey k, bytes a, bytes c) { function f(signature s, bytes32 h) { require(checkSig(s, k)); require(sha256(a + c) == h); } }";
    let main = "import \"h.ark\"; @deny(ambiguous-hash-concat, \"both parts are bound to values\")
contract M(pubkey o) is H(o, 0x01, 0x02) {}";
    compile(&[("main.ark", main), ("h.ark", h)]).unwrap();
}

#[test]
fn an_imported_helper_calls_a_virtual_helper_its_contract_inherited() {
    let base =
        "abstract contract Base() { virtual static function f(int a) int { return a + 7; } }";
    let child = "import \"base.ark\";
contract Child(pubkey k) is Base {
  static function g(int a) int { return f(a); }
  function spend(signature s) { require(checkSig(s, k)); }
}";
    let main = "import \"child.ark\";
contract Main(pubkey k, int n) {
  function spend(signature s) { require(Child.g(n) == 9); require(checkSig(s, k)); }
}";
    let sources =
        |child: &str| compile(&[("main.ark", main), ("child.ark", child), ("base.ark", base)]);
    let spend = arkade_asm(&sources(child).unwrap(), "spend");
    assert!(spend.contains("OP_7 OP_ADD"), "{spend}");
    // The extender's override is the body the import calls.
    let overriding = child.replace(
        "  static function g",
        "  override static function f(int a) int { return a + 5; }\n  static function g",
    );
    let spend = arkade_asm(&sources(&overriding).unwrap(), "spend");
    assert!(
        spend.contains("OP_5 OP_ADD") && !spend.contains("OP_7"),
        "{spend}"
    );
}

#[test]
fn an_imported_helper_calls_a_helper_its_contract_inherited() {
    let base =
        "abstract contract Base() { virtual static function f(int a) int { return a + 7; } }";
    let child = "import \"base.ark\";
contract Child(pubkey k) is Base {
  static function g(int a) int { return f(a); }
  function spend(signature s) { require(checkSig(s, k)); }
}";
    let main = "import \"child.ark\";
contract Main(pubkey k, int n) {
  function spend(signature s) { require(Child.g(n) == 9); require(checkSig(s, k)); }
}";
    let sources =
        |child: &str| compile(&[("main.ark", main), ("child.ark", child), ("base.ark", base)]);
    let plain = arkade_asm(&sources(child).unwrap(), "spend");
    assert!(plain.contains("OP_7 OP_ADD"), "{plain}");
    // The extender's override is the body the import calls.
    let overriding = child.replace(
        "  static function g",
        "  override static function f(int a) int { return a + 5; }\n  static function g",
    );
    let spend = arkade_asm(&sources(&overriding).unwrap(), "spend");
    assert!(
        spend.contains("OP_5 OP_ADD") && !spend.contains("OP_7"),
        "{spend}"
    );
}

#[test]
fn a_literal_bound_to_a_base_parameter_keeps_its_member_reads() {
    let base = "abstract contract Base(bytes data) { function spend(int n) { require(n <= data.length); } }";
    let child = compile(&[
        (
            "child.ark",
            "import \"base.ark\";\ncontract Child() is Base(0x010203) {}",
        ),
        ("base.ark", base),
    ])
    .unwrap();
    let flat = compile(&[(
        "flat.ark",
        "contract Flat() { function spend(int n) { bytes data = 0x010203; require(n <= data.length); } }",
    )])
    .unwrap();
    assert_eq!(arkade_asm(&child, "spend"), arkade_asm(&flat, "spend"));
}

#[test]
fn a_base_parameter_passed_to_a_child_contract_takes_the_extender_binding() {
    let p2pk = "contract P2PK(pubkey owner) { function spend(signature s) { require(checkSig(s, owner)); } }";
    let base = "import \"p2pk.ark\";
abstract contract Base(pubkey ownerPk) {
  function cancel(signature s) { require(checkSig(s, ownerPk)); require(tx.outputs[0].script == new P2PK(ownerPk)); }
}";
    let key = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (child, filled) in [
        (
            "contract Child(pubkey sellerPk) is Base(sellerPk) {}",
            "<sellerPk>",
        ),
        (&*format!("contract Child() is Base({key}) {{}}"), key),
    ] {
        let child = format!("import \"base.ark\";\n{child}");
        let sources = [
            ("child.ark", &*child),
            ("base.ark", base),
            ("p2pk.ark", p2pk),
        ];
        let out = compile(&sources).unwrap_or_else(|error| panic!("{child}: {error}"));
        let cancel = arkade_asm(&out, "cancel");
        assert!(
            cancel.contains(&format!("<CONTRACT:P2PK({filled})>")),
            "{cancel}"
        );
    }
}

#[test]
fn an_inherited_leafs_error_names_operands_as_its_own_file_does() {
    let base = "abstract contract B(bytes h) {
  function claim(bytes p, signature o) tapscript { require(sha256(p) == h); require(checkSig(o, operator)); }
}";
    let main = "import \"b.ark\"; contract M(bytes20 own) is B(own) {}";
    let sources = files(&[("main.ark", main), ("b.ark", base)]);
    let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(error.file, "b.ark");
    let expected = "tapscript `claim`: sha256 value `h` has type 'bytes20', expected bytes32";
    assert_eq!(error.message, expected);
}

#[test]
fn a_leaf_reads_an_inherited_constant_by_the_names_a_function_does() {
    let base = "abstract contract B(pubkey k) {
  const int T = 144;
  function f(signature s) { require(checkSig(s, k)); }
}";
    let compiled = |delay: &str| {
        let main = format!(
            "import \"b.ark\"; contract M(pubkey k) is B(k) {{
  function exit(signature s) tapscript {{ require(older(blocks({delay}))); require(checkSig(s, k)); }}
}}"
        );
        compile(&[("main.ark", &main), ("b.ark", base)]).map_err(|e| e.to_string())
    };
    for delay in ["T", "B.T"] {
        let asm = leaf_asm(&compiled(delay).unwrap(), "exit", "exit");
        assert!(asm.starts_with("144 "), "{asm}");
    }
    let error = compiled("M.T").unwrap_err();
    assert!(
        error.contains("older(blocks(M.T)) takes an integer literal or constant"),
        "{error}"
    );
}

const LITERAL_BASE: &str = "struct Policy { int cap; int fee; }
struct Bag { int[2] xs; Policy p; }
abstract contract Base(int[2] limits, Policy policy, pubkey[2] keys, Bag bag, Policy[2] ps, int[3][2] grid) {
  function spend(int amount, int i) {
    require(amount <= limits[0] + limits[1]);
    require(amount <= policy.cap);
    require(amount != limits[i]);
    require(amount <= bag.xs[1] + bag.p.fee + ps[1].cap + grid[2][1]);
    require(amount != grid[i][0]);
  }
  function exit(signature a, signature b) tapscript {
    require(older(grid[1][1]));
    require(checkMultisig([keys[0], keys[1]], [a, b]));
  }
}";

const KEY_1: &str = "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const KEY_2: &str = "0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// A contract binding `LITERAL_BASE` to `args`.
fn literal_child(args: &str) -> Result<ContractJson, String> {
    let child = format!("import \"base.ark\";\ncontract Child() is Base({args}) {{}}");
    compile(&[("child.ark", &child), ("base.ark", LITERAL_BASE)])
}

/// `LITERAL_BASE`'s arguments, with `policy` and `keys` as given.
fn literal_args(policy: &str, keys: &str) -> String {
    format!(
        "[1, 2], {policy}, {keys}, Bag {{ xs: [3, 4], p: Policy {{ cap: 5, fee: 6 }} }}, \
         [Policy {{ cap: 7, fee: 8 }}, {{ cap: 9, fee: 10 }}], [[11, 12], [13, 137], [15, 16]]"
    )
}

#[test]
fn array_and_struct_literal_arguments_read_as_if_written_in_place() {
    let args = literal_args("{ fee: 1, cap: 5 }", &format!("[{KEY_1}, {KEY_2}]"));
    let child = literal_child(&args).unwrap();
    assert!(child.parameters.is_empty());
    let flat = format!(
        "struct Policy {{ int cap; int fee; }}
struct Bag {{ int[2] xs; Policy p; }}
contract Flat() {{
  const pubkey K1 = {KEY_1};
  const pubkey K2 = {KEY_2};
  function spend(int amount, int i) {{
    int[2] limits = [1, 2];
    Policy policy = Policy {{ cap: 5, fee: 1 }};
    Bag bag = Bag {{ xs: [3, 4], p: Policy {{ cap: 5, fee: 6 }} }};
    Policy[2] ps = [Policy {{ cap: 7, fee: 8 }}, Policy {{ cap: 9, fee: 10 }}];
    int[3][2] grid = [[11, 12], [13, 137], [15, 16]];
    require(amount <= limits[0] + limits[1]);
    require(amount <= policy.cap);
    require(amount != limits[i]);
    require(amount <= bag.xs[1] + bag.p.fee + ps[1].cap + grid[2][1]);
    require(amount != grid[i][0]);
  }}
  function exit(signature a, signature b) tapscript {{
    require(older(137));
    require(checkMultisig([K1, K2], [a, b]));
  }}
}}"
    );
    let flat = compile(&[("flat.ark", &flat)]).unwrap();
    let spend = arkade_asm(&child, "spend");
    assert_eq!(spend, arkade_asm(&flat, "spend"));
    // A runtime index into a bound array keeps its bounds check.
    assert_eq!(spend.matches("OP_WITHIN OP_VERIFY").count(), 2, "{spend}");
    assert_eq!(
        leaf_asm(&child, "exit", "exit"),
        leaf_asm(&flat, "exit", "exit")
    );
    assert_eq!(
        leaf_asm(&child, "exit", "exit"),
        format!("137 OP_CHECKSEQUENCEVERIFY OP_DROP {KEY_1} OP_CHECKSIGVERIFY {KEY_2} OP_CHECKSIG")
    );
}

#[test]
fn a_bound_element_or_field_meets_the_checks_of_the_builtins_it_reaches() {
    let base = "struct W { int window; bytes msg; }
abstract contract B(int[2] windows, W w, pubkey k, AssetId id) {
  batchable function renew() { requireRenewal(windows[1]); }
  batchable function renew2() { requireRenewal(w.window); }
  function sign(signature s) { require(checkSigFromStack(s, k, w.msg)); }
  function has() { require(tx.outputs[0].assets.has(id)); }
}";
    let message = format!("0x{}", "cd".repeat(32));
    let txid = format!("0x{}", "ab".repeat(32));
    let key = format!("0x02{}", &KEY_1[2..]);
    let main = |windows: &str, window: &str, msg: &str, gidx: &str| {
        format!(
            "import \"b.ark\"; contract M() is B([{windows}], W {{ window: {window}, msg: {msg} }}, \
             {key}, AssetId {{ txid: {txid}, gidx: {gidx} }}) {{}}"
        )
    };
    let compiled = |main: &str| compile(&[("main.ark", main), ("b.ark", base)]);
    compiled(&main("1, 2", "3", &message, "1")).unwrap();
    for (main, expected) in [
        (
            main("1, 0", "3", &message, "1"),
            "b.ark: validation error: line 3, column 47: requireRenewal window must be at least 1, got 0",
        ),
        (
            main("1, 2", "0", &message, "1"),
            "b.ark: validation error: line 4, column 48: requireRenewal window must be at least 1, got 0",
        ),
        (
            main("1, 2", "3", "0x01", "1"),
            "b.ark: validation error: line 5, column 40: checkSigFromStack message must be 32 bytes, got 1",
        ),
        (
            main("1, 2", "3", &message, "70000"),
            "base 'B' argument 'id.gidx' is 70000, out of the asset id gidx range 0 to 65535",
        ),
    ] {
        let error = compiled(&main).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
    // A tapscript key read from a bound array has its width checked, where the leaf uses it.
    let args = literal_args("Policy { cap: 5, fee: 1 }", &format!("[{KEY_1}, {key}]"));
    let error = literal_child(&args).unwrap_err();
    assert!(
        error.starts_with("base.ark: ")
            && error.contains(&format!(
                "key {key} is 33 bytes; tapscript keys are 32-byte"
            )),
        "{error}"
    );
}

#[test]
fn an_oversized_push_of_an_inherited_function_is_reported_in_its_own_file() {
    let base = format!(
        "abstract contract B(int n) {{ function g(bytes x) {{ require(x == 0x{}); require(n > 1); }} }}",
        "ab".repeat(521)
    );
    let main = "import \"b.ark\"; contract M(pubkey k, int m) is B(m) { function f(signature s) { require(checkSig(s, k)); } }";
    let files = [("main.ark", main), ("b.ark", &base)];
    let files: BTreeMap<_, _> = (files.iter())
        .map(|(path, source)| (path.to_string(), source.to_string()))
        .collect();
    let analysis = analyze("main.ark", &files);
    let [error]: [_; 1] = analysis
        .compile(Default::default())
        .unwrap_err()
        .try_into()
        .unwrap();
    assert!(error.message.contains("'g' pushes a value above the VM"));
    let span = error.span.unwrap();
    assert_eq!(error.file, "b.ark");
    assert_eq!(&base[span.start..span.end], "g");
}

#[test]
fn an_array_or_struct_argument_names_the_part_that_does_not_bind() {
    let keys = format!("[{KEY_1}, {KEY_2}]");
    let policy = "Policy { cap: 5, fee: 1 }";
    for (args, wrong, expected) in [
        (
            literal_args(policy, &keys).replacen("[1, 2]", "[1, 2, 3]", 1),
            "[1, 2, 3]",
            "base 'Base' argument 'limits' expects int[2], got int[3]",
        ),
        (
            literal_args(policy, &keys).replacen("[1, 2]", "[1, true]", 1),
            "true",
            "base 'Base' argument 'limits[1]' expects int, got bool",
        ),
        (
            literal_args("Policy { cap: 0x05, fee: 1 }", &keys),
            "0x05",
            "base 'Base' argument 'policy.cap' expects int, got bytes",
        ),
        (
            literal_args("Policy { cap: 5 }", &keys),
            "Policy { cap: 5 }",
            "base 'Base' argument 'policy' is missing the field 'fee'",
        ),
        (
            literal_args("Policy { cap: 5, fee: 1, tip: 2 }", &keys),
            "2",
            "base 'Base' argument 'policy' has no field 'tip'",
        ),
        (
            literal_args("Policy { cap: 5, cap: 6, fee: 1 }", &keys),
            "6",
            "base 'Base' argument 'policy' sets the field 'cap' twice",
        ),
        (
            literal_args("Polcy { cap: 5, fee: 1 }", &keys),
            "Polcy { cap: 5, fee: 1 }",
            "unknown type 'Polcy'; import its defining file",
        ),
        (
            literal_args("[5, 1]", &keys),
            "[5, 1]",
            "base 'Base' argument 'policy' expects Policy, got int[2]",
        ),
        (
            literal_args(policy, "[1, 2]"),
            "1",
            "base 'Base' argument 'keys[0]' expects pubkey, got int",
        ),
        (
            literal_args(policy, &keys).replacen("{ cap: 9, fee: 10 }", "{ cap: 9, fee: o }", 1),
            "o",
            "base 'Base' argument 'ps[1].fee' must be a constant or a literal; only a whole \
             argument can be a constructor parameter",
        ),
        (
            literal_args(policy, &keys).replacen("[13, 137]", "[13, tx.inputs[0].value]", 1),
            "tx.inputs[0].value",
            "base 'Base' argument 'grid[1][1]' must be a constant or a literal; only a whole \
             argument can be a constructor parameter",
        ),
        (
            "[1, 2]".to_string(),
            "Base",
            "base 'Base' expects 6 arguments, got 1",
        ),
    ] {
        let child = format!("import \"base.ark\";\ncontract Child(int o) is Base({args}) {{}}");
        let sources = files(&[("child.ark", &child), ("base.ark", LITERAL_BASE)]);
        let [error]: [_; 1] = check("child.ark", &sources).try_into().unwrap();
        assert_eq!(error.message, expected);
        let span = error.span.unwrap();
        assert_eq!(&child[span.start..span.end], wrong, "{expected}");
    }
    // An unnamed struct literal binds only a struct.
    let base = "abstract contract B(int n) { function f(int a) { require(a == n); } }";
    let main = "import \"b.ark\"; contract M() is B({ cap: 1 }) {}";
    let error = compile(&[("main.ark", main), ("b.ark", base)]).unwrap_err();
    assert!(
        error.contains("base 'B' argument 'n' expects int, got a struct literal"),
        "{error}"
    );
    // A struct literal named after a builtin type is rejected as it is in a body.
    let main = "import \"b.ark\"; contract M() is B(int { cap: 1 }) {}";
    let error = compile(&[("main.ark", main), ("b.ark", base)]).unwrap_err();
    assert!(error.contains("'int' is not a struct type"), "{error}");
}

#[test]
fn a_bound_array_or_struct_passed_to_a_child_contract_fills_its_leaves_in_order() {
    let q = "struct Pair { pubkey k; int n; }
contract Q(Pair p, int[2] xs) {
  function spend(signature s) { require(checkSig(s, p.k)); require(p.n > xs[0] + xs[1]); }
}";
    let base = "import \"q.ark\";
abstract contract Base(Pair pair, int[2] limits) {
  function cancel(signature s) {
    require(checkSig(s, pair.k));
    require(tx.outputs[0].script == new Q(pair, limits));
  }
}";
    let key = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    // The struct's fields are written out of declaration order.
    let main =
        format!("import \"base.ark\";\ncontract Main() is Base({{ n: 7, k: {key} }}, [3, 4]) {{}}");
    let out = compile(&[("main.ark", &main), ("base.ark", base), ("q.ark", q)]).unwrap();
    let cancel = arkade_asm(&out, "cancel");
    assert!(
        cancel.contains(&format!("<CONTRACT:Q({key},7,3,4)>")),
        "{cancel}"
    );
}

#[test]
fn super_calls_the_overridden_parent_body_directly() {
    let main = r#"import "mutual_exit.ark";
contract Escrow(pubkey partyAPk, pubkey partyBPk, int amount) is MutualExit(partyAPk, partyBPk) {
  override function settle(signature aSig, signature bSig) {
    super.settle(aSig, bSig);
    require(tx.outputs[0].value >= amount, "party B underpaid");
  }
}
"#;
    let sources = [("escrow.ark", main), ("mutual_exit.ark", MUTUAL_EXIT)];
    assert_eq!(check("escrow.ark", &files(&sources)), vec![]);
    let output = compile(&sources).unwrap();
    let groups: Vec<_> = output.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(groups, ["settle", "unilateral"]);
    let settle = arkade_asm(&output, "settle");
    let flat = r#"contract Escrow(pubkey partyAPk, pubkey partyBPk, int amount) {
  function unilateral(signature aSig, signature bSig) tapscript {
    require(older(operatorExitDelay));
    require(checkMultisig([partyAPk, partyBPk], [aSig, bSig]));
  }
  function settle(signature aSig, signature bSig) {
    require(checkSig(aSig, partyAPk));
    require(checkSig(bSig, partyBPk));
    require(tx.outputs[0].value >= amount, "party B underpaid");
  }
}
"#;
    let flat = compile(&[("flat.ark", flat)]).unwrap();
    assert_eq!(settle, arkade_asm(&flat, "settle"));
    assert_eq!(output.code_hash, flat.code_hash);

    // Works for value-returning and void private/static helpers, struct returns with postfix
    // access, `controlIs`, tweaked private functions, and virtual hooks called from the parent.
    let base = "struct Pair { int a; int b; }
abstract contract Base(pubkey k) {
  private function local(int x) int { return x + 10; }
  virtual private function hook(int x) bool { return x > 0; }
  virtual private function check(int x) { require(hook(x)); }
  virtual private function make(int x) Pair { return Pair { a: local(x), b: x }; }
  virtual private function controlIs(AssetId id) bool { return tx.assetGroups.has(id); }
  virtual static function step(int x) int { return x + 1; }
  virtual private function gated(signature s) { require(checkSig(s, k)); }
  function gate(signature s) tapscript { require(checkSig(s, tweak(operator, gated))); }
}";
    let child = "import \"base.ark\";
contract Child(pubkey o, AssetId aid) is Base(o) {
  private function local(int x) int { return x + 99; }
  override private function hook(int x) bool { return super.hook(x) && x < 50; }
  override private function check(int x) { super.check(x); require(x != 7); }
  override private function make(int x) Pair {
    let baseA = super.make(x).a;
    return Pair { a: baseA, b: local(x) };
  }
  override private function controlIs(AssetId id) bool { return super.controlIs(id); }
  override static function step(int x) int { return super.step(x) * 2; }
  override private function gated(signature s) { super.gated(s); }
  function spend(signature s, int x) {
    require(checkSig(s, o));
    check(x);
    let p = make(x);
    require(p.a + p.b == step(x));
    require(controlIs(aid));
  }
}";
    let user = "import \"child.ark\";
contract User(pubkey u) {
  function spend(signature s, int x) {
    require(checkSig(s, u));
    require(Child.step(x) == 10);
  }
}";
    let child_sources = [("child.ark", child), ("base.ark", base)];
    assert_eq!(check("child.ark", &files(&child_sources)), vec![]);
    let out = compile(&child_sources).unwrap();
    let spend = arkade_asm(&out, "spend");
    // `super.check` runs Base::check -> Child::hook -> Base::hook (x > 0 && x < 50) -> x != 7;
    // `super.make` reads Base's file-scoped `local` (+10), Child's `make` reads Child's (+99).
    assert!(
        spend.contains("OP_0 OP_GREATERTHAN")
            && spend.contains("50 OP_LESSTHAN")
            && spend.contains("OP_7 OP_NUMNOTEQUAL")
            && spend.contains("OP_10 OP_ADD")
            && spend.contains("99 OP_ADD"),
        "{spend}"
    );
    assert_eq!(
        arkade_asm(&out, "gated"),
        format!("{PROOF_GUARD} <o> OP_CHECKSIG")
    );
    let user_out =
        compile(&[("user.ark", user), ("child.ark", child), ("base.ark", base)]).unwrap();
    let user_asm = arkade_asm(&user_out, "spend");
    assert!(user_asm.contains("OP_1ADD OP_2 OP_MUL"), "{user_asm}");
}

#[test]
fn super_follows_virtual_override_chains_one_step_at_a_time() {
    let root = "abstract contract Root(pubkey k) {
  virtual function spend(signature s, int x) {
    require(checkSig(s, k));
    require(x > 1);
  }
  virtual static function calc(int x) int { return x + 1; }
}";
    let mid = "import \"root.ark\";
abstract contract Mid(pubkey m) is Root(m) {
  virtual override function spend(signature s, int x) {
    super.spend(s, x);
    require(x < 100);
  }
  virtual override static function calc(int x) int { return super.calc(x) * 2; }
}";
    let child = "import \"mid.ark\";
contract Child(pubkey o) is Mid(o) {
  override function spend(signature s, int x) {
    super.spend(s, x);
    require(calc(x) > 10);
  }
  override static function calc(int x) int { return super.calc(x) + 3; }
}";
    let sources = [("child.ark", child), ("mid.ark", mid), ("root.ark", root)];
    assert_eq!(check("mid.ark", &files(&sources)), vec![]);
    assert_eq!(check("child.ark", &files(&sources)), vec![]);
    let out = compile(&sources).unwrap();
    let flat = "contract Child(pubkey o) {
  function spend(signature s, int x) {
    require(checkSig(s, o));
    require(x > 1);
    require(x < 100);
    require(((x + 1) * 2) + 3 > 10);
  }
}";
    let flat = compile(&[("flat.ark", flat)]).unwrap();
    assert_eq!(arkade_asm(&out, "spend"), arkade_asm(&flat, "spend"));
    assert_eq!(out.code_hash, flat.code_hash);

    // Skipping an intermediate contract without an override still resolves to Root even when
    // Child does not import Root directly.
    let pass = "import \"root.ark\"; abstract contract Mid(pubkey m) is Root(m) {}";
    let skip_child = "import \"mid.ark\";
contract Child(pubkey o) is Mid(o) {
  override function spend(signature s, int x) { super.spend(s, x); require(x < 50); }
}";
    let skip_out = compile(&[
        ("child.ark", skip_child),
        ("mid.ark", pass),
        ("root.ark", root),
    ])
    .unwrap();
    let skip_asm = arkade_asm(&skip_out, "spend");
    assert!(
        skip_asm.contains("<o> OP_CHECKSIGVERIFY") && skip_asm.contains("50 OP_LESSTHAN"),
        "{skip_asm}"
    );

    // A bodyless Root implemented by a `virtual override` Mid lets Child call `super`.
    let decl_root = "abstract contract Root() { virtual function spend(signature s); }";
    let impl_mid = "import \"root.ark\";
abstract contract Mid(pubkey k) is Root {
  virtual override function spend(signature s) { require(checkSig(s, k)); }
}";
    let leaf_child = "import \"mid.ark\";
contract Child(pubkey o) is Mid(o) {
  override function spend(signature s) { super.spend(s); require(tx.numInputs == 1); }
}";
    let impl_out = compile(&[
        ("child.ark", leaf_child),
        ("mid.ark", impl_mid),
        ("root.ark", decl_root),
    ])
    .unwrap();
    let asm = arkade_asm(&impl_out, "spend");
    assert!(
        asm.contains("<o> OP_CHECKSIGVERIFY") && asm.contains("OP_INSPECTNUMINPUTS"),
        "{asm}"
    );
}

#[test]
fn super_handles_diamonds_and_multiple_inheritance() {
    let a = "abstract contract A(pubkey ka) { virtual function f(signature s) { require(checkSig(s, ka)); } }";
    let b = "abstract contract B(pubkey kb) { virtual function f(signature s) { require(checkSig(s, kb)); } }";
    let decl_a = "abstract contract A() { virtual function f(signature s); }";

    // Diamond with a single ancestor body resolves unambiguously.
    let left = "import \"a.ark\"; abstract contract Left() is A {}";
    let right = "import \"a.ark\"; abstract contract Right() is A {}";
    let diamond = "import \"a.ark\"; import \"left.ark\"; import \"right.ark\";
contract Main(pubkey o) is Left, Right, A(o) {
  override function f(signature s) { super.f(s); require(tx.numInputs == 1); }
}";
    let out = compile(&[
        ("main.ark", diamond),
        ("left.ark", left),
        ("right.ark", right),
        ("a.ark", a),
    ])
    .unwrap();
    let asm = arkade_asm(&out, "f");
    assert!(
        asm.contains("<o> OP_CHECKSIGVERIFY") && asm.contains("OP_INSPECTNUMINPUTS"),
        "{asm}"
    );

    // `override(A, B)` where only one base provides a body resolves to that body.
    let one_body = "import \"a.ark\"; import \"b.ark\";
contract Main(pubkey o) is A, B(o) {
  override(A, B) function f(signature s) { super.f(s); require(tx.numInputs == 1); }
}";
    let out = compile(&[("main.ark", one_body), ("a.ark", decl_a), ("b.ark", b)]).unwrap();
    assert!(arkade_asm(&out, "f").contains("<o> OP_CHECKSIGVERIFY"));

    // `override(A, B)` where both bases provide bodies is ambiguous (respecting import aliases).
    let both = "import { A as Alpha } from \"a.ark\"; import { B as Beta } from \"b.ark\";
contract Main(pubkey o) is Alpha(o), Beta(o) {
  override(Alpha, Beta) function f(signature s) { super.f(s); }
}";
    let sources = files(&[("main.ark", both), ("a.ark", a), ("b.ark", b)]);
    let [error]: [_; 1] = check("main.ark", &sources).try_into().unwrap();
    assert_eq!(
        (error.file.as_str(), error.message.as_str()),
        (
            "main.ark",
            "cannot call 'super.f': 'f' has a body in more than one overridden base (Alpha, Beta)"
        )
    );
    let span = error.span.unwrap();
    assert_eq!(&both[span.start..span.end], "super.f(s)");

    // Diamond where B overrides A with a body and C bypasses B to A's body is also ambiguous.
    let mid_b = "import \"a.ark\"; abstract contract B(pubkey k) is A(k) { virtual override function f(signature s) { super.f(s); require(tx.numInputs == 1); } }";
    let mid_c = "import \"a.ark\"; abstract contract C() is A {}";
    let join = "import \"a.ark\"; import \"b.ark\"; import \"c.ark\";
contract D(pubkey o) is B(o), C {
  override(A, B) function f(signature s) { super.f(s); }
}";
    let error = compile(&[
        ("main.ark", join),
        ("b.ark", mid_b),
        ("c.ark", mid_c),
        ("a.ark", a),
    ])
    .unwrap_err();
    assert!(
        error.contains(
            "cannot call 'super.f': 'f' has a body in more than one overridden base (A, B)"
        ),
        "{error}"
    );

    // A file-scoped helper in a sibling base does not collide with `super` of a virtual helper.
    let x = "abstract contract X(pubkey ka) {
  private function valid(int v) bool { return v > 0; }
  function fx(signature s, int v) { require(checkSig(s, ka)); require(valid(v)); }
}";
    let y = "abstract contract Y(pubkey kb) {
  virtual private function valid(int v) bool { return v < 10; }
  function fy(signature s, int v) { require(checkSig(s, kb)); require(valid(v)); }
}";
    let main = "import \"x.ark\"; import \"y.ark\";
contract Main(pubkey o, pubkey p) is X(o), Y(p) {
  override private function valid(int v) bool { return super.valid(v) && v != 5; }
}";
    let out = compile(&[("main.ark", main), ("x.ark", x), ("y.ark", y)]).unwrap();
    let fy = arkade_asm(&out, "fy");
    assert!(
        fy.contains("10 OP_LESSTHAN") && fy.contains("OP_5 OP_NUMNOTEQUAL"),
        "{fy}"
    );
}

#[test]
fn super_is_rejected_where_there_is_no_single_parent_body() {
    let base = "abstract contract Base(pubkey k) {
  virtual function f(signature s) { require(checkSig(s, k)); }
  virtual function g(signature s);
  virtual function exit(signature s) tapscript { require(older(operatorExitDelay)); require(checkSig(s, k)); }
}";
    let base2 = "abstract contract Base2() { virtual function g(signature s); }";
    for (main, needle, expected) in [
        (
            "contract M() { function f() { super.f(); } }",
            "super.f()",
            "cannot call 'super.f' outside an `override` function",
        ),
        (
            "abstract contract M() { virtual function f() { super.f(); } }",
            "super.f()",
            "cannot call 'super.f' outside an `override` function",
        ),
        (
            "library L { function f() { super.f(); } }",
            "super.f()",
            "cannot call 'super.f' outside an `override` function",
        ),
        (
            "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function g(signature s) { require(checkSig(s, o)); }
  function h(signature s) { super.f(s); }
}",
            "super.f(s)",
            "cannot call 'super.f' outside an `override` function",
        ),
        (
            "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function g(signature s) { require(checkSig(s, o)); }
  test function t(signature s) { super.f(s); }
}",
            "super.f(s)",
            "cannot call 'super.f' outside an `override` function",
        ),
        (
            "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function f(signature s) { super.g(s); }
  override function g(signature s) { require(checkSig(s, o)); }
}",
            "super.g(s)",
            "cannot call 'super.g' inside 'f'; `super` can only call 'f'",
        ),
        (
            "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function g(signature s) { super.g(s); }
}",
            "super.g(s)",
            "cannot call 'super.g': 'g' in 'Base' has no body",
        ),
        (
            "import \"base.ark\"; abstract contract Mid() is Base {
  virtual override function g(signature s) { super.g(s); }
}",
            "super.g(s)",
            "cannot call 'super.g': 'g' in 'Base' has no body",
        ),
        (
            "import \"base.ark\"; import \"base2.ark\"; contract M(pubkey o) is Base(o), Base2 {
  override(Base, Base2) function g(signature s) { super.g(s); }
}",
            "super.g(s)",
            "cannot call 'super.g': none of the overridden bases (Base, Base2) has a body for 'g'",
        ),
        (
            "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function g(signature s) { require(checkSig(s, o)); }
  override function exit(signature s) { super.exit(s); }
}",
            "super.exit(s)",
            "cannot call 'super.exit': 'exit' overrides no parent function body",
        ),
        (
            "contract M() { function f() { let x = super; require(x == 1); } }",
            "super",
            "'super' is not a value on its own",
        ),
        (
            "contract M() { function f() { let x = super.f; require(x == 1); } }",
            "super.f",
            "'super.f' is not a value on its own",
        ),
        (
            "contract super() { function f() { require(true); } }",
            "super",
            "contract name 'super' is reserved",
        ),
    ] {
        let sources = files(&[("main.ark", main), ("base.ark", base), ("base2.ark", base2)]);
        let errors: Vec<_> = check("main.ark", &sources)
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        let [error]: [_; 1] = errors
            .try_into()
            .unwrap_or_else(|e| panic!("{main}: {e:?}"));
        assert_eq!(
            (error.file.as_str(), error.message.as_str()),
            ("main.ark", expected),
            "{main}"
        );
        let span = error.span.unwrap();
        assert_eq!(&main[span.start..span.end], needle, "{main}");
    }

    // Argument count, return value use, and derived bindings are still checked on `super` calls.
    let renewal = "abstract contract B(int window) {
  batchable virtual function renew() { requireRenewal(window); }
  virtual private function num(int x) int { return x + window; }
}";
    let wrong_arity =
        "import \"b.ark\"; contract M() is B(1) { batchable override function renew() { super.renew(1); } }";
    assert!(compile(&[("main.ark", wrong_arity), ("b.ark", renewal)])
        .unwrap_err()
        .contains("function 'super.renew' expects 0 arguments, got 1"));
    let unused_ret = "import \"b.ark\"; contract M() is B(1) { override private function num(int x) int { super.num(x); return x; } }";
    assert!(compile(&[("main.ark", unused_ret), ("b.ark", renewal)])
        .unwrap_err()
        .contains("return value of 'super.num' must be used"));
    let void_val = "import \"b.ark\"; contract M() is B(1) { batchable override function renew() { let x = super.renew(); require(x == 1); } }";
    assert!(compile(&[("main.ark", void_val), ("b.ark", renewal)])
        .unwrap_err()
        .contains("function 'super.renew' does not return a value"));
    // Binding `window` to 0 fails in `b.ark` when `super.renew()` runs, and passes when it does not.
    let bad_bind =
        "import \"b.ark\"; contract M() is B(0) { batchable override function renew() { super.renew(); } }";
    let error = compile(&[("main.ark", bad_bind), ("b.ark", renewal)]).unwrap_err();
    assert!(
        error.starts_with("b.ark: ")
            && error.contains("requireRenewal window must be at least 1, got 0"),
        "{error}"
    );
    let dead_parent =
        "import \"b.ark\"; contract M() is B(0) { batchable override function renew() { requireRenewal(10); } }";
    compile(&[("main.ark", dead_parent), ("b.ark", renewal)]).unwrap();
    // Tapscripts still refuse statements and arbitrary calls like `super.exit(...)`.
    let tap = "import \"base.ark\"; contract M(pubkey o) is Base(o) {
  override function g(signature s) { require(checkSig(s, o)); }
  override function exit(signature s) tapscript { super.exit(s); require(checkSig(s, o)); }
}";
    assert!(compile(&[("main.ark", tap), ("base.ark", base)])
        .unwrap_err()
        .contains("a tapscript function can hold only"));
}

#[test]
fn test_contract_runs_super_and_matches_parent_fails_message() {
    let base = "abstract contract Base(int min) {
  virtual private function check(int x) int {
    require(x >= min, \"below min\");
    return x + min;
  }
  function spend(int x) { require(check(x) > 0); }
}";
    let child = "import \"base.ark\";
contract Child(int k) is Base(k) {
  override private function check(int x) int { return super.check(x) * 2; }
}";
    let tests = "import \"child.ark\";
test contract ChildTest() is Child(5) {
  test function doubles() { require(check(6) == 22); }
  @fails(\"below min\")
  test function rejectsLow() { require(check(4) > 0); }
}";
    let sources = files(&[
        ("child.t.ark", tests),
        ("child.ark", child),
        ("base.ark", base),
    ]);
    let artifact = analyze("child.t.ark", &sources)
        .compile_tests(Default::default())
        .unwrap();
    assert_eq!(artifact.tests.len(), 2);
    assert_eq!(artifact.tests[1].fails.as_deref(), Some("below min"));
    assert!(artifact.tests[0]
        .arkade
        .asm
        .join(" ")
        .contains("OP_5 OP_ADD OP_2 OP_MUL 22 OP_NUMEQUAL"));
}

#[test]
fn super_regression_unrelated_static_inherited_override_spend_group_recursion_and_lints() {
    // 1. Calling a non-virtual static helper on an unrelated abstract contract does not leak it
    // into the derived contract's inherited functions or apply the derived contract's `@deny`.
    let other = "abstract contract Other() {
  static function helper(int x) int { int unused = 1; return x + 2; }
}";
    let base = "abstract contract Base(pubkey k) {
  virtual function spend(signature s, int x) { require(checkSig(s, k)); require(x > 0); }
}";
    let child = "import \"base.ark\"; import \"other.ark\";
@deny(unused-variable)
contract Child(pubkey o) is Base(o) {
  override function spend(signature s, int x) {
    super.spend(s, x);
    require(Other.helper(x) > 0);
  }
}";
    let sources = [
        ("child.ark", child),
        ("base.ark", base),
        ("other.ark", other),
    ];
    let out = compile(&sources).unwrap();
    assert!(arkade_asm(&out, "spend").contains("OP_2 OP_ADD"));
    let diagnostics = check("child.ark", &files(&sources));
    assert!(
        diagnostics.iter().all(|d| d.severity == Severity::Warning),
        "{diagnostics:?}"
    );

    // 2. Concrete Child inheriting an intermediate override that calls `super` (without Child
    // itself overriding the function) runs both Mid and Root with Child's derived bindings.
    let root = "abstract contract Root(pubkey k, int window) {
  batchable virtual function spend(signature s) { require(checkSig(s, k)); requireRenewal(window); }
}";
    let mid = "import \"root.ark\";
abstract contract Mid(pubkey m, int w) is Root(m, w) {
  batchable override function spend(signature s) { super.spend(s); require(tx.numInputs == 1); }
}";
    let inherit_child = "import \"mid.ark\";\ncontract Child(pubkey o) is Mid(o, 10) {}";
    let sources = [
        ("child.ark", inherit_child),
        ("mid.ark", mid),
        ("root.ark", root),
    ];
    assert_eq!(check("child.ark", &files(&sources)), vec![]);
    let out = compile(&sources).unwrap();
    let groups: Vec<_> = out.functions.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(groups, ["spend"]);
    let spend = arkade_asm(&out, "spend");
    assert!(
        spend.contains("<o> OP_CHECKSIGVERIFY")
            && spend.contains("OP_10")
            && spend.contains("OP_INSPECTNUMINPUTS"),
        "{spend}"
    );
    let bad_child = inherit_child.replace("Mid(o, 10)", "Mid(o, 0)");
    let error = compile(&[
        ("child.ark", &bad_child),
        ("mid.ark", mid),
        ("root.ark", root),
    ])
    .unwrap_err();
    assert!(
        error.starts_with("root.ark: ")
            && error.contains("requireRenewal window must be at least 1, got 0"),
        "{error}"
    );

    // 3. Same-name tapscript leaf beside an overridden Arkade Script function calling `super`:
    // check spend group, Arkade Script, leaves, and witness shapes.
    let grouped_base = "abstract contract Base(pubkey keyA) {
  virtual function settle(signature aSig, int minOut) {
    require(checkSig(aSig, keyA));
    require(tx.outputs[0].value >= minOut);
  }
  function settle(signature aSig, signature opSig) tapscript {
    require(checkMultisig([keyA, tweak(operator, settle)], [aSig, opSig]));
  }
}";
    let grouped_child = "import \"base.ark\";
contract Child(pubkey owner, int cap) is Base(owner) {
  override function settle(signature sig, int amount) {
    super.settle(sig, amount);
    require(amount <= cap);
  }
}";
    let grouped_sources = [("child.ark", grouped_child), ("base.ark", grouped_base)];
    assert_eq!(check("child.ark", &files(&grouped_sources)), vec![]);
    let out = compile(&grouped_sources).unwrap();
    assert_eq!(out.functions.len(), 1);
    let group = &out.functions[0];
    assert_eq!(group.name, "settle");
    let arkade = group
        .arkade
        .as_ref()
        .expect("spend group has Arkade Script");
    let arkade_inputs: Vec<_> = arkade.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(arkade_inputs, ["sig", "amount"]);
    let settle_asm = arkade_asm(&out, "settle");
    assert!(
        settle_asm.contains("<owner> OP_CHECKSIGVERIFY") && settle_asm.contains("<cap>"),
        "{settle_asm}"
    );
    let leaves: Vec<_> = group.leaves.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(leaves, ["settle"]);
    assert_eq!(
        leaf_asm(&out, "settle", "settle"),
        "<owner> OP_CHECKSIGVERIFY <OPERATOR_KEY:settle> OP_CHECKSIG"
    );
    assert_eq!(witness_names(&out, "settle", "settle"), ["aSig", "opSig"]);

    // 4. Mutual recursion through `super` + virtual dispatch is rejected.
    let rec_base = "abstract contract Base() {
  virtual private function a(int x) bool { return b(x); }
  virtual private function b(int x) bool { return x > 0; }
  function spend(int x) { require(a(x)); }
}";
    let rec_child = "import \"base.ark\";
contract Child() is Base {
  override private function a(int x) bool { return super.a(x); }
  override private function b(int x) bool { return a(x); }
}";
    let error = compile(&[("child.ark", rec_child), ("base.ark", rec_base)]).unwrap_err();
    assert!(error.contains("recursive function call:"), "{error}");
    assert!(
        error.contains("a -> Base.a -> b -> a") || error.contains("b -> a -> Base.a -> b"),
        "{error}"
    );

    // 5. Nested and branched `super` calls compile and execute in order.
    let multi_base = "abstract contract Base(pubkey k) {
  virtual private function calc(int x) int { return x + 3; }
  virtual function spend(signature s, int x) { require(checkSig(s, k)); require(x > 0); }
}";
    let multi_child = "import \"base.ark\";
contract Child(pubkey o) is Base(o) {
  override private function calc(int x) int { return super.calc(super.calc(x)); }
  override function spend(signature s, int x) {
    if (x > 0) {
      super.spend(s, calc(x));
    } else {
      super.spend(s, calc(-x));
    }
  }
}";
    let multi_out = compile(&[("child.ark", multi_child), ("base.ark", multi_base)]).unwrap();
    let multi_asm = arkade_asm(&multi_out, "spend");
    assert!(
        multi_asm.contains("<o>")
            && multi_asm.contains("OP_IF OP_CHECKSIGVERIFY OP_3 OP_ADD OP_3 OP_ADD")
            && multi_asm.contains("OP_ELSE OP_CHECKSIGVERIFY OP_NEGATE OP_3 OP_ADD OP_3 OP_ADD"),
        "{multi_asm}"
    );

    // 6. Wrong argument type on `super.fn(...)` is rejected.
    let wrong_type = "import \"base.ark\";
contract Child(pubkey o) is Base(o) {
  override private function calc(int x) int { return super.calc(true) + x; }
}";
    let error = compile(&[("child.ark", wrong_type), ("base.ark", multi_base)]).unwrap_err();
    assert!(
        error.contains("argument 'x' to 'super.calc': expected 'int', got 'bool'"),
        "{error}"
    );

    // 7. `unused-parameter` lint: bound constructor param used only in `super.spend` is not
    // flagged, whereas overriding without calling `super.spend` flags it as unused.
    let uses_super = "import \"base.ark\";
contract Child(pubkey o, pubkey unusedIfSkipped) is Base(unusedIfSkipped) {
  override function spend(signature s, int x) {
    require(checkSig(s, o));
    super.spend(s, x);
  }
}";
    assert_eq!(
        check(
            "child.ark",
            &files(&[("child.ark", uses_super), ("base.ark", base)])
        ),
        vec![]
    );
    let skips_super = "import \"base.ark\";
contract Child(pubkey o, pubkey unusedIfSkipped) is Base(unusedIfSkipped) {
  override function spend(signature s, int x) {
    require(checkSig(s, o));
    require(x > 0);
  }
}";
    let [warning]: [_; 1] = check(
        "child.ark",
        &files(&[("child.ark", skips_super), ("base.ark", base)]),
    )
    .try_into()
    .unwrap();
    assert_eq!(
        (warning.file.as_str(), warning.message.as_str()),
        (
            "child.ark",
            "constructor parameter 'unusedIfSkipped' is never used"
        )
    );
}

#[test]
fn witness_choice_lints_follow_super_and_helper_calls() {
    let base_key = "abstract contract Base() {
  virtual function spend(signature s, pubkey k) {
    require(checkSig(s, k));
  }
}";
    let unbound_child = "import \"base.ark\";
@deny(signer-from-witness)
contract Child() is Base() {
  override function spend(signature s, pubkey k) {
    super.spend(s, k);
  }
}";
    let diagnostics = check(
        "child.ark",
        &files(&[("child.ark", unbound_child), ("base.ark", base_key)]),
    );
    let denied = diagnostics
        .iter()
        .find(|d| d.file == "child.ark" && d.code.as_deref() == Some("signer-from-witness"))
        .expect("denied signer-from-witness in child.ark");
    assert_eq!(denied.severity, arkade_compiler::Severity::Error);
    let span = denied.span.unwrap();
    assert_eq!(&unbound_child[span.start..span.end], "super.spend(s, k)");
    assert!(compile(&[("child.ark", unbound_child), ("base.ark", base_key)]).is_err());

    // Constraining `k` in Child or passing a constructor param satisfies `@deny(signer-from-witness)`.
    let bound_child = "import \"base.ark\";
@deny(signer-from-witness)
contract Child(bytes32 hash) is Base() {
  override function spend(signature s, pubkey k) {
    require(sha256(k) == hash);
    super.spend(s, k);
  }
}";
    assert!(compile(&[("child.ark", bound_child), ("base.ark", base_key)]).is_ok());

    let base_helper = "abstract contract Base() {
  virtual private function verify(signature s, pubkey k) {
    require(checkSig(s, k));
  }
}";
    let ctor_key_child = "import \"base.ark\";
@deny(signer-from-witness)
contract Child(pubkey owner) is Base() {
  override private function verify(signature s, pubkey k) {
    super.verify(s, k);
  }
  function safe(signature s) {
    verify(s, owner);
  }
}";
    compile(&[("child.ark", ctor_key_child), ("base.ark", base_helper)]).unwrap();

    let witness_key_helper_child = "import \"base.ark\";
@deny(signer-from-witness)
contract Child() is Base() {
  override private function verify(signature s, pubkey k) {
    super.verify(s, k);
  }
  function spend(signature s, pubkey k) {
    verify(s, k);
  }
}";
    let error = compile(&[
        ("child.ark", witness_key_helper_child),
        ("base.ark", base_helper),
    ])
    .unwrap_err();
    assert!(error.contains("error[signer-from-witness]"), "{error}");

    // Multisig threshold and `checkSigFromStack` message forwarded via `super.` are also caught.
    let base_threshold = "abstract contract Base(pubkey a, pubkey b) {
  virtual function spend(signature s1, signature s2, int n) {
    require(checkMultisig([a, b], [s1, s2], n));
  }
}";
    let child_threshold = "import \"base.ark\";
@deny(signer-from-witness)
contract Child(pubkey a, pubkey b) is Base(a, b) {
  override function spend(signature s1, signature s2, int n) {
    super.spend(s1, s2, n);
  }
}";
    let error =
        compile(&[("child.ark", child_threshold), ("base.ark", base_threshold)]).unwrap_err();
    assert!(error.contains("error[signer-from-witness]"), "{error}");

    let base_oracle = "abstract contract Base(pubkey oracle) {
  virtual function spend(signature s, bytes32 m) {
    require(checkSigFromStack(s, oracle, m));
    require(tx.outputs[this.activeInputIndex].script == tx.input.current.script);
    require(tx.outputs[this.activeInputIndex].value >= 1);
  }
}";
    let child_oracle = "import \"base.ark\";
@deny(oracle-message-unbound)
contract Child(pubkey oracle) is Base(oracle) {
  override function spend(signature s, bytes32 m) {
    super.spend(s, m);
  }
}";
    let error = compile(&[("child.ark", child_oracle), ("base.ark", base_oracle)]).unwrap_err();
    assert!(error.contains("error[oracle-message-unbound]"), "{error}");

    // Inherited intermediate `override` calling `super.` inherits Child's `@deny`.
    let mid = "import \"base.ark\";
abstract contract Mid() is Base() {
  override function spend(signature s, pubkey k) {
    super.spend(s, k);
  }
}";
    let grand_child = "import \"mid.ark\";
@deny(signer-from-witness)
contract Child() is Mid() {}";
    let error = compile(&[
        ("child.ark", grand_child),
        ("mid.ark", mid),
        ("base.ark", base_key),
    ])
    .unwrap_err();
    assert!(error.contains("error[signer-from-witness]"), "{error}");

    // Same-file private helpers forwarding an unconstrained witness key are also caught.
    let private_helper_bad = "@deny(signer-from-witness)
contract C(pubkey owner) {
  private function verify(signature s, pubkey k) { require(checkSig(s, k)); }
  function spend(signature s, pubkey k) { verify(s, k); }
  function safe(signature s) { verify(s, owner); }
}";
    let error = compile(&[("c.ark", private_helper_bad)]).unwrap_err();
    assert!(error.contains("error[signer-from-witness]"), "{error}");

    let private_helper_ok = "@deny(signer-from-witness)
contract C(pubkey owner, bytes32 hash) {
  private function verify(signature s, pubkey k) { require(checkSig(s, k)); }
  function spend(signature s, pubkey k) { require(sha256(k) == hash); verify(s, k); }
  function safe(signature s) { verify(s, owner); }
}";
    assert!(compile(&[("c.ark", private_helper_ok)]).is_ok());
}
