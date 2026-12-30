use arkade_compiler::analyze;
use arkade_compiler::symbols::{Definition, SymbolKind, Symbols};
use std::collections::BTreeMap;

const FEES: &str = "library Fees {
    const int DELAY = 144;
    function calculate(int amount) int { return amount * 2; }
}";

const MAIN: &str = "import \"fees.ark\";
struct Point { int x; }
contract Vault(Point p, pubkey owner) {
    const int LIMIT = 3;
    function spend(signature sig, int[2] xs) {
        let total = xs[0] + LIMIT;
        for (i, x) in xs {
            int doubled = x * 2; doubled = doubled + i;
            require(doubled + i >= Fees.calculate(x) + Fees.DELAY);
        }
        require(checkSig(sig, owner));
        require(helper(total) == p.x);
        require(tx.outputs[0].script == tx.input.current.script);
    }
    private function helper(int amount) int { return amount + Vault.LIMIT; }
    function unilateral(signature ownerSig) tapscript {
        require(older(blocks(144)));
        require(checkSig(ownerSig, owner));
    }
}";

fn project(main: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("main.ark".to_string(), main.to_string()),
        ("fees.ark".to_string(), FEES.to_string()),
    ])
}

fn position(source: &str, offset: usize) -> String {
    let before = &source[..offset];
    let line = before.matches('\n').count() + 1;
    let column = offset - before.rfind('\n').map_or(0, |newline| newline + 1) + 1;
    format!("{line}:{column}")
}

fn describe(files: &BTreeMap<String, String>, definition: &Definition) -> String {
    let ty = definition
        .ty
        .as_ref()
        .map(|ty| format!(" {ty}"))
        .unwrap_or_default();
    let at = position(&files[&definition.file], definition.span.start);
    format!(
        "{:?} {}{ty} {}:{at}",
        definition.kind, definition.name, definition.file
    )
}

fn references(files: &BTreeMap<String, String>, symbols: &Symbols) -> Vec<String> {
    symbols
        .references()
        .iter()
        .map(|reference| {
            let source = &files[&reference.file];
            let text = &source[reference.span.start..reference.span.end];
            let at = position(source, reference.span.start);
            let definition = &symbols.definitions()[reference.definition];
            format!(
                "{}:{at} {text} -> {}",
                reference.file,
                describe(files, definition)
            )
        })
        .collect()
}

#[test]
fn symbols_resolve_bindings_calls_and_constants_across_files() {
    let files = project(MAIN);
    let analysis = analyze("main.ark", &files);
    assert!(
        analysis.diagnostics().is_empty(),
        "{:?}",
        analysis.diagnostics()
    );
    let symbols = analysis.symbols();
    let definitions: Vec<_> = symbols
        .definitions()
        .iter()
        .map(|definition| describe(&files, definition))
        .collect();
    assert_eq!(
        definitions,
        [
            "Library Fees fees.ark:1:9",
            "Constant DELAY int fees.ark:2:15",
            "Function calculate int fees.ark:3:14",
            "Parameter amount int fees.ark:3:28",
            "Contract Vault main.ark:3:10",
            "Struct Point main.ark:2:8",
            "Field x int main.ark:2:20",
            "Constant LIMIT int main.ark:4:15",
            "Function spend main.ark:5:14",
            "Function helper int main.ark:15:22",
            "Tapscript unilateral main.ark:16:14",
            "Parameter ownerSig signature main.ark:16:35",
            "Parameter p Point main.ark:3:22",
            "Parameter owner pubkey main.ark:3:32",
            "Parameter sig signature main.ark:5:30",
            "Parameter xs int[2] main.ark:5:42",
            "Variable total int main.ark:6:13",
            "Variable i int main.ark:7:14",
            "Variable x int main.ark:7:17",
            "Variable doubled int main.ark:8:17",
            "Parameter amount int main.ark:15:33",
        ]
    );
    assert_eq!(
        references(&files, symbols),
        [
            "fees.ark:3:49 amount -> Parameter amount int fees.ark:3:28",
            "main.ark:6:21 xs -> Parameter xs int[2] main.ark:5:42",
            "main.ark:6:29 LIMIT -> Constant LIMIT int main.ark:4:15",
            "main.ark:7:23 xs -> Parameter xs int[2] main.ark:5:42",
            "main.ark:8:27 x -> Variable x int main.ark:7:17",
            "main.ark:8:34 doubled -> Variable doubled int main.ark:8:17",
            "main.ark:8:44 doubled -> Variable doubled int main.ark:8:17",
            "main.ark:8:54 i -> Variable i int main.ark:7:14",
            "main.ark:9:21 doubled -> Variable doubled int main.ark:8:17",
            "main.ark:9:31 i -> Variable i int main.ark:7:14",
            "main.ark:9:36 Fees -> Library Fees fees.ark:1:9",
            "main.ark:9:41 calculate -> Function calculate int fees.ark:3:14",
            "main.ark:9:51 x -> Variable x int main.ark:7:17",
            "main.ark:9:56 Fees -> Library Fees fees.ark:1:9",
            "main.ark:9:61 DELAY -> Constant DELAY int fees.ark:2:15",
            "main.ark:11:26 sig -> Parameter sig signature main.ark:5:30",
            "main.ark:11:31 owner -> Parameter owner pubkey main.ark:3:32",
            "main.ark:12:17 helper -> Function helper int main.ark:15:22",
            "main.ark:12:24 total -> Variable total int main.ark:6:13",
            "main.ark:12:34 p -> Parameter p Point main.ark:3:22",
            "main.ark:15:54 amount -> Parameter amount int main.ark:15:33",
            "main.ark:15:63 Vault -> Contract Vault main.ark:3:10",
            "main.ark:15:69 LIMIT -> Constant LIMIT int main.ark:4:15",
            "main.ark:18:26 ownerSig -> Parameter ownerSig signature main.ark:16:35",
            "main.ark:18:36 owner -> Parameter owner pubkey main.ark:3:32",
        ]
    );
}

#[test]
fn a_call_means_the_helper_and_not_the_tapscript_that_shares_its_name() {
    let source = "contract C(int min) { function spend(int x) { pay(x); } private function pay(int x) { require(x > min); } function pay(signature s) tapscript { require(checkSig(s, tweak(operator, pay))); } }";
    let analysis = analyze("main.ark", &[("main.ark".into(), source.into())].into());
    let call = source.find("pay(x)").unwrap();
    let callee = analysis.symbols().definition_at("main.ark", call);
    assert_eq!(callee.unwrap().kind, SymbolKind::Function);
    let visible = analysis.symbols().visible_at("main.ark", call);
    let (_, completed) = visible.iter().find(|(name, _)| *name == "pay").unwrap();
    assert_eq!(completed.kind, SymbolKind::Function);
}

#[test]
fn definition_at_finds_a_name_from_its_uses_and_locals_are_visible_in_their_block() {
    let files = project(MAIN);
    let analysis = analyze("main.ark", &files);
    let symbols = analysis.symbols();
    let use_end = MAIN.find("doubled + i").unwrap() + "doubled".len();
    let doubled = symbols.definition_at("main.ark", use_end).unwrap();
    assert_eq!(
        describe(&files, doubled),
        "Variable doubled int main.ark:8:17"
    );
    assert_eq!(
        symbols.definition_at("main.ark", doubled.span.start),
        Some(doubled)
    );
    let visible = doubled.visible.unwrap();
    assert_eq!(
        &MAIN[visible.start..visible.end].lines().last(),
        &Some("        }")
    );
    let amount = symbols.definition_at("fees.ark", FEES.find("amount * 2").unwrap());
    assert_eq!(
        describe(&files, amount.unwrap()),
        "Parameter amount int fees.ark:3:28"
    );
    let xs = symbols
        .definition_at("main.ark", MAIN.find("xs[0]").unwrap())
        .unwrap();
    assert_eq!(xs.kind, SymbolKind::Parameter);
    let function = xs.visible.unwrap();
    assert!(MAIN[function.start..function.end].starts_with("function spend"));
    assert!(MAIN[function.start..function.end].ends_with('}'));
}

#[test]
fn symbols_survive_validation_errors() {
    let source = "contract C() { function spend(int n) { let m = n + 1; require(m > k); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    assert!(analysis.contract().is_none());
    assert!(!analysis.diagnostics().is_empty());
    let m = analysis
        .symbols()
        .definition_at("main.ark", source.find("m > k").unwrap())
        .unwrap();
    assert_eq!(describe(&files, m), "Variable m int main.ark:1:44");
}

#[test]
fn symbols_survive_constant_and_scope_errors() {
    for source in [
        "contract C() { function spend(int n, int[Q] xs) { require(n > 0); } }",
        "contract C() { function spend(int n, Missing m) { require(n > 0); } }",
    ] {
        let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
        let analysis = analyze("main.ark", &files);
        assert!(analysis.contract().is_none());
        let n = analysis
            .symbols()
            .definition_at("main.ark", source.find("n > 0").unwrap());
        assert_eq!(n.map(|n| n.kind), Some(SymbolKind::Parameter), "{source}");
    }
}

#[test]
fn an_inferred_local_is_typed_in_a_file_that_fails_a_scope_check() {
    let source = "contract C() { function spend(int n, Missing m) { let total = n + 1; require(total > 0); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    assert!(analysis.contract().is_none());
    let total = analysis
        .symbols()
        .definition_at("main.ark", source.find("total > 0").unwrap())
        .unwrap();
    assert_eq!(describe(&files, total), "Variable total int main.ark:1:55");
}

#[test]
fn references_in_parentheses_and_after_new_cover_the_name() {
    let source = "import \"d.ark\";
contract C(int a) {
    const int K = 1;
    function spend(int n) {
        require(( n ) + (/* the
            helper */ h(a)) > (K));
        require(tx.outputs[0].script == new // D
            /* D */ D(a));
    }
    private function h(int x) int { return x; }
}";
    let files = BTreeMap::from([
        ("main.ark".to_string(), source.to_string()),
        (
            "d.ark".to_string(),
            "contract D(int a) { function spend() { require(true); } }".to_string(),
        ),
    ]);
    let analysis = analyze("main.ark", &files);
    let symbols = analysis.symbols();
    let mut names: Vec<_> = symbols
        .references()
        .iter()
        .map(|reference| {
            let text = &source[reference.span.start..reference.span.end];
            assert_eq!(text, symbols.definitions()[reference.definition].name);
            text
        })
        .collect();
    names.sort();
    assert_eq!(names, ["D", "K", "a", "a", "h", "n", "x"]);
}

#[test]
fn a_local_is_visible_to_the_end_of_its_branch() {
    let source = "contract C() { function spend(int n) { if (n > 0) { let a = n; require(a == 1); } else { let b = n; require(b == 0); } } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    for (local, visible) in [
        ("a = n", " require(a == 1); }"),
        ("b = n", " require(b == 0); }"),
    ] {
        let definition = analysis
            .symbols()
            .definition_at("main.ark", source.find(local).unwrap())
            .unwrap();
        let span = definition.visible.unwrap();
        assert_eq!(&source[span.start..span.end], visible);
    }
    let after_branch = source.find(" else").unwrap();
    let visible = analysis.symbols().visible_at("main.ark", after_branch);
    assert!(!visible.iter().any(|(name, _)| *name == "a"), "{visible:?}");
}

#[test]
fn a_range_index_is_an_int_visible_in_its_loop_body() {
    let source = "contract C() { function spend(int n) { for (i) in 0..2 { require(n > i); } require(n > 0); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    let definition = analysis
        .symbols()
        .definition_at("main.ark", source.find("i)").unwrap())
        .unwrap();
    assert_eq!(definition.ty.as_ref().unwrap().to_string(), "int");
    let span = definition.visible.unwrap();
    assert_eq!(&source[span.start..span.end], " { require(n > i); }");
    let read = source.find("> i").unwrap() + 2;
    assert_eq!(
        analysis.symbols().definition_at("main.ark", read).unwrap(),
        definition
    );
}

#[test]
fn visible_names_follow_blocks_and_include_imports() {
    let files = project(MAIN);
    let analysis = analyze("main.ark", &files);
    let visible = |needle: &str| {
        let offset = MAIN.find(needle).unwrap();
        let names: Vec<String> = analysis
            .symbols()
            .visible_at("main.ark", offset)
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        names
    };
    let in_loop = visible("require(doubled");
    for name in [
        "doubled",
        "i",
        "x",
        "total",
        "xs",
        "sig",
        "owner",
        "LIMIT",
        "Fees",
        "Fees.calculate",
        "Fees.DELAY",
        "Point",
        "helper",
    ] {
        assert!(in_loop.iter().any(|n| n == name), "{name}: {in_loop:?}");
    }
    let after_loop = visible("require(checkSig");
    assert!(
        !after_loop.iter().any(|n| n == "doubled" || n == "i"),
        "{after_loop:?}"
    );
    let before_total = visible("let total");
    assert!(
        !before_total.iter().any(|n| n == "total"),
        "{before_total:?}"
    );
    let in_initializer = visible("xs[0] + LIMIT");
    assert!(
        !in_initializer.iter().any(|n| n == "total"),
        "{in_initializer:?}"
    );
    assert!(!in_loop.iter().any(|n| n == "spend" || n == "Vault.spend"));
    let in_tapscript = visible("checkSig(ownerSig");
    assert!(
        in_tapscript.iter().any(|n| n == "ownerSig") && !in_tapscript.iter().any(|n| n == "sig"),
        "{in_tapscript:?}"
    );
    let in_helper = visible("return amount");
    assert!(
        in_helper.iter().any(|n| n == "amount") && !in_helper.iter().any(|n| n == "sig"),
        "{in_helper:?}"
    );
}

#[test]
fn a_shadowing_name_is_visible_once_as_the_inner_definition() {
    let source = "contract C(int amount) { function spend(int amount) { require(amount > 0); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    let offset = source.find("amount > 0").unwrap();
    let amounts: Vec<_> = analysis
        .symbols()
        .visible_at("main.ark", offset)
        .into_iter()
        .filter(|(name, _)| *name == "amount")
        .map(|(_, definition)| definition.span.start)
        .collect();
    assert_eq!(amounts, [source.rfind("int amount)").unwrap() + 4]);
}

#[test]
fn a_file_keeps_its_names_when_an_import_fails() {
    let main = "import \"fees.ark\";\ncontract C(int limit) { function spend(int n) { require(n > limit); } }";
    for (fees, imported) in [
        ("library Fees {", None),
        (
            "library Fees { function f(int a) int { return a + nope; } }",
            Some("Fees.f"),
        ),
        ("struct C { int x; }", None),
    ] {
        let files = BTreeMap::from([
            ("main.ark".to_string(), main.to_string()),
            ("fees.ark".to_string(), fees.to_string()),
        ]);
        let analysis = analyze("main.ark", &files);
        assert!(analysis.contract().is_none(), "{fees}");
        let offset = main.find("require").unwrap();
        let visible: Vec<_> = analysis
            .symbols()
            .visible_at("main.ark", offset)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert!(
            visible.contains(&"limit") && visible.contains(&"n"),
            "{fees}: {visible:?}"
        );
        assert!(
            imported.is_none_or(|name| visible.contains(&name)),
            "{visible:?}"
        );
    }
}

#[test]
fn a_selective_import_limits_the_names_seen_and_resolves_the_names_listed() {
    let types = "struct Policy { int maximum; }
struct Other { int x; }
library Limits { const int CAP = 5; function cap() int { return CAP; } }";
    let main = "import { Policy } from \"types.ark\";
import \"fees.ark\";
contract C(Policy p) { function spend(int n) { require(n >= Fees.DELAY + p.maximum); } }";
    let files = BTreeMap::from([
        ("main.ark".to_string(), main.to_string()),
        ("types.ark".to_string(), types.to_string()),
        ("fees.ark".to_string(), FEES.to_string()),
    ]);
    let analysis = analyze("main.ark", &files);
    assert!(
        analysis.contract().is_some(),
        "{:?}",
        analysis.diagnostics()
    );
    let symbols = analysis.symbols();
    let visible: Vec<_> = symbols
        .visible_at("main.ark", main.find("require").unwrap())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for name in ["Policy", "Fees", "Fees.DELAY", "Fees.calculate", "p", "n"] {
        assert!(visible.contains(&name), "{name}: {visible:?}");
    }
    for name in ["Other", "Limits", "Limits.CAP", "Limits.cap"] {
        assert!(!visible.contains(&name), "{name}: {visible:?}");
    }
    let listed = main.find("Policy").unwrap();
    let definition = symbols.definition_at("main.ark", listed).unwrap();
    assert_eq!(describe(&files, definition), "Struct Policy types.ark:1:8");
    let reference = "main.ark:1:10 Policy -> Struct Policy types.ark:1:8".to_string();
    assert!(references(&files, symbols).contains(&reference));
}

#[test]
fn an_alias_is_the_name_seen_and_resolves_to_the_declaration() {
    let types = "struct Policy { int maximum; }
contract Child(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }";
    let main = "import { Policy as Limits, Child as Kid } from \"types.ark\";
import { Fees as Costs } from \"fees.ark\";
struct Policy { int x; }
contract C(Limits l, Policy own, pubkey k) {
    function spend(signature s, int n) {
        require(n >= Costs.DELAY + Costs.calculate(l.maximum) + own.x);
        require(tx.outputs[0].script == new Kid(k));
        require(checkSig(s, k));
    }
}";
    let files = BTreeMap::from([
        ("main.ark".to_string(), main.to_string()),
        ("types.ark".to_string(), types.to_string()),
        ("fees.ark".to_string(), FEES.to_string()),
    ]);
    let analysis = analyze("main.ark", &files);
    assert!(
        analysis.contract().is_some(),
        "{:?}",
        analysis.diagnostics()
    );
    let symbols = analysis.symbols();
    let visible: BTreeMap<_, _> = symbols
        .visible_at("main.ark", main.find("require").unwrap())
        .into_iter()
        .map(|(name, definition)| (name, describe(&files, definition)))
        .collect();
    for (name, definition) in [
        ("Limits", "Struct Policy types.ark:1:8"),
        ("Policy", "Struct Policy main.ark:3:8"),
        ("Kid", "Contract Child types.ark:2:10"),
        ("Costs", "Library Fees fees.ark:1:9"),
        ("Costs.DELAY", "Constant DELAY int fees.ark:2:15"),
        ("Costs.calculate", "Function calculate int fees.ark:3:14"),
    ] {
        assert_eq!(
            visible.get(name).map(String::as_str),
            Some(definition),
            "{name}"
        );
    }
    for name in ["Child", "Fees", "Fees.DELAY", "Fees.calculate"] {
        assert!(!visible.contains_key(name), "{name}: {visible:?}");
    }
    // The listed name, its alias, and each use of the alias lead to the declaration.
    for (at, definition) in [
        ("Policy as", "Struct Policy types.ark:1:8"),
        ("Limits,", "Struct Policy types.ark:1:8"),
        ("Child as", "Contract Child types.ark:2:10"),
        ("Kid }", "Contract Child types.ark:2:10"),
        ("Kid(k)", "Contract Child types.ark:2:10"),
        ("Costs }", "Library Fees fees.ark:1:9"),
        ("Costs.calculate", "Library Fees fees.ark:1:9"),
        ("calculate(l", "Function calculate int fees.ark:3:14"),
    ] {
        let found = symbols.definition_at("main.ark", main.find(at).unwrap());
        let found = found.map(|definition| describe(&files, definition));
        assert_eq!(found.as_deref(), Some(definition), "{at}");
    }
}

#[test]
fn members_spaced_around_the_dot_resolve_to_their_definitions() {
    let main = MAIN.replace(
        "Fees.calculate(x) + Fees.DELAY",
        "Fees . calculate(x) + Fees /* fee */ . DELAY",
    );
    let files = project(&main);
    let analysis = analyze("main.ark", &files);
    for (spelled, name) in [("calculate(x)", "calculate"), ("DELAY);", "DELAY")] {
        let offset = main.find(spelled).expect("spelled in main");
        let definition = analysis.symbols().definition_at("main.ark", offset);
        assert_eq!(definition.map(|d| d.name.as_str()), Some(name), "{spelled}");
    }
}

#[test]
fn a_type_sized_by_a_constant_is_shown_with_its_size() {
    let source = "struct Pair { int[N] both; } contract C(pubkey[N] keys) { const int N = 2; function spend(int[N] xs, signature s) { int[N] ys = xs; require(ys[0] > 0); require(checkSig(s, keys[0])); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    for (name, ty) in [
        ("both;", "int[2]"),
        ("keys)", "pubkey[2]"),
        ("xs,", "int[2]"),
        ("ys =", "int[2]"),
    ] {
        let definition = analysis
            .symbols()
            .definition_at("main.ark", source.find(name).unwrap())
            .unwrap();
        assert_eq!(definition.ty.as_ref().unwrap().to_string(), ty, "{name}");
    }
}

#[test]
fn a_duplicated_helper_completes_as_its_first_declaration() {
    let source = "contract C(pubkey owner) { private function helper(int a) int { return a; } private function helper(int a) bool { return a > 0; } function spend(signature s, int n) { require(helper(n) > 0); require(checkSig(s, owner)); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let analysis = analyze("main.ark", &files);
    let symbols = analysis.symbols();
    let call = source.find("helper(n)").unwrap();
    let visible = symbols.visible_at("main.ark", call);
    let (_, completed) = visible.iter().find(|(name, _)| *name == "helper").unwrap();
    assert_eq!(*completed, symbols.definition_at("main.ark", call).unwrap());
    assert_eq!(completed.ty.as_ref().unwrap().to_string(), "int");
}

#[test]
fn kind_names_are_the_npm_symbol_kinds() {
    use SymbolKind::*;
    let npm = include_str!("../../npm/src/index.ts");
    let union = (npm.lines())
        .find_map(|line| line.strip_prefix("export type SymbolKind = "))
        .expect("npm declares SymbolKind");
    let kinds = [
        Contract, Library, Struct, Constant, Function, Tapscript, Parameter, Variable, Field,
    ];
    let names: Vec<_> = kinds
        .iter()
        .map(|kind| format!("\"{}\"", kind.name()))
        .collect();
    assert_eq!(names.join(" | ") + ";", union);
}

#[test]
fn an_is_clause_references_its_bases_and_arguments() {
    let files = BTreeMap::from([
        (
            "main.ark".to_string(),
            "import \"base.ark\";\ncontract Main(pubkey owner) is Base(owner) {}".to_string(),
        ),
        (
            "base.ark".to_string(),
            "abstract contract Base(pubkey key) {\n  function spend(signature s) { require(checkSig(s, key)); }\n}"
                .to_string(),
        ),
    ]);
    let analysis = analyze("main.ark", &files);
    let references = references(&files, analysis.symbols());
    let clause: Vec<_> = (references.iter())
        .filter(|r| r.starts_with("main.ark:2:"))
        .collect();
    assert_eq!(
        clause,
        [
            "main.ark:2:32 Base -> Contract Base base.ark:1:19",
            "main.ark:2:37 owner -> Parameter owner pubkey main.ark:2:22",
        ],
        "{references:?}"
    );
}

#[test]
fn an_override_list_references_its_bases() {
    let base = |name: &str| {
        format!("abstract contract {name}(pubkey k) {{\n  virtual function f(signature s) {{ require(checkSig(s, k)); }}\n}}")
    };
    let files = BTreeMap::from([
        (
            "main.ark".to_string(),
            "import \"a.ark\";\nimport { B as Bee } from \"b.ark\";\ncontract Main(pubkey o) is A(o), Bee(o) {\n  override(Bee, A) function f(signature s) { require(checkSig(s, o)); }\n}".to_string(),
        ),
        ("a.ark".to_string(), base("A")),
        ("b.ark".to_string(), base("B")),
    ]);
    assert_eq!(arkade_compiler::check("main.ark", &files), vec![]);
    let analysis = analyze("main.ark", &files);
    let references = references(&files, analysis.symbols());
    let list: Vec<_> = (references.iter())
        .filter(|r| r.starts_with("main.ark:4:"))
        .collect();
    assert_eq!(
        list,
        [
            "main.ark:4:12 Bee -> Contract B b.ark:1:19",
            "main.ark:4:17 A -> Contract A a.ark:1:19",
            "main.ark:4:63 s -> Parameter s signature main.ark:4:41",
            "main.ark:4:66 o -> Parameter o pubkey main.ark:3:22",
        ],
        "{references:?}"
    );
}

#[test]
fn base_arguments_and_inherited_constants_resolve_to_their_definitions() {
    let files = BTreeMap::from([
        (
            "main.ark".to_string(),
            "import \"mid.ark\";
contract Main(int amount, pubkey k) is Mid(k) {
  function spend(signature s) { require(amount < LIMIT); require(checkSig(s, k)); }
}"
            .to_string(),
        ),
        (
            "mid.ark".to_string(),
            "import \"root.ark\"; abstract contract Mid(pubkey owner) is Root {\n  function low(signature s) { require(checkSig(s, owner)); }\n}".to_string(),
        ),
        (
            "root.ark".to_string(),
            "abstract contract Root() { const int LIMIT = 5; }".to_string(),
        ),
    ]);
    let analysis = analyze("main.ark", &files);
    assert!(
        analysis.diagnostics().is_empty(),
        "{:?}",
        analysis.diagnostics()
    );
    let found: Vec<_> = references(&files, analysis.symbols())
        .into_iter()
        .filter(|r| r.starts_with("main.ark"))
        .collect();
    assert_eq!(
        found,
        [
            "main.ark:2:40 Mid -> Contract Mid mid.ark:1:38",
            "main.ark:2:44 k -> Parameter k pubkey main.ark:2:34",
            "main.ark:3:41 amount -> Parameter amount int main.ark:2:19",
            "main.ark:3:50 LIMIT -> Constant LIMIT int root.ark:1:38",
            "main.ark:3:75 s -> Parameter s signature main.ark:3:28",
            "main.ark:3:78 k -> Parameter k pubkey main.ark:2:34",
        ]
    );
}

#[test]
fn super_call_resolves_to_the_parent_contract_and_function() {
    let root = "abstract contract Root(pubkey k) {
  virtual function spend(signature s) { require(checkSig(s, k)); }
  virtual private function calc(int x) int { return x + 1; }
}";
    let mid = "import \"root.ark\";
abstract contract Mid(pubkey m) is Root(m) {
  virtual override function spend(signature s) { super.spend(s); require(tx.numInputs == 1); }
  virtual override private function calc(int x) int { return super.calc(x) * 2; }
}";
    let main = "import { Mid as Middle } from \"mid.ark\";
contract Main(pubkey o) is Middle(o) {
  override function spend(signature s) { super.spend(s); require(calc(2) == 7); }
  override private function calc(int x) int { return super.calc(x) + 1; }
}";
    let files = BTreeMap::from([
        ("main.ark".to_string(), main.to_string()),
        ("mid.ark".to_string(), mid.to_string()),
        ("root.ark".to_string(), root.to_string()),
    ]);
    assert_eq!(arkade_compiler::check("main.ark", &files), vec![]);
    let analysis = analyze("main.ark", &files);
    let symbols = analysis.symbols();
    for (file, source, needle, expected) in [
        ("main.ark", main, "super.spend", "Contract Mid mid.ark:2:19"),
        (
            "main.ark",
            main,
            "spend(s); require(calc",
            "Function spend mid.ark:3:29",
        ),
        ("main.ark", main, "super.calc", "Contract Mid mid.ark:2:19"),
        (
            "main.ark",
            main,
            "calc(x) + 1",
            "Function calc int mid.ark:4:37",
        ),
        ("mid.ark", mid, "super.spend", "Contract Root root.ark:1:19"),
        (
            "mid.ark",
            mid,
            "spend(s); require(tx",
            "Function spend root.ark:2:20",
        ),
        ("mid.ark", mid, "super.calc", "Contract Root root.ark:1:19"),
        (
            "mid.ark",
            mid,
            "calc(x) * 2",
            "Function calc int root.ark:3:28",
        ),
    ] {
        let offset = source.find(needle).expect(needle);
        let definition = symbols.definition_at(file, offset).expect(needle);
        assert_eq!(describe(&files, definition), expected, "{file}: {needle}");
    }
}
