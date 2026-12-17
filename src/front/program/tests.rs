use super::body::{Expr, Res, Root, Stmt, StmtId};
use super::ty::Ty;
use super::*;
use crate::front::syntax::parser;

/// A file's path, its source and the imports it lists.
type Source<'a> = (&'a str, &'a str, Vec<(String, Selection)>);

fn program(files: &[Source]) -> Program {
    let mut program = Program::default();
    for (path, source, imports) in files {
        program.add(&SourceFile {
            path: path.to_string(),
            ast: parser::parse(source).expect("source parses"),
            imports: imports.clone(),
        });
    }
    program
}

fn function(program: &Program, name: &str) -> DefId {
    let found = program
        .defs
        .iter()
        .find(|(_, def)| def.kind == DefKind::Function && def.name == name);
    found.expect("function is declared").0
}

/// Each name `function` spells, as written, with what it resolves to.
fn names(program: &Program, source: &str, function: DefId) -> Vec<(String, String)> {
    let (body, map) = &program.bodies[&function];
    let res = |res: Res| match res {
        Res::Local(local) => format!("local {}", body.locals[local].name),
        Res::Def(def) => format!("{:?} {}", program.defs[def].kind, program.defs[def].name),
        Res::Operator(operator) => format!("{operator:?}"),
        Res::Err => "error".to_string(),
    };
    (map.names.iter())
        .map(|&(span, r)| (source[span.start..span.end].to_string(), res(r)))
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    (expected.iter())
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn names_resolve_to_their_declarations() {
    let source = "contract C(pubkey owner) {
        const int LIMIT = 3;
        function spend(signature sig, int n) {
            let m = n + LIMIT;
            require(helper(m) > C.LIMIT);
            require(checkSig(sig, owner) && checkSig(sig, operator));
        }
        private function helper(int a) int { return a; }
    }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let spend = function(&program, "spend");
    let expected = [
        ("n", "local n"),
        ("LIMIT", "Constant LIMIT"),
        ("helper", "Function helper"),
        ("m", "local m"),
        ("C", "Contract C"),
        ("LIMIT", "Constant LIMIT"),
        ("sig", "local sig"),
        ("owner", "Parameter owner"),
        ("sig", "local sig"),
        ("operator", "Key"),
    ];
    assert_eq!(names(&program, source, spend), pairs(&expected));
}

#[test]
fn a_library_constant_resolves_across_an_aliased_import() {
    let fees = "library Fees { const int DELAY = 144; }";
    let main = "import { Fees as F } from \"fees.ark\";
    contract C() { function spend(int n) { require(n > F.DELAY); } }";
    let selection = Some(vec![parser::ImportName {
        name: "Fees".to_string(),
        span: Span::default(),
        alias: Some(("F".to_string(), Span::default())),
    }]);
    let program = program(&[
        ("fees.ark", fees, Vec::new()),
        ("main.ark", main, vec![("fees.ark".to_string(), selection)]),
    ]);
    let spend = function(&program, "spend");
    let expected = [
        ("n", "local n"),
        ("F", "Library Fees"),
        ("DELAY", "Constant DELAY"),
    ];
    assert_eq!(names(&program, main, spend), pairs(&expected));
}

#[test]
fn bindings_of_one_name_in_sibling_blocks_are_distinct_locals() {
    let source = "contract C() { function spend(int b) {
        if (b > 0) { let x = 1; require(x > 0); } else { let x = 2; require(x > 1); }
    } }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let (body, _) = &program.bodies[&function(&program, "spend")];
    let Root::Statements(statements) = &body.root else {
        panic!("a function has statements");
    };
    let Stmt::If {
        then, otherwise, ..
    } = &body.stmts[statements[0]]
    else {
        panic!("the first statement is an if");
    };
    let arm = |arm: &[StmtId]| {
        let Stmt::Let { local, .. } = &body.stmts[arm[0]] else {
            panic!("an arm starts with a let");
        };
        let Stmt::Require { condition, .. } = &body.stmts[arm[1]] else {
            panic!("an arm ends with a require");
        };
        let Expr::BinaryOp { left, .. } = &body.exprs[*condition] else {
            panic!("the condition compares");
        };
        let Expr::Path(read) = &body.exprs[*left] else {
            panic!("the condition reads a name");
        };
        assert_eq!(read.res, Res::Local(*local));
        *local
    };
    let otherwise = otherwise.as_deref().expect("an else arm");
    assert_ne!(arm(then), arm(otherwise));
}

#[test]
fn typeck_infers_locals_from_their_values() {
    let source = "struct Point { int x; bytes32 tag; }
    contract C(Point[2] points) { function spend(int i) {
        let p = points[i];
        let x = p.x;
        let tag = points[0].tag;
        let group = tx.assetGroups[0];
        let txid = group.inputs[0].txid;
        let ok = x > 0;
        require(ok && tag == txid);
    } }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let spend = function(&program, "spend");
    let (body, _) = &program.bodies[&spend];
    let types = &program.body_types[&spend];
    let point = program
        .defs
        .iter()
        .find(|(_, d)| d.name == "Point")
        .unwrap()
        .0;
    let local = |name: &str| {
        let (local, _) = body.locals.iter().find(|(_, l)| l.name == name).unwrap();
        types.locals[&local].clone()
    };
    assert_eq!(local("p"), Ty::Struct(point));
    assert_eq!(local("x"), Ty::Int);
    assert_eq!(local("tag"), Ty::Bytes32);
    assert_eq!(local("txid"), Ty::Bytes32);
    assert_eq!(local("ok"), Ty::Bool);
}

#[test]
fn typeck_types_conditions_and_their_operands() {
    let source = "contract C(pubkey owner) { function spend(signature s, int n) {
        require(checkSig(s, owner));
        require(n + 1 > 2);
    } }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let spend = function(&program, "spend");
    let (body, _, statements) = program.function_body(spend).unwrap();
    let types = &program.body_types[&spend].exprs;
    let conditions = statements.iter().map(|&s| match &body.stmts[s] {
        Stmt::Require { condition, .. } => *condition,
        _ => panic!("expected a requirement"),
    });
    let conditions: Vec<_> = conditions.collect();
    assert_eq!(conditions.len(), 2);
    assert!(conditions.iter().all(|c| types[c] == Ty::Bool));
    let Expr::BinaryOp { left, .. } = &body.exprs[conditions[1]] else {
        panic!("expected a comparison");
    };
    assert_eq!(types[left], Ty::Int);
}

#[test]
fn only_asset_groups_have_group_members() {
    let source = "struct S { bytes delta; }
    contract V() { function spend(AssetGroup g, int x, S s, bytes b) {
        let p = g.delta; let q = x.delta; let r = s.delta; let t = (b + b).delta;
    } }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let spend = function(&program, "spend");
    let (body, _) = &program.bodies[&spend];
    let locals = body.locals.iter().skip(body.params.len());
    let types: Vec<_> = locals
        .map(|(local, _)| program.body_types[&spend].locals[&local].clone())
        .collect();
    assert_eq!(types, [Ty::Int, Ty::Unknown, Ty::Bytes, Ty::Unknown]);
}

#[test]
fn an_expression_of_constants_evaluates_through_their_definitions() {
    let source = "contract C() {
        const int A = 2;
        const int B = A * 3;
        function spend(int n) { require(n > B - A * 2); }
    }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let (body, _) = &program.bodies[&function(&program, "spend")];
    let Root::Statements(statements) = &body.root else {
        panic!("a function has statements");
    };
    let Stmt::Require { condition, .. } = &body.stmts[statements[0]] else {
        panic!("the statement is a require");
    };
    let Expr::BinaryOp { right, .. } = &body.exprs[*condition] else {
        panic!("the condition compares");
    };
    let value = constants::evaluate_expr(&program, &body.exprs, *right);
    assert_eq!(value, Ok("2".to_string()));
}

#[test]
fn expressions_are_the_same_by_meaning_not_spelling() {
    let source = "struct P { int x; int y; }
    contract C(P pt, P[2] ps) {
        const int LIMIT = 3;
        function spend(int a, int b, int[2] xs) {
            require(a + LIMIT * xs[0] == a + C.LIMIT * xs[0]);
            require(a + b == b + a);
            require(a - b == a + b);
            require(xs[0] == xs[1]);
            require(-a == xs[a]);
            require(pt.x == pt.y);
            require(ps[a].x == ps[a].y);
            require([a] == [a, b]);
        }
    }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let (body, _) = &program.bodies[&function(&program, "spend")];
    let Root::Statements(statements) = &body.root else {
        panic!("a function has statements");
    };
    let sides = statements.iter().map(|&statement| {
        let Stmt::Require { condition, .. } = &body.stmts[statement] else {
            panic!("each statement is a require");
        };
        let Expr::BinaryOp { left, right, .. } = &body.exprs[*condition] else {
            panic!("each condition compares");
        };
        body.same(*left, *right, &|_| None, &|res| res)
    });
    assert_eq!(
        sides.collect::<Vec<_>>(),
        [true, false, false, false, false, false, false, false]
    );
}

#[test]
fn a_contract_inherits_the_winning_bodies_and_binds_through_its_bases() {
    let root = "abstract contract Root(pubkey owner, int delay) {
        virtual function spend(signature sig) { require(checkSig(sig, owner)); }
        virtual function west(signature sig);
        function exit(signature sig) tapscript { require(older(delay)); require(checkSig(sig, owner)); }
    }";
    let left = "abstract contract Left(pubkey l) is Root(l, 144) {
        override function west(signature sig) { require(checkSig(sig, l)); }
    }";
    let right = "abstract contract Right() is Root {
        override function spend(signature sig) { require(checkSig(sig, operator)); }
    }";
    let main = "contract Main(pubkey a) is Left(a), Right {
        function own(signature sig) { require(checkSig(sig, a)); west(sig); }
    }";
    let import = |path: &str| (path.to_string(), None);
    let program = program(&[
        ("root.ark", root, Vec::new()),
        ("left.ark", left, vec![import("root.ark")]),
        ("right.ark", right, vec![import("root.ark")]),
        (
            "main.ark",
            main,
            vec![import("left.ark"), import("right.ark")],
        ),
    ]);
    let contract = |name: &str| {
        let found = program.defs.iter().find(|(_, d)| d.name == name);
        found.expect("contract is declared").0
    };
    let member = |owner: &str, kind, name: &str| program.member(contract(owner), kind, name);
    let names = |defs: Vec<DefId>| {
        let file = |def: DefId| program.files[program.defs[def].file].path.as_str();
        let defs = defs
            .into_iter()
            .map(|def| (file(def), program.defs[def].name.as_str()));
        defs.collect::<Vec<_>>()
    };
    let main = contract("Main");
    let derived = program.derived(main);
    assert_eq!(
        names(program.ancestry(main)),
        [
            ("root.ark", "Root"),
            ("left.ark", "Left"),
            ("right.ark", "Right"),
            ("main.ark", "Main"),
        ]
    );
    // Right's override extends Root, Left's body implements Root's declaration.
    assert_eq!(
        names(
            [DefKind::Function, DefKind::Tapscript]
                .into_iter()
                .flat_map(|kind| program.inherited(main, kind))
                .collect()
        ),
        [
            ("left.ark", "west"),
            ("right.ark", "spend"),
            ("root.ark", "exit"),
        ]
    );
    let root_spend = member("Root", DefKind::Function, "spend").unwrap();
    let right_spend = member("Right", DefKind::Function, "spend");
    assert_eq!(
        Some(program.dispatch(derived, root_spend, "spend")),
        right_spend
    );
    // Main's own body names Left's `west` unqualified.
    let (body, _) = &program.bodies[&member("Main", DefKind::Function, "own").unwrap()];
    let calls = body.exprs.iter().filter_map(|(_, expr)| match expr {
        Expr::Call { function, .. } => Some(*function),
        _ => None,
    });
    let west = member("Left", DefKind::Function, "west").map(Res::Def);
    assert_eq!(calls.collect::<Vec<_>>(), [west.unwrap()]);
    let bindings = &derived.expect("Main is an instance").bindings;
    let parameter = |owner: &str, name: &str| member(owner, DefKind::Parameter, name).unwrap();
    let a = parameter("Main", "a");
    assert_eq!(bindings[&parameter("Left", "l")], Binding::Parameter(a));
    assert_eq!(bindings[&parameter("Root", "owner")], Binding::Parameter(a));
    assert_eq!(
        bindings[&parameter("Root", "delay")],
        Binding::Value(Literal::Scalar("144".to_string()))
    );
}

#[test]
fn expression_spans_cover_their_source_and_nest() {
    let source = "contract C(bytes a, bytes32 h, int[2] xs) { function spend(int n) {
        require(sha256(cat(a, a)) == h);
        let total = xs[n] + -n * 2;
        let mask = ~a ^ a;
        let flipped = -~n;
        let grouped = (n) + ((2));
        let prefixed = -!(n);
        let packet = tx.packet(-!(n));
        let sum = tx.assetGroups[n].sumInputs;
        let owned = tx.assetGroups.lookup(id).controlIs(AssetId { txid: h, gidx: n });
        require(total > 0);
    } }";
    let program = program(&[("main.ark", source, Vec::new())]);
    let (body, map) = &program.bodies[&function(&program, "spend")];
    let text = |span: Span| &source[span.start..span.end];
    for (expr, node) in body.exprs.iter() {
        let span = map.exprs[&expr];
        for child in node.children().into_iter().map(|child| map.exprs[&child]) {
            let nested = span.start <= child.start && child.end <= span.end;
            assert!(nested, "{:?} escapes {:?}", text(child), text(span));
        }
    }
    let texts: Vec<&str> = map.exprs.values().map(|&span| text(span)).collect();
    for expected in [
        "sha256(cat(a, a))",
        "cat(a, a)",
        "h",
        "xs[n] + -n * 2",
        "xs[n]",
        "-n * 2",
        "-n",
        "~a ^ a",
        "~a",
        "-~n",
        "~n",
        "(n) + ((2))",
        "(n)",
        "((2))",
        "-!(n)",
        "!(n)",
        "tx.packet(-!(n))",
        "tx.assetGroups[n].sumInputs",
        "tx.assetGroups.lookup(id).controlIs(AssetId { txid: h, gidx: n })",
        "AssetId { txid: h, gidx: n }",
        "total",
        "0",
    ] {
        assert!(
            texts.contains(&expected),
            "no node spans {expected:?} in {texts:?}"
        );
    }
}
