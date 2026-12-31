use std::fs;
use std::path::Path;
use std::slice;

use super::*;
use crate::back::arkade_script;
use crate::front::program::{Program, SourceFile};
use crate::front::syntax::parser;
use crate::middle::lowering;
use crate::pipeline;
use crate::vm::eval;
use crate::CompileOptions;

fn int(function: &mut Function, region: RegionId, number: &str) -> ValueId {
    let literal = InstKind::Const(Literal::Int(number.to_string()));
    function.push_value(region, literal, Vec::new(), Ty::Int)
}

fn op(function: &mut Function, region: RegionId, opcode: Opcode, args: &[ValueId]) -> ValueId {
    function.push_value(region, InstKind::Op(opcode), args.to_vec(), Ty::Int)
}

/// `fee = amount < 1000 ? 0 : amount * 30 / 10000; require(fee < 50)`, and the `if`'s parts.
fn fee() -> (Function, InstId, RegionId) {
    let mut f = Function::new("spend", &[Ty::Int], Vec::new());
    let (body, amount) = (f.body, f.params()[0]);
    let limit = int(&mut f, body, "1000");
    let small = f.push_value(
        body,
        InstKind::Op(Opcode::LessThan),
        vec![amount, limit],
        Ty::Bool,
    );
    let (branch, then, otherwise) = f.push_if(body, small, &[Ty::Int]);
    let zero = int(&mut f, then, "0");
    f.regions[then].yields = vec![zero];
    let rate = int(&mut f, otherwise, "30");
    let scaled = op(&mut f, otherwise, Opcode::Mul, &[amount, rate]);
    let base = int(&mut f, otherwise, "10000");
    let fee = op(&mut f, otherwise, Opcode::Div, &[scaled, base]);
    f.regions[otherwise].yields = vec![fee];
    let fee = f.insts[branch].results[0];
    let cap = int(&mut f, body, "50");
    let ok = f.push_value(
        body,
        InstKind::Op(Opcode::LessThan),
        vec![fee, cap],
        Ty::Bool,
    );
    f.push(body, InstKind::Op(Opcode::Verify), vec![ok], &[]);
    (f, branch, otherwise)
}

fn module(functions: Vec<Function>) -> Module {
    let mut module = Module::default();
    for function in functions {
        module.functions.alloc(function);
    }
    module
}

#[test]
fn an_if_prints_its_arms_and_yields() {
    let module = module(vec![fee().0]);
    let expected = "\
fn spend(v0: int) -> () {
  v1: int = const 1000
  v2: bool = OP_LESSTHAN v0, v1
  v3: int = if v2 {
    v4: int = const 0
    yield v4
  } else {
    v5: int = const 30
    v6: int = OP_MUL v0, v5
    v7: int = const 10000
    v8: int = OP_DIV v6, v7
    yield v8
  }
  v9: int = const 50
  v10: bool = OP_LESSTHAN v3, v9
  OP_VERIFY v10
  yield
}
";
    assert_eq!(module.print(), expected);
    assert_eq!(module.verify(true), Ok(()));
}

#[test]
fn the_verifier_rejects_each_broken_invariant() {
    let problem = |change: &dyn Fn(&mut Function, InstId, RegionId)| {
        let (mut function, branch, otherwise) = fee();
        change(&mut function, branch, otherwise);
        module(vec![function]).verify(true).unwrap_err()
    };

    let escaped = problem(&|f, _, arm| {
        let inner = f.regions[arm].yields[0];
        f.regions[f.body].yields.push(inner);
        f.result_types.push(Ty::Int);
    });
    assert!(escaped.contains("yielded out of its scope"), "{escaped}");

    let early = problem(&|f, branch, arm| {
        let later = f.insts[branch].results[0];
        let first = f.regions[arm].insts[1];
        f.insts[first].args[1] = later;
    });
    assert!(early.contains("used out of its scope"), "{early}");

    let mismatched = problem(&|f, _, arm| f.regions[arm].yields.clear());
    assert!(mismatched.contains("an arm of instruction"), "{mismatched}");

    let shuffled = problem(&|f, _, arm| {
        let first = f.regions[arm].insts[1];
        f.insts[first].kind = InstKind::Op(Opcode::Nip);
    });
    assert!(shuffled.contains("takes"), "{shuffled}");

    let unbalanced = problem(&|f, _, arm| {
        let first = f.regions[arm].insts[1];
        f.insts[first].args.pop();
    });
    assert!(unbalanced.contains("takes"), "{unbalanced}");

    let uncounted = problem(&|f, _, arm| {
        let first = f.regions[arm].insts[1];
        f.insts[first].kind = InstKind::Op(Opcode::Tunnel);
    });
    assert!(uncounted.contains("takes"), "{uncounted}");
    let unpaired = problem(&|f, _, arm| {
        let first = f.regions[arm].insts[1];
        f.insts[first].kind = InstKind::Op(Opcode::EcPairing);
    });
    assert!(unpaired.contains("takes"), "{unpaired}");

    let numeric = problem(&|f, branch, _| {
        let amount = f.params()[0];
        f.insts[branch].args[0] = amount;
    });
    assert!(numeric.contains("takes [Int]"), "{numeric}");

    let unreturned = problem(&|f, _, _| f.result_types.push(Ty::Int));
    assert!(unreturned.contains("not its results"), "{unreturned}");

    let moved = problem(&|f, _, arm| {
        let first = f.regions[f.body].insts[0];
        f.insts[first].region = arm;
    });
    assert!(moved.contains("names another region"), "{moved}");

    let twice = problem(&|f, _, arm| {
        let first = f.regions[arm].insts[0];
        f.regions[arm].insts.push(first);
    });
    assert!(twice.contains("placed twice"), "{twice}");

    let misnamed = problem(&|f, branch, _| {
        let fee = f.insts[branch].results[0];
        f.values[fee].def = Def::Param(f.body, 0);
    });
    assert!(misnamed.contains("names another definition"), "{misnamed}");
}

#[test]
fn a_call_is_typed_by_its_callee_and_gone_after_inlining() {
    let mut program = Module::default();
    let mut double = Function::new("double", &[Ty::Int], vec![Ty::Int]);
    let (body, value) = (double.body, double.params()[0]);
    let doubled = op(&mut double, body, Opcode::Add, &[value, value]);
    double.regions[body].yields = vec![doubled];
    let callee = program.functions.alloc(double);
    let mut caller = Function::new("spend", &[Ty::Int, Ty::Bytes], Vec::new());
    let (body, params) = (caller.body, caller.params().to_vec());
    let call = caller.push(body, InstKind::Call(callee), vec![params[0]], &[Ty::Int]);
    let caller = program.functions.alloc(caller);

    assert_eq!(program.verify(false), Ok(()));
    assert!(program.print().contains("v2: int = call double(v0)"));
    let left = program.verify(true).unwrap_err();
    assert!(left.contains("left after inlining"), "{left}");
    program.functions[caller].insts[call].args = vec![params[1]];
    let mistyped = program.verify(false).unwrap_err();
    assert!(mistyped.contains("takes [Bytes]"), "{mistyped}");
    program.functions[caller].insts[call].args = vec![params[0]];
    let result = program.functions[caller].insts[call].results[0];
    program.functions[caller].values[result].ty = Ty::Bool;
    let misread = program.verify(false).unwrap_err();
    assert!(misread.contains("gives [Bool]"), "{misread}");
}

#[test]
fn select_and_insert_keep_one_element_type() {
    let mut f = Function::new("spend", &[Ty::Int, Ty::Int, Ty::Int, Ty::Bytes], Vec::new());
    let (body, p) = (f.body, f.params().to_vec());
    f.push_value(body, InstKind::Select, vec![p[0], p[1], p[2]], Ty::Int);
    f.push(
        body,
        InstKind::Insert,
        vec![p[0], p[1], p[1], p[2]],
        &[Ty::Int, Ty::Int],
    );
    let program = module(vec![f]);
    assert_eq!(program.verify(true), Ok(()));
    assert!(program.print().contains("select v0, [v1, v2]"));
    assert!(program.print().contains("insert v0, v1, [v1, v2]"));

    let mut f = Function::new("spend", &[Ty::Int, Ty::Int, Ty::Bytes], Vec::new());
    let (body, p) = (f.body, f.params().to_vec());
    f.push_value(body, InstKind::Select, vec![p[0], p[1], p[2]], Ty::Int);
    let mixed = module(vec![f]).verify(true).unwrap_err();
    assert!(mixed.contains("Select"), "{mixed}");
}

/// `select` and `insert` at `index` over parameters 1 to 3, with parameter 4 written.
fn indexing(index: impl FnOnce(&mut Function, RegionId) -> ValueId) -> Module {
    let mut f = Function::new("spend", &[Ty::Int; 5], vec![Ty::Int; 4]);
    let (body, p) = (f.body, f.params().to_vec());
    let index = index(&mut f, body);
    let read = f.push_value(
        body,
        InstKind::Select,
        vec![index, p[1], p[2], p[3]],
        Ty::Int,
    );
    let args = vec![index, p[4], p[1], p[2], p[3]];
    let write = f.push(body, InstKind::Insert, args, &[Ty::Int; 3]);
    let mut yields = vec![read];
    yields.extend(f.insts[write].results.clone());
    f.regions[body].yields = yields;
    module(vec![f])
}

#[test]
fn indexing_at_each_constant_position_folds_to_that_element() {
    for at in 0..3 {
        let folded = indexing(|f, body| int(f, body, &at.to_string())).fold();
        assert_eq!(folded.verify(true), Ok(()));
        let (_, function) = folded.functions.iter().next().expect("spend");
        let p = function.params();
        let mut expected = vec![p[at + 1], p[1], p[2], p[3]];
        expected[at + 1] = p[4];
        assert_eq!(function.regions[function.body].yields, expected, "{at}");
    }
}

/// Every example's entry file that lowers verifies.
#[test]
fn lowered_examples_verify() {
    let mut lowered = 0;
    for dir in fs::read_dir("examples").unwrap() {
        for entry in fs::read_dir(dir.unwrap().path()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "ark") {
                continue;
            }
            let analysis = pipeline::analyze_file(&path, &[], false);
            let Some((program, file)) = analysis.hir() else {
                continue;
            };
            if let Ok(module) = lowering::lower(program, file) {
                let inlined = module.inline();
                assert_eq!(inlined.verify(true), Ok(()), "{}", path.display());
                let numbered = module.inline_and_optimize(CompileOptions::default());
                assert_eq!(numbered.verify(true), Ok(()), "{}", path.display());
                let names =
                    |m: &Module| Vec::from_iter(m.functions.iter().map(|(_, f)| f.name.clone()));
                assert_eq!(names(&inlined), names(&numbered), "{}", path.display());
                let pairs = inlined.functions.iter().zip(numbered.functions.iter());
                for ((_, before), (_, after)) in pairs {
                    let result = arkade_script::equivalent(before, after);
                    let untraced = result.as_ref().is_err_and(|e| e.contains("not supported"));
                    assert!(result.is_ok() || untraced, "{}: {result:?}", path.display());
                }
                let verified = module.verify(false);
                assert_eq!(verified, Ok(()), "{}\n{}", path.display(), module.print());
                lowered += 1;
            }
        }
    }
    assert!(lowered > 0);
}

fn lowered(source: &str) -> String {
    parse(source).print()
}

fn parse(source: &str) -> Module {
    let mut program = Program::default();
    let file = program.add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse(source).expect("source parses"),
        imports: Vec::new(),
    });
    let module = lowering::lower(&program, file).expect("lowers");
    module.verify(false).expect("verifies");
    module
}

#[test]
fn locals_either_arm_assigns_are_the_if_results() {
    let source = "contract C(int limit) { function spend(int a, bool flag) {
        int fee;
        int once;
        let unused = 0;
        if (flag) { fee = 1; once = 1; } else { fee = a; let inner = 2; }
        require(fee < limit);
    } }";
    let expected = "\
fn spend(v0: int, v1: bool) -> () {
  v2: bool = OP_0NOTEQUAL v1
  OP_EQUALVERIFY v1, v2
  v3: int = const 0
  v7: int = if v1 {
    v4: int = const 1
    v5: int = const 1
    yield v4
  } else {
    v6: int = const 2
    yield v0
  }
  v8: int = constructor limit
  v9: bool = OP_LESSTHAN v7, v8
  OP_VERIFY v9
  yield
}
";
    assert_eq!(lowered(source), expected);
}

#[test]
fn an_array_written_at_a_runtime_index_is_checked_and_rebuilt() {
    let source = "contract C() { function spend(int i) {
        int[2] xs = [1, 2];
        xs[i] = 5;
        require(xs[0] == xs[1]);
        require(xs != [i, i]);
    } }";
    let lowered = lowered(source);
    assert!(
        lowered.contains("OP_WITHIN v0, v4, v5\n  OP_VERIFY v6"),
        "{lowered}"
    );
    assert!(
        lowered.contains("v7: int, v8: int = insert v0, v3, [v1, v2]"),
        "{lowered}"
    );
    assert!(lowered.contains("OP_NUMEQUAL v7, v8"), "{lowered}");
    let composite = "v10: bool = OP_NUMEQUAL v7, v0
  v11: bool = OP_NUMEQUAL v8, v0
  v12: bool = OP_BOOLAND v10, v11
  v13: bool = OP_NOT v12";
    assert!(lowered.contains(composite), "{lowered}");
}

#[test]
fn builtins_and_introspection_take_operands_in_their_opcodes_order() {
    let source = "contract C(pubkey owner) { function spend(signature s, bytes m, int t) {
        require(checkSigFromStack(s, owner, m));
        require(checkMultisig([owner, owner], [s, s], t));
        let g = tx.assetGroups[0];
        require(g.delta > 0);
        require(tx.inputs[0].witnessVersion == 1);
    } }";
    let lowered = lowered(source);
    let expected = [
        "OP_CHECKSIGFROMSTACK v0, v1, v3",
        "v7: int = OP_CHECKSIG v0, v5",
        "v8: int = OP_CHECKSIGADD v0, v7, v6",
        "v11: bool = OP_WITHIN v2, v9, v10",
        "v12: bool = OP_GREATERTHANOREQUAL v8, v2",
        "v15: int = OP_INSPECTASSETGROUPSUM v13, v14",
        "v17: int = OP_INSPECTASSETGROUPSUM v13, v16",
        "v18: int = OP_SUB v15, v17",
        "v22: bytes, v23: int = OP_INSPECTINPUTSCRIPTPUBKEY v21",
        "OP_NUMEQUAL v23, v24",
    ];
    for line in expected {
        assert!(lowered.contains(line), "{line}\n{lowered}");
    }
}

#[test]
fn a_helper_is_a_function_whose_code_after_an_early_return_is_the_other_arm() {
    let source = "contract C() {
        private function f(int x) int {
            if (x > 1) { return 7; }
            require(x == 0);
            return x;
            require(x == 9);
        }
        function spend(int a) { require(f(a) == 7); }
    }";
    let lowered = lowered(source);
    let expected = "fn f(v0: int) -> (int) {
  v1: int = const 1
  v2: bool = OP_GREATERTHAN v0, v1
  v8: int = if v2 {
    v3: int = const 7
    v4: bool = const 1
    yield v3
  } else {
    v5: int = const 0
    v6: bool = OP_NUMEQUAL v0, v5
    OP_VERIFY v6
    v7: bool = const 1
    yield v0
  }
  v9: bool = const 1
  yield v8
}
";
    assert!(lowered.starts_with(expected), "{lowered}");
    assert!(lowered.contains("v1: int = call f(v0)"), "{lowered}");
}

#[test]
fn a_child_contract_is_a_deploy_time_program_of_version_1() {
    let analysis = pipeline::analyze_file(Path::new("examples/htlc/htlc.ark"), &[], false);
    let (program, file) = analysis.hir().expect("htlc type-checks");
    let lowered = lowering::lower(program, file).expect("htlc lowers").print();
    for line in ["bytes32 = contract SingleSig(<receiver>)", "OP_EQUAL"] {
        assert!(lowered.contains(line), "{line}\n{lowered}");
    }
}

#[test]
fn a_store_through_fields_and_indexes_rebuilds_each_value_along_it() {
    let source = "struct P { int x; int y; } struct W { P[2] ps; }
    contract C() { function spend(int i, int v) {
        W w = {ps: [{x: 1, y: 2}, {x: 3, y: 4}]};
        w.ps[i].y = v;
        require(w.ps[1].y == v && w.ps[0].x == 1);
    } }";
    let lowered = lowered(source);
    let expected = [
        "v9: int, v10: int = select v0, [v2, v3, v4, v5]",
        "v14: int, v15: int = insert v0, v9, [v2, v4]",
        "v16: int, v17: int = insert v0, v1, [v3, v5]",
        "OP_NUMEQUAL v17, v1",
        "OP_NUMEQUAL v14, v20",
    ];
    for line in expected {
        assert!(lowered.contains(line), "{line}\n{lowered}");
    }
}

#[test]
fn a_store_at_an_index_after_a_field_inserts_into_that_array() {
    let source = "struct Q { int[2] n; }
    contract C() { function spend(int j, int v) {
        Q[1] qs = [{n: [1, 2]}];
        qs[0].n[j] = v;
        require(qs[0].n[1] == v);
    } }";
    let lowered = lowered(source);
    for line in [
        "v7: int, v8: int = insert v0, v1, [v2, v3]",
        "OP_NUMEQUAL v8, v1",
    ] {
        assert!(lowered.contains(line), "{line}\n{lowered}");
    }
}

#[test]
fn inlining_copies_each_callee_into_its_callers_and_drops_it() {
    let source = "contract C() {
        private function twice(int x) int { return x + x; }
        private function quad(int x) int { return twice(twice(x)); }
        function spend(int a) { require(quad(a) == 8); }
    }";
    let module = parse(source).inline();
    assert_eq!(module.verify(true), Ok(()));
    let expected = "fn spend(v0: int) -> () {
  v1: int = OP_ADD v0, v0
  v2: bool = const 1
  v3: int = OP_ADD v1, v1
  v4: bool = const 1
  v5: bool = const 1
  v6: int = const 8
  v7: bool = OP_NUMEQUAL v3, v6
  OP_VERIFY v7
  yield
}
";
    assert_eq!(module.print(), expected);
}

#[test]
fn an_inlined_callee_takes_arguments_in_order_and_keeps_its_sources() {
    let source = "contract C() {
        private function ok(int a, int b) bool { return a - b > 0 && a > 1; }
        function spend(int x) { require(ok(x, 3)); }
    }";
    let module = parse(source).inline();
    assert!(
        module.print().contains("OP_SUB v0, v1"),
        "{}",
        module.print()
    );
    let (_, spend) = module.functions.iter().next().expect("spend");
    let branch = spend
        .insts
        .iter()
        .find(|(_, inst)| matches!(inst.kind, InstKind::If { .. }));
    assert!(branch.expect("the && is an if").1.origin.is_some());
    let sub = spend
        .insts
        .iter()
        .find(|(_, inst)| inst.kind == InstKind::Op(Opcode::Sub));
    assert!(sub.expect("the subtraction").1.origin.is_some());
}

#[test]
fn value_numbering_reuses_what_is_computed_on_every_way_here() {
    let source = "contract C(pubkey owner) {
        function spend(signature s, int a, int b, bool f) {
            require(checkSig(s, owner));
            int x = 0;
            if (f) { require(checkSig(s, owner)); x = b + a; require(a + b > 1); }
            require(a + b > x);
        }
    }";
    let before = parse(source).inline();
    let after = before.gvn();
    assert_eq!(after.verify(true), Ok(()));
    let (_, function) = after.functions.iter().next().expect("spend");
    let (_, original) = before.functions.iter().next().expect("spend");
    assert_eq!(arkade_script::equivalent(original, function), Ok(()));
    let expected = "fn spend(v0: signature, v1: int, v2: int, v3: bool) -> () {
  v4: bool = OP_0NOTEQUAL v3
  OP_EQUALVERIFY v3, v4
  v5: pubkey = constructor owner
  v6: bool = OP_CHECKSIG v0, v5
  OP_VERIFY v6
  v7: int = const 0
  v10: int = const 1
  v8: int = if v3 {
    v9: int = OP_ADD v2, v1
    v11: bool = OP_GREATERTHAN v9, v10
    OP_VERIFY v11
    yield v9
  } else {
    yield v7
  }
  v12: int = OP_ADD v1, v2
  v13: bool = OP_GREATERTHAN v12, v8
  OP_VERIFY v13
  yield
}
";
    assert_eq!(after.print(), expected);
}

#[test]
fn functions_that_yield_different_values_are_not_equivalent() {
    let yielding = |number: &str| {
        let mut f = Function::new("f", &[Ty::Int], vec![Ty::Int]);
        let body = f.body;
        let value = int(&mut f, body, number);
        f.regions[body].yields = vec![value];
        f
    };
    let equivalent = arkade_script::equivalent;
    assert_eq!(equivalent(&yielding("1"), &yielding("1")), Ok(()));
    assert!(equivalent(&yielding("1"), &yielding("2")).is_err());
}

#[test]
fn checking_a_conjunction_of_comparisons_checks_each() {
    let checks = |compare: bool, split: bool| {
        let mut f = Function::new("f", &[Ty::Int, Ty::Int], Vec::new());
        let (body, [a, b]) = (f.body, [f.params()[0], f.params()[1]]);
        let mut parts = vec![a, b];
        if compare {
            let one = int(&mut f, body, "1");
            parts = vec![
                op(&mut f, body, Opcode::NumEqual, &[a, one]),
                op(&mut f, body, Opcode::LessThan, &[b, one]),
            ];
        }
        let checked = match split {
            true => parts,
            false => vec![op(&mut f, body, Opcode::BoolAnd, &parts)],
        };
        for value in checked {
            f.push(body, InstKind::Op(Opcode::Verify), vec![value], &[]);
        }
        f
    };
    let equivalent = arkade_script::equivalent;
    assert_eq!(
        equivalent(&checks(true, false), &checks(true, true)),
        Ok(())
    );
    assert!(equivalent(&checks(false, false), &checks(false, true)).is_err());
}

#[test]
fn a_check_of_an_equality_of_arrays_checks_each_element() {
    let source = "contract C() { function spend(int[3] a, int[3] b, bool f) {
        require(a == b);
        bool same = a == b;
        require(same);
        require(same != f);
        bool outer = a == b;
        if (f) { require(outer); }
    } }";
    let before = parse(source).inline();
    let after = before.split_checks();
    assert_eq!(after.verify(true), Ok(()));
    let (_, function) = after.functions.iter().next().expect("spend");
    let (_, original) = before.functions.iter().next().expect("spend");
    assert_eq!(arkade_script::equivalent(original, function), Ok(()));
    let expected =
        "fn spend(v0: int, v1: int, v2: int, v3: int, v4: int, v5: int, v6: bool) -> () {
  v7: bool = OP_0NOTEQUAL v6
  OP_EQUALVERIFY v6, v7
  v8: bool = OP_NUMEQUAL v0, v3
  v9: bool = OP_NUMEQUAL v1, v4
  v10: bool = OP_NUMEQUAL v2, v5
  OP_VERIFY v8
  OP_VERIFY v9
  OP_VERIFY v10
  v11: bool = OP_NUMEQUAL v0, v3
  v12: bool = OP_NUMEQUAL v1, v4
  v13: bool = OP_BOOLAND v11, v12
  v14: bool = OP_NUMEQUAL v2, v5
  v15: bool = OP_BOOLAND v13, v14
  OP_VERIFY v15
  v16: bool = OP_NUMNOTEQUAL v15, v6
  OP_VERIFY v16
  v17: bool = OP_NUMEQUAL v0, v3
  v18: bool = OP_NUMEQUAL v1, v4
  v19: bool = OP_BOOLAND v17, v18
  v20: bool = OP_NUMEQUAL v2, v5
  v21: bool = OP_BOOLAND v19, v20
  if v6 {
    OP_VERIFY v21
    yield
  } else {
    yield
  }
  yield
}
";
    assert_eq!(after.print(), expected);
}

#[test]
fn a_conjunction_of_values_that_may_not_be_0_or_1_is_checked_whole() {
    let mut f = Function::new("f", &[Ty::Int, Ty::Int], Vec::new());
    let (body, params) = (f.body, f.params().to_vec());
    let both = op(&mut f, body, Opcode::BoolAnd, &params);
    f.push(body, InstKind::Op(Opcode::Verify), vec![both], &[]);
    let mut module = Module::default();
    module.functions.alloc(f);
    assert!(module.split_checks().print().contains("OP_BOOLAND"));
}

#[test]
fn the_evaluator_folds_as_the_source_folder_does() {
    use crate::language::constants::fold_binary;
    use crate::language::operators::BinaryOperator::*;
    let pairs = [
        (Add, Opcode::Add),
        (Sub, Opcode::Sub),
        (Mul, Opcode::Mul),
        (Div, Opcode::Div),
        (Rem, Opcode::Mod),
        (Shl, Opcode::LShift),
        (Shr, Opcode::RShift),
        (Lt, Opcode::LessThan),
        (Le, Opcode::LessThanOrEqual),
        (Gt, Opcode::GreaterThan),
        (Ge, Opcode::GreaterThanOrEqual),
    ];
    let edges = [
        0,
        1,
        -1,
        2,
        -7,
        127,
        128,
        -128,
        255,
        1 << 31,
        1 << 62,
        i128::MAX,
        i128::MIN,
    ];
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        i128::from(i64::from_ne_bytes(seed.to_ne_bytes())) >> (seed % 64)
    };
    let numbers: Vec<i128> = edges
        .into_iter()
        .chain((0..200).map(|_| random()))
        .collect();
    for &a in &numbers {
        for &b in &numbers {
            for (op, opcode) in pairs {
                let args = [Literal::Int(a.to_string()), Literal::Int(b.to_string())];
                let folded = eval::eval(opcode, &args).map(|literal| match literal {
                    Literal::Int(number) => number,
                    Literal::Bytes(_) => unreachable!("numbers fold to numbers"),
                });
                let expected = fold_binary(a.to_string(), op, b.to_string()).ok();
                let expected = expected.map(|value| match value.as_str() {
                    "true" => "1".to_string(),
                    "false" => "0".to_string(),
                    _ => value,
                });
                // The VM fails on MIN % -1 where Rust wraps to 0.
                if (op, a, b) != (Rem, i128::MIN, -1) {
                    assert_eq!(folded, expected, "{a} {op:?} {b}");
                }
            }
        }
    }
}

#[test]
fn the_evaluator_reads_items_as_the_vm_does() {
    use crate::vm::eval::eval;
    let int = |n: &str| Literal::Int(n.to_string());
    let bytes = |b: &[u8]| Literal::Bytes(b.to_vec());
    let equal = |a, b| eval(Opcode::Equal, &[a, b]);
    assert_eq!(equal(int("0"), bytes(&[])), Some(int("1")));
    assert_eq!(equal(int("-1"), bytes(&[0x81])), Some(int("1")));
    assert_eq!(equal(int("128"), bytes(&[0x80, 0x00])), Some(int("1")));
    assert_eq!(equal(int("-128"), bytes(&[0x80, 0x80])), Some(int("1")));
    assert_eq!(equal(int("1"), bytes(&[0x01, 0x00])), Some(int("0")));
    let add = |a, b| eval(Opcode::Add, &[a, b]);
    assert_eq!(add(bytes(&[0x01, 0x00]), int("1")), None);
    assert_eq!(add(bytes(&[0x80]), int("1")), None);
    assert_eq!(add(bytes(&[0xff, 0x80]), int("1")), Some(int("-254")));
    assert_eq!(eval(Opcode::Div, &[int("-7"), int("2")]), Some(int("-3")));
    assert_eq!(eval(Opcode::Mod, &[int("-7"), int("2")]), Some(int("-1")));
    assert_eq!(eval(Opcode::Div, &[int("1"), int("0")]), None);
    assert_eq!(eval(Opcode::NotEqual0, &[int("-5")]), Some(int("1")));
    assert_eq!(
        eval(Opcode::Within, &[int("5"), int("1"), int("5")]),
        Some(int("0"))
    );
    let digest = [
        0x4b, 0xf5, 0x12, 0x2f, 0x34, 0x45, 0x54, 0xc5, 0x3b, 0xde, 0x2e, 0xbb, 0x8c, 0xd2, 0xb7,
        0xe3, 0xd1, 0x60, 0x0a, 0xd6, 0x31, 0xc3, 0x85, 0xa5, 0xd7, 0xcc, 0xe2, 0x3c, 0x77, 0x85,
        0x45, 0x9a,
    ];
    assert_eq!(eval(Opcode::Sha256, &[int("1")]), Some(bytes(&digest)));
    let abc = bytes(b"abc");
    let sha1 = [
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2,
        0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
    ];
    assert_eq!(
        eval(Opcode::Sha1, slice::from_ref(&abc)),
        Some(bytes(&sha1))
    );
    let ripemd160 = [
        0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a, 0x9b, 0x04, 0x4a, 0x8e, 0x98, 0xc6, 0xb0,
        0x87, 0xf1, 0x5a, 0x0b, 0xfc,
    ];
    assert_eq!(eval(Opcode::Ripemd160, &[abc]), Some(bytes(&ripemd160)));
    assert_eq!(eval(Opcode::Size, &[int("-128")]), Some(int("2")));
}

#[test]
fn the_evaluator_hashes_items_as_the_vm_does() {
    use crate::vm::eval::eval;
    let int = |n: &str| Literal::Int(n.to_string());
    let bytes = |b: &[u8]| Literal::Bytes(b.to_vec());
    let hex = |h: &str| {
        let digits = (0..h.len()).step_by(2);
        bytes(
            &digits
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>(),
        )
    };
    let opcodes = [
        Opcode::Sha256,
        Opcode::Sha1,
        Opcode::Ripemd160,
        Opcode::Hash160,
        Opcode::Hash256,
    ];
    // Digests from Go's crypto/sha256, crypto/sha1 and x/crypto/ripemd160, which the emulator runs.
    for (item, digests) in [
        (
            int("0"),
            [
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "9c1185a5c5e9fc54612808977ee8f548b2258d31",
                "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
                "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
            ],
        ),
        (
            int("-1"),
            [
                "591b7cc95037822dec5a4d593a2e2e8b19c07ddd2570e5699003d17f14c440a6",
                "a3f294235fe5422005ae9bc3a0d1bffe12cfe353",
                "ddb4083cdb9ead8075fa00a71a27e51134fd2249",
                "19e672940307de32037c538ad37578ab38f2b83e",
                "4877513190c15b1d16b9e26318a79023dde2ad894ec4fd08992770b3d204227b",
            ],
        ),
        (
            int("128"),
            [
                "8509b81230019d2ad970d970f791dfbdc8caf54f5c594fcd327cef9feed206c1",
                "62439f3a4ecafdb281b9fcbfeda62bcb70d11b1e",
                "8ea14c10473de83f7053b66fbd39a5afc5067df0",
                "821d569ad5984389654a527446d57bf2edb0a7e8",
                "a6b207438d0e162c8bbfc9837c0a74477d074a6bb7d0dec51d2acabc97f4175c",
            ],
        ),
        (
            int("-128"),
            [
                "af472cf2977dbfccc45851e12525627fc9ecc03f274f108a865b18a672f38ba6",
                "df254daba2299f3ff2367e284efc53a3296d136b",
                "f2873e89fd6fa1dbc5784acdad961e8b25419232",
                "9aa24af0890b1ab03ebc17d7f63a1be550de8737",
                "fe0d5647c866417e445b37abe5e7ec3d5cc90e1dc57e562a67ce6e4e69f2d3ba",
            ],
        ),
        (
            bytes(&[b'a'; 55]),
            [
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
                "c1c8bbdc22796e28c0e15163d20899b65621d65a",
                "0d8a8c9063a48576a7c97e9f95253a6e53ff6765",
                "e23716d6140e7f616ed0784636820792fc66e0ba",
                "566dbb7f0f129482d449b7a4b971b1302f13a1a5e1faee904a0a270b2b6f5a7d",
            ],
        ),
        (
            bytes(&[b'a'; 56]),
            [
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
                "c2db330f6083854c99d4b5bfb6e8f29f201be699",
                "e72334b46c83cc70bef979e15453706c95b888be",
                "e1dcb0b473950f27c45e65c0cdbe2ce6e80f7794",
                "122cf0fa8f81dae14842491eedeab26374370514f6c4413bcc32352ae586b39e",
            ],
        ),
        (
            bytes(&[b'a'; 64]),
            [
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
                "0098ba824b5c16427bd7a1122a5a442a25ec644d",
                "9dfb7d374ad924f3f88de96291c33e9abed53e32",
                "57591c6b8f00df7d36a642cc94021dda9ccd43fc",
                "64d28424725a6f219efb17d6f8e4036719bf9e1a8ec2388c22cfb5fc412d46bc",
            ],
        ),
        (
            bytes(&[b'a'; 119]),
            [
                "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb",
                "ee971065aaa017e0632a8ca6c77bb3bf8b1dfc56",
                "23e398ff2bac815aa1bbb57ca2a669c841872919",
                "6c34b9e5f634dcdf42c6841102f786169b088b06",
                "3ae6a2ecf88f87d2ba38220c7208d58559daf7aaef7aa800ec118eac805567c6",
            ],
        ),
    ] {
        for (opcode, digest) in opcodes.into_iter().zip(digests) {
            assert_eq!(
                eval(opcode, slice::from_ref(&item)),
                Some(hex(digest)),
                "{opcode:?} {item:?}"
            );
        }
    }
}

#[test]
fn constants_fold_and_a_branch_on_a_constant_keeps_its_arm() {
    let source = "contract C() { function spend(int n) {
        require(n > (3 - 3));
        if (2 > 1) { require(n < -5 * 2); } else { require(n < 1); }
        require(true);
        require(n != 7 / 0);
        bytes b = 0x0102030405060708090a0b0c0d0e0f1011121314;
        require(bytes20(b) == 0x0102030405060708090a0b0c0d0e0f1011121314);
        bytes key = 0x021111111111111111111111111111111111111111111111111111111111111111;
        require(pubkey(key) == key);
    } }";
    let before = parse(source).inline();
    let after = before.fold();
    assert_eq!(after.verify(true), Ok(()));
    let (_, function) = after.functions.iter().next().expect("spend");
    let (_, original) = before.functions.iter().next().expect("spend");
    assert_eq!(arkade_script::equivalent(original, function), Ok(()));
    let expected = "fn spend(v0: int) -> () {
  v1: int = const 3
  v2: int = const 3
  v3: int = const 0
  v4: bool = OP_GREATERTHAN v0, v3
  OP_VERIFY v4
  v5: int = const 2
  v6: int = const 1
  v7: bool = const 1
  v8: int = const -5
  v9: int = const 2
  v10: int = const -10
  v11: bool = OP_LESSTHAN v0, v10
  OP_VERIFY v11
  v12: bool = const 1
  v13: int = const 7
  v14: int = const 0
  v15: int = OP_DIV v13, v14
  v16: bool = OP_NUMNOTEQUAL v0, v15
  OP_VERIFY v16
  v17: bytes20 = const 0x0102030405060708090a0b0c0d0e0f1011121314
  v18: int = const 20
  v19: int = const 20
  v20: bytes20 = const 0x0102030405060708090a0b0c0d0e0f1011121314
  v21: bool = const 1
  v22: bytes = const 0x021111111111111111111111111111111111111111111111111111111111111111
  v23: pubkey = cast v22
  v24: bool = const 1
  yield
}
";
    assert_eq!(after.print(), expected);
}

#[test]
fn a_struct_argument_of_a_child_contract_is_spelled_as_its_leaves() {
    let source = "contract C(AssetId id, int n) { function spend(ScriptPubKey script) {
        require(script == new Child(id, n));
    } }";
    let printed = parse(source).print();
    assert!(
        printed.contains("contract Child(<id.txid>, <id.gidx>, <n>)"),
        "{printed}"
    );
}

#[test]
fn unused_values_go_unless_computing_them_may_fail() {
    let source = "struct P { int a; int b; int c; }
        contract C() { function spend(P[3] ps, int i, int x) {
            int unused = x + 1;
            require(ps[i].a > 1);
        } }";
    let module = parse(source).inline();
    let row = "v16: int, v17: int, v18: int = select v9, [v0, v1, v2, v3, v4, v5, v6, v7, v8]";
    assert!(module.print().contains(row), "{}", module.print());
    let live = module.dce();
    assert_eq!(live.verify(true), Ok(()));
    let printed = live.print();
    assert!(
        printed.contains("v16: int = select v9, [v0, v3, v6]"),
        "{printed}"
    );
    assert!(printed.contains("OP_ADD v10, "), "{printed}");
}

#[test]
fn an_if_result_nothing_reads_goes_with_its_yields() {
    let source = "contract C() { function spend(bytes b, int n, int k) {
        bytes kept = 0x00;
        bytes lost = 0x00;
        if (n > 0) { kept = substr(b, 0, n); lost = substr(b, 1, n); }
        require(kept == b);
        require(k > 0);
    } }";
    let module = parse(source).inline().fold().dce();
    assert_eq!(module.verify(true), Ok(()));
    let results = module.functions.iter().flat_map(|(_, f)| f.insts.iter());
    let results: Vec<usize> = results
        .filter(|(_, inst)| matches!(inst.kind, InstKind::If { .. }))
        .map(|(_, inst)| inst.results.len())
        .collect();
    assert_eq!(results, [1], "{}", module.print());
    let printed = module.print();
    assert_eq!(printed.matches("OP_SUBSTR").count(), 2, "{printed}");
}

#[test]
fn an_if_whose_arms_yield_one_constant_is_that_constant() {
    let source = "contract C() { function spend(int a, int b) {
        int x = 0;
        if (a > b) { x = 0; }
        if (x != 0) { require(a > 5); }
        require(b > 1);
    } }";
    let folded = parse(source).inline().fold().dce();
    assert_eq!(folded.verify(true), Ok(()));
    let printed = folded.print();
    assert!(!printed.contains("const 5"), "{printed}");
}

#[test]
fn code_after_an_arm_that_returns_lowers_into_the_other_arm() {
    let source = "contract M() {
        private function max3(int a, int b, int c) int {
            if (a >= b && a >= c) { return a; }
            if (b >= a && b >= c) { return b; }
            return c;
        }
        function spend(int x, int y, int z, int w) { require(max3(x, y, z) > w); }
    }";
    let module = parse(source).inline().fold().dce();
    let spend = module
        .functions
        .iter()
        .find(|(_, f)| f.name == "spend")
        .unwrap()
        .1;
    let results = spend.insts.iter().filter_map(|(_, inst)| match inst.kind {
        InstKind::If { .. } => Some(inst.results.len()),
        _ => None,
    });
    assert!(results.into_iter().all(|n| n <= 1), "{}", module.print());
}

#[test]
fn a_local_declared_in_an_arm_does_not_join_after_an_arm_that_returned() {
    let printed = lowered(
        "contract C(int[3] xs) {
            private function f(int t, bool b) int {
                for (i, z) in [1, 2] {
                    if (b) { return t; }
                    int[3] copy = xs;
                    t = t + copy[0];
                }
                return t;
            }
            function spend(int v, bool b) { require(f(v, b) >= 0); }
        }",
    );
    let first_if = printed.lines().find(|line| line.contains("= if")).unwrap();
    assert!(first_if.matches(": int").count() <= 2, "{printed}");
}

#[test]
fn a_constant_read_of_a_constructor_array_lowers_only_the_leaf_it_reads() {
    let reads: String = (0..50).map(|i| format!("require(ks[{i}] > a);")).collect();
    let source = format!(
        "struct P {{ int x; int y; }} contract C(int[50] ks, P[50] ps) {{
            function spend(int a) {{ {reads} require(ps[3].y > a); }} }}"
    );
    let lowered = lowered(&source);
    assert_eq!(
        lowered.matches("= constructor ks.").count(),
        50,
        "{lowered}"
    );
    assert_eq!(lowered.matches("= constructor ps.").count(), 1, "{lowered}");
    let nested = "struct Q { int x; int y; } struct P { int a; Q q; } contract C(P[4] ps) {
        function spend(int a) { require(ps[3].q.y > a); } }";
    let lowered = self::lowered(nested);
    assert_eq!(lowered.matches("= constructor ps.").count(), 1, "{lowered}");
}

#[test]
fn an_unrolled_counter_indexes_arrays_without_selecting() {
    let source = "contract C() { function spend(int a, int k) {
        int[50] v = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (i) in 0..50 { v[i] = a + v[i]; }
        require(v[k] > 0);
    } }";
    let lowered = lowered(source);
    assert_eq!(lowered.matches("insert ").count(), 0, "{lowered}");
    assert_eq!(lowered.matches("select ").count(), 1, "{lowered}");
}

#[test]
fn an_index_computed_from_unrolled_counters_and_constants_reads_one_leaf() {
    let source = "contract C(int[50] ks) { const int W = 5; function spend(int a) {
        for (j) in 0..2 { for (i) in 0..W { require(ks[j * W + i + 1] > a); } } } }";
    let lowered = lowered(source);
    assert_eq!(
        lowered.matches("= constructor ks.").count(),
        10,
        "{lowered}"
    );
    assert_eq!(lowered.matches("select ").count(), 0, "{lowered}");
}

#[test]
fn an_unrolled_counter_reads_a_constructor_array_one_leaf_at_a_time() {
    let source = "contract C(int[50] ks) { function spend(int a) {
        for (j) in 0..3 { for (i) in 0..50 { require(ks[i] > a); } } } }";
    let lowered = lowered(source);
    assert_eq!(
        lowered.matches("= constructor ks.").count(),
        150,
        "{lowered}"
    );
}

#[test]
fn dce_keeps_a_check_on_constants_and_drops_an_unused_opcode_on_them() {
    let source = r#"contract C() {
        const bytes32 Z = 0x0000000000000000000000000000000000000000000000000000000000000000;
        function spend(bytes y) { let unused = Z + Z; require(y == "hello"); } }"#;
    let optimized = parse(source).inline().fold().dce().print();
    assert_eq!(optimized.matches("OP_VERIFY").count(), 1, "{optimized}");
    assert_eq!(optimized.matches("OP_CAT").count(), 0, "{optimized}");
}

#[test]
fn dce_drops_unused_logic_on_booleans_and_keeps_it_on_other_numbers() {
    let mut f = Function::new("f", &[Ty::Bool, Ty::Bool, Ty::Int], Vec::new());
    let (body, [p, q, n]) = (f.body, [f.params()[0], f.params()[1], f.params()[2]]);
    op(&mut f, body, Opcode::BoolAnd, &[p, q]);
    op(&mut f, body, Opcode::BoolOr, &[p, q]);
    op(&mut f, body, Opcode::BoolOr, &[p, n]);
    let mut module = Module::default();
    module.functions.alloc(f);
    let live = module.dce().print();
    assert!(!live.contains("OP_BOOLAND"), "{live}");
    assert_eq!(live.matches("OP_BOOLOR").count(), 1, "{live}");
}
