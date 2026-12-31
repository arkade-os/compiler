use super::{cheapest, compile, rules, size_after_peephole, CHEAPEST};
use crate::back::stack_machine::assembly::{print, tokens_and_runs};
use crate::back::stack_machine::stack_layout::{schedule, size, strategies, Choice, Strategy};
use crate::back::stack_machine::validation::{checked_peak, trace_script, validate, Term, Terms};
use crate::back::stack_machine::{
    peephole::{merge_tails, peephole},
    stack_layout, Block, Item, Push,
};
use crate::diagnostics::Span;
use crate::front::program::{Program, SourceFile};
use crate::front::syntax::parser;
use crate::middle::ir::{Function, InstKind, Module};
use crate::middle::lowering;
use crate::pipeline;
use crate::vm::eval::push_size;
use crate::vm::Literal;
use crate::vm::Opcode::{self, *};
use crate::CompileOptions;
use std::fs;
use std::time::{Duration, Instant};

fn module(source: &str) -> Module {
    inlined(source).optimize(CompileOptions::default())
}

/// The IR of `source` before any pass that verifies it, for sources the type checker rejects.
fn inlined(source: &str) -> Module {
    let mut program = Program::default();
    let file = program.add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse(source).expect("source parses"),
        imports: Vec::new(),
    });
    lowering::lower(&program, file).expect("lowers").inline()
}

fn spend(module: &Module) -> &Function {
    module.functions.iter().next().expect("a function").1
}

/// The shortest schedule in a fixed instruction order, for tests of a shape greedy may reorder.
fn fixed_order(function: &Function) -> Block {
    let fixed = strategies(false).filter(|strategy| !strategy.greedy);
    let blocks = fixed.map(|strategy| {
        let block = schedule(function, strategy, CHEAPEST).expect("schedules");
        peephole(block, rules::TABLES)
    });
    blocks
        .reduce(|best, block| {
            if size(&block) < size(&best) {
                block
            } else {
                best
            }
        })
        .expect("a fixed order")
}

fn ops(opcodes: &[Opcode]) -> Block {
    opcodes.iter().map(|&opcode| Item::Op(opcode)).collect()
}

fn int(number: &str) -> Item {
    Item::Push(Push::Literal(Literal::Int(number.to_string())))
}

const SUM: &str = "contract C() { function spend(int a, int b, int c) { require(a + b == c); } }";

#[test]
fn a_script_that_computes_the_function_validates() {
    let module = module(SUM);
    // The witness is `c b a` from the bottom; the last check's result is the script's.
    for script in [
        ops(&[Add, NumEqual]),
        ops(&[Swap, Add, Swap, NumEqual]),
        ops(&[Add, NumEqualVerify, Int1]),
        ops(&[Dup2, Add, Drop, Add, NumEqual]),
    ] {
        let result = validate(spend(&module), &script);
        assert_eq!(result, Ok(()), "{}", print(&script));
    }
}

#[test]
fn a_rejection_prints_shared_terms_in_bounded_space() {
    let module = module(SUM);
    let mut doubled = Block::new();
    for _ in 0..200 {
        doubled.extend(ops(&[Dup, Add]));
    }
    doubled.extend(ops(&[NumEqual, Nip]));
    let error = validate(spend(&module), &doubled).unwrap_err();
    assert!(error.len() < 10_000, "{} bytes", error.len());
}

#[test]
fn a_script_that_differs_on_any_path_is_rejected() {
    let module = module(SUM);
    for script in [
        ops(&[Sub, NumEqual]),
        ops(&[Add, NumEqual, Int1]),
        ops(&[Add, Drop, Int1]),
        ops(&[Drop, Add, Int1]),
        ops(&[Add, Add, Int1]),
        ops(&[Add, NumEqualVerify, Int1, Int1]),
    ] {
        assert!(
            validate(spend(&module), &script).is_err(),
            "{}",
            print(&script)
        );
    }
}

#[test]
fn an_if_fails_on_a_condition_other_than_0_or_1() {
    let module = module(SUM);
    let branch = |then: &[Opcode], otherwise: &[Opcode]| Item::If {
        then: ops(then),
        otherwise: ops(otherwise),
    };
    let checked = [ops(&[Add, NumEqual, Dup]), vec![branch(&[], &[])]].concat();
    assert_eq!(
        validate(spend(&module), &checked),
        Ok(()),
        "{}",
        print(&checked)
    );
    let dropped = [
        ops(&[Dup]),
        vec![branch(&[Int1], &[Int1])],
        ops(&[Drop, Add, NumEqual]),
    ];
    let dropped = dropped.concat();
    assert!(
        validate(spend(&module), &dropped).is_err(),
        "{}",
        print(&dropped)
    );
}

#[test]
fn every_shuffle_moves_items_as_bitcoin_script_specifies() {
    let depth = |n: &str| vec![int(n)];
    let cases: [(Block, &str); 16] = [
        (ops(&[Dup]), "fedcbaa"),
        (ops(&[Over]), "fedcbab"),
        (ops(&[Dup2]), "fedcbaba"),
        (ops(&[Dup3]), "fedcbacba"),
        (ops(&[Over2]), "fedcbadc"),
        (ops(&[Swap]), "fedcab"),
        (ops(&[Rot]), "fedbac"),
        (ops(&[Swap2]), "febadc"),
        (ops(&[Rot2]), "dcbafe"),
        (ops(&[Tuck]), "fedcaba"),
        (ops(&[Nip]), "fedca"),
        (ops(&[Drop2]), "fedc"),
        ([depth("2"), ops(&[Pick])].concat(), "fedcbac"),
        ([depth("2"), ops(&[Roll])].concat(), "fedbac"),
        ([depth("1"), ops(&[Put])].concat(), "fedab"),
        (ops(&[ToAltStack, Swap, FromAltStack]), "fedbca"),
    ];
    for (script, expected) in cases {
        let mut terms = Terms::default();
        let trace = trace_script(&script, 6, &mut terms).expect("runs");
        let letters = trace.stack.iter().map(|&t| match terms.term(t) {
            Term::Param(i) => char::from(b"abcdef"[*i]),
            other => panic!("{other:?}"),
        });
        let letters: String = letters.collect();
        assert_eq!(letters, expected, "{}", print(&script));
    }
}

#[test]
fn a_choice_nested_on_the_same_condition_or_index_takes_its_own_arm() {
    let mut terms = Terms::default();
    let inputs = trace_script(&[], 3, &mut terms).expect("runs").stack;
    let (c, x, y) = (inputs[0], inputs[1], inputs[2]);
    let inner = terms.phi(c, x, y);
    let flat = terms.phi(c, x, y);
    assert_eq!(terms.phi(c, inner, y), flat);
    assert_eq!(terms.phi(c, y, inner), y);
    let flag = trace_script(&ops(&[NumEqual]), 3, &mut terms)
        .expect("runs")
        .stack[1];
    let one = trace_script(&[int("1")], 0, &mut terms)
        .expect("runs")
        .stack[0];
    let zero = trace_script(&[int("0")], 0, &mut terms)
        .expect("runs")
        .stack[0];
    let own = terms.phi(flag, one, zero);
    assert_eq!(terms.phi(flag, flag, y), terms.phi(flag, one, y));
    assert_eq!(terms.phi(flag, y, flag), terms.phi(flag, y, zero));
    assert_eq!(own, flag);
    let inner = terms.select(c, vec![x, y]);
    let flat = terms.select(c, vec![x, x]);
    assert_eq!(terms.select(c, vec![inner, x]), flat);
}

#[test]
fn each_arm_of_an_if_runs_under_its_condition() {
    let source = "contract C() { function spend(int a, bool f) {
        int x = 1;
        if (f) { require(a > 2); x = a; }
        require(x < a);
    } }";
    let module = module(source);
    let script = |then: Block, otherwise: Block| {
        let mut script = ops(&[Swap, Dup, Dup, NotEqual0, EqualVerify]);
        script.push(Item::If { then, otherwise });
        script.extend(ops(&[Swap, LessThan]));
        script
    };
    let check = vec![
        Item::Op(Dup),
        int("2"),
        Item::Op(GreaterThan),
        Item::Op(Verify),
    ];
    let then = [check.clone(), ops(&[Dup])].concat();
    let otherwise = vec![int("1")];
    let good = script(then.clone(), otherwise.clone());
    assert_eq!(validate(spend(&module), &good), Ok(()), "{}", print(&good));
    let rechecked = script([check.clone(), then.clone()].concat(), otherwise.clone());
    assert_eq!(validate(spend(&module), &rechecked), Ok(()));
    let hoisted = [check.clone(), script(ops(&[Dup]), otherwise.clone())].concat();
    let swapped = script(otherwise.clone(), then.clone());
    let unbalanced = script(then.clone(), [otherwise.clone(), vec![int("1")]].concat());
    let unchecked = script([ops(&[Dup])].concat(), [check, otherwise].concat());
    for script in [swapped, unbalanced, unchecked, hoisted] {
        assert!(
            validate(spend(&module), &script).is_err(),
            "{}",
            print(&script)
        );
    }
}

#[test]
fn pushes_print_as_the_artifact_spells_them() {
    let script = vec![
        int("17"),
        Item::Push(Push::Literal(Literal::Bytes(vec![0xab, 0x01]))),
        Item::Push(Push::Constructor("owner".to_string())),
        Item::Push(Push::Contract {
            name: "Child".to_string(),
            args: vec!["<owner>".to_string(), "5".to_string()],
        }),
        Item::If {
            then: ops(&[Drop]),
            otherwise: Vec::new(),
        },
    ];
    let printed = "17 0xab01 <owner> <CONTRACT:Child(<owner>,5)> OP_IF OP_DROP OP_ENDIF";
    assert_eq!(print(&script), printed);
}

#[test]
fn every_scheduled_example_validates_in_its_shorter_order() {
    let mut scheduled = 0;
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
            let module = lowering::lower(program, file)
                .expect("lowers")
                .inline_and_optimize(CompileOptions::default());
            for (_, function) in module.functions.iter() {
                let Ok(script) = cheapest(function, false) else {
                    continue;
                };
                let result = validate(function, &script);
                assert_eq!(
                    result,
                    Ok(()),
                    "{} {}\n{}",
                    path.display(),
                    function.name,
                    print(&script)
                );
                let optimized = super::peephole::peephole(script.clone(), super::rules::TABLES);
                assert_eq!(validate(function, &optimized), Ok(()), "{}", function.name);
                let without = super::peephole::peephole(unmarked(&script), super::rules::TABLES);
                assert_eq!(unmarked(&optimized), without, "{}", function.name);
                let cost = |script: &[Item]| {
                    let merged = super::peephole::merge_tails(script.to_vec());
                    [merged, script.to_vec()]
                        .map(|block| size(&super::peephole::peephole(block, super::rules::TABLES)))
                        .into_iter()
                        .min()
                        .unwrap()
                };
                let costs = strategies(false)
                    .map(|strategy| schedule(function, strategy, Choice::Cheapest(&cost)));
                let costs = costs.map(|block| cost(&block.expect("an order fails")));
                assert_eq!(size(&script), costs.min().unwrap());
                scheduled += 1;
            }
        }
    }
    assert!(scheduled > 20, "{scheduled}");
}

#[test]
fn source_order_wins_where_dfs_moves_a_read_before_another() {
    let source = "contract C() { function spend() {
        require(bytes2int(tx.inputs[0].packet(2)) + 1 == bytes2int(tx.packet(2)));
    } }";
    let module = module(source);
    let size = |dfs| {
        let strategy = Strategy {
            dfs,
            ..Strategy::default()
        };
        size_after_peephole(&schedule(spend(&module), strategy, CHEAPEST).unwrap())
    };
    assert!(size(false) < size(true), "{} {}", size(false), size(true));
}

#[test]
fn scheduled_scripts_validate_where_operands_repeat_or_constants_are_large() {
    let sources = [
        "contract C() { function spend(int a, int b) { require(a >= a); require(b > a); } }",
        "contract C() { function spend(int a) {
            let k = 8388608; require(a + k > k); require(a < k);
        } }",
        "contract C() { function spend(bytes20 h, bool f) {} }",
        "contract C(pubkey k) { function spend(signature s, int a) {
            require(checkSig(s, k)); if (a > 1) { require(a < 9); } else { require(a == 0); }
        } }",
        "contract C() { function spend(bytes32 h, int a) {
            int x = 1; if (a > 2) { x = a; } require(x != a); require(sha256(h) == h);
        } }",
    ];
    for source in sources {
        let module = module(source);
        let script = cheapest(spend(&module), false).expect("schedules");
        assert_eq!(
            validate(spend(&module), &script),
            Ok(()),
            "{}",
            print(&script)
        );
    }
}

#[test]
fn the_arms_of_an_if_meet_on_the_cheaper_layout() {
    let source = "contract C() { function spend(int a, int b) {
        int x = a; if (b > 1) { x = b; } require(x < 9);
    } }";
    let module = module(source);
    let script = cheapest(spend(&module), false).expect("schedules");
    assert_eq!(validate(spend(&module), &script), Ok(()));
    let expected =
        "OP_OVER OP_1 OP_GREATERTHAN OP_IF OP_DROP OP_ELSE OP_NIP OP_ENDIF OP_9 OP_LESSTHAN";
    assert_eq!(print(&script), expected);
}

#[test]
fn a_large_constant_used_in_more_than_one_place_is_pushed_once() {
    let arms = "if (g) { require(checkSig(t, k)); } else { require(checkSig(s, k)); }";
    for body in [
        format!("if (f) {{ require(checkSig(s, k)); }} {arms}"),
        arms.to_string(),
    ] {
        let source = format!(
            "contract C(pubkey k) {{
                function spend(signature s, signature t, bool f, bool g) {{ {body} }}
            }}"
        );
        let module = module(&source);
        let script = cheapest(spend(&module), false).expect("schedules");
        assert_eq!(validate(spend(&module), &script), Ok(()));
        assert_eq!(
            print(&script).matches("<k>").count(),
            1,
            "{}",
            print(&script)
        );
    }
}

#[test]
fn the_peephole_rewrites_each_straight_run_of_the_tree() {
    let arms = Item::If {
        then: vec![int("1"), Item::Op(Roll)],
        otherwise: vec![int("2"), Item::Op(Roll)],
    };
    let block = vec![
        int("0"),
        Item::Op(Pick),
        int("1"),
        arms,
        Item::Op(Roll),
        int("1"),
        Item::Op(Add),
        Item::Op(Equal),
        Item::Op(NotEqual0),
        Item::Op(Verify),
    ];
    let expected =
        "OP_DUP OP_1 OP_IF OP_SWAP OP_ELSE OP_ROT OP_ENDIF OP_ROLL OP_1ADD OP_EQUALVERIFY";
    assert_eq!(
        print(&super::peephole::peephole(block, super::rules::TABLES)),
        expected
    );
}

#[test]
fn a_block_is_priced_at_the_bytes_its_peephole_leaves() {
    fn pick(state: &mut u64, below: usize) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        usize::try_from(*state % u64::try_from(below).unwrap()).unwrap()
    }
    fn block(state: &mut u64, depth: usize) -> Block {
        let len = pick(state, 12);
        (0..len).map(|_| item(state, depth)).collect()
    }
    fn item(state: &mut u64, depth: usize) -> Item {
        let rules = super::rules::TABLES.iter().copied().flatten();
        let mut opcodes: Vec<Opcode> = rules
            .flat_map(|rule| rule.from.iter().chain(rule.to))
            .copied()
            .collect();
        opcodes.extend([NotEqual0, Equal, Not, Verify, Add, False]);
        let numbers = [
            "-1", "0", "1", "2", "3", "4", "5", "16", "17", "+1", "01", "-0", "x",
        ];
        match pick(state, 20) {
            0..=9 => Item::Op(opcodes[pick(state, opcodes.len())]),
            10..=13 => int(numbers[pick(state, numbers.len())]),
            14 => {
                let bytes = [vec![], vec![0], vec![5], vec![0x81], vec![7; 32]];
                let bytes = bytes[pick(state, bytes.len())].clone();
                Item::Push(Push::Literal(Literal::Bytes(bytes)))
            }
            15 => Item::Push(Push::Constructor("c".to_string())),
            16 => Item::GroupInput { field: None },
            17 | 18 if depth < 2 => Item::If {
                then: block(state, depth + 1),
                otherwise: block(state, depth + 1),
            },
            _ => Item::Loc(None),
        }
    }
    let mut state = 0x2545_f491_4f6c_dd1d;
    for _ in 0..20_000 {
        let block = block(&mut state, 0);
        let peepholed = peephole(merge_tails(block.clone()), rules::TABLES);
        assert_eq!(size_after_peephole(&block), size(&peepholed), "{block:?}");
    }
}

#[test]
fn dfs_order_computes_each_value_just_before_its_first_use() {
    let source = "contract C() { function spend(int a, int b) {
        int x = a * 2; require(b > 1); require(x > 3);
    } }";
    let sunk_module = module(source);
    let function = spend(&sunk_module);
    let facts = stack_layout::Facts::new(function);
    let opcodes = |dfs| {
        let ops = (facts.order(function.body, dfs).iter()).filter_map(|&id| {
            match function.insts[id].kind {
                InstKind::Op(opcode) => Some(opcode),
                _ => None,
            }
        });
        ops.collect::<Vec<_>>()
    };
    let checks = [GreaterThan, Verify, GreaterThan, Verify];
    assert_eq!(opcodes(false), [[Mul].as_slice(), &checks].concat());
    let sunk = [&checks[..2], &[Mul], &checks[2..]].concat();
    assert_eq!(opcodes(true), sunk);
    let source = "contract C() { function spend(int a, int b, bool f) {
        int x = a * 2; require(b > 1); if (f) { require(x > 3); }
    } }";
    let guarded = module(source);
    let function = spend(&guarded);
    let facts = stack_layout::Facts::new(function);
    let kinds = (facts.order(function.body, true).iter()).map(|&id| &function.insts[id].kind);
    let kinds: Vec<_> = kinds
        .filter(|kind| !matches!(kind, InstKind::Const(_)))
        .collect();
    let last = &kinds[kinds.len() - 2..];
    assert!(
        matches!(last, [InstKind::Op(Mul), InstKind::If { .. }]),
        "{kinds:?}"
    );
}

#[test]
fn commutative_operands_are_taken_in_the_order_they_lie() {
    let source = "contract C() { function spend(int a, int b) { require(a + b > 1); } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    assert_eq!(print(&script), "OP_ADD OP_1 OP_GREATERTHAN");
}

#[test]
fn commutative_operands_copied_as_a_pair_need_no_swap() {
    let source = "contract C() { function spend(int a, int b, int c, int d) {
        require(c + d > 0); require(a > b); require(c > d); } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let printed = print(&script);
    assert!(printed.starts_with("OP_2OVER OP_ADD"), "{printed}");
}

#[test]
fn the_operand_of_op_size_is_moved_not_copied() {
    let source = "contract C() { function spend(bytes32 h, int a) { require(sha256(h) == h); } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let printed = print(&script);
    assert!(
        printed.starts_with("OP_SIZE 32 OP_EQUALVERIFY"),
        "{printed}"
    );
}

#[test]
fn a_fused_equality_takes_its_operands_in_either_order() {
    let source = "contract C() { function spend(int a, bool f) { require(f); require(a > 1); } }";
    let module = module(source);
    let printed = print(&fixed_order(spend(&module)));
    assert!(
        printed.starts_with("OP_OVER OP_DUP OP_0NOTEQUAL OP_EQUALVERIFY"),
        "{printed}"
    );
}

#[test]
fn pushes_of_the_same_item_are_one_term() {
    let module = module("contract C() { function spend(bytes b) { require(b == \"\"); } }");
    let push = |literal| vec![Item::Push(Push::Literal(literal)), Item::Op(Equal)];
    for literal in [Literal::Bytes(Vec::new()), Literal::Int("0".to_string())] {
        assert_eq!(validate(spend(&module), &push(literal)), Ok(()));
    }
    assert!(validate(spend(&module), &push(Literal::Bytes(vec![0]))).is_err());
}

#[test]
fn a_check_kept_as_a_flag_is_the_check() {
    let module = module("contract C() { function spend(int a, int b) { require(a == b); } }");
    let flag = || Item::If {
        then: vec![int("1")],
        otherwise: vec![int("0")],
    };
    for script in [
        vec![Item::Op(NumEqual), flag(), Item::Op(Verify), int("1")],
        vec![
            Item::Op(NumEqual),
            flag(),
            flag(),
            Item::Op(Verify),
            int("1"),
        ],
    ] {
        assert_eq!(
            validate(spend(&module), &script),
            Ok(()),
            "{}",
            print(&script)
        );
    }
}

#[test]
fn an_index_checked_against_two_lengths_compiles() {
    let source = "contract C() { function spend(int[2] a, int k) {
        int[3] b = [k, (-1), (-k)]; require((b[0] - a[k]) <= (b[k] - (2147483647 - k))); } }";
    let module = module(source);
    let compiled = compile(spend(&module), CompileOptions::default());
    assert!(compiled.is_ok(), "{:?}", compiled.err());
}

#[test]
fn a_sum_on_an_index_compiles_on_either_side_of_its_check() {
    for sum in ["k + 1", "k * 1"] {
        let source = format!(
            "contract C() {{ function spend(int[2] a, int k) {{
                int v = {sum}; require(a[k] >= 7); require(v != 12345); }} }}"
        );
        let module = module(&source);
        let compiled = compile(spend(&module), CompileOptions::default());
        assert!(compiled.is_ok(), "{sum}: {:?}", compiled.err());
    }
}

#[test]
fn a_checked_index_that_is_itself_a_sum_compiles() {
    let source = "contract C() { function spend(int[3] a, bytes b) {
        require(tx.inputs[0].value % a[5 + this.activeInputIndex] == 1); require(b.length >= 0); } }";
    let module = module(source);
    let compiled = compile(spend(&module), CompileOptions::default());
    assert!(compiled.is_ok(), "{:?}", compiled.err());
}

#[test]
fn an_if_on_a_condition_that_folds_to_a_flag_compiles() {
    let source = "contract C() { function spend(bool w, int a) {
        if (w || 3 < 1) { require(w); } require(a != 5); } }";
    let module = module(source);
    assert!(compile(spend(&module), CompileOptions::default()).is_ok());
}

#[test]
fn a_depth_that_scales_a_checked_index_picks_one_of_its_strides() {
    let source = "struct P { int x; int y; }
        contract C() { function spend(P[2] ps, int i) { require(ps[i].x == 7); } }";
    let module = module(source);
    let check = [Int4, Pick, Int0, Int2, Within, Verify];
    let end = [Int7, NumEqual, Nip, Nip, Nip, Nip, Nip];
    for pick in [
        &[Int4, Pick, Int2, Mul, Pick][..],
        &[Int9, Int5, Pick, Int2, Mul, Int1, Add, Pick, Nip],
    ] {
        let script = ops(&[&check[..], pick, &end].concat());
        assert_eq!(
            validate(spend(&module), &script),
            Ok(()),
            "{}",
            print(&script)
        );
    }
}

#[test]
fn a_depth_whose_constants_overflow_is_rejected() {
    let source = "struct P { int x; int y; }
        contract C() { function spend(P[2] ps, int i) { require(ps[i].x == 7); } }";
    let module = module(source);
    let check = ops(&[Int4, Pick, Int0, Int2, Within, Verify]);
    let end = ops(&[Int7, NumEqual, Nip, Nip, Nip, Nip, Nip]);
    // Depths of 2i(2^63 + 1) and 2i + 2^64 + 1, which the VM cannot pick, wrap to the valid
    // 2i and 2i + 1 in usize.
    for pick in [
        [
            ops(&[Int4, Pick, Int2, Mul]),
            vec![int("9223372036854775809")],
            ops(&[Mul, Pick]),
        ]
        .concat(),
        [
            ops(&[Int9, Int5, Pick, Int2, Mul, Int2, Add]),
            vec![int("18446744073709551615")],
            ops(&[Add, Pick, Nip]),
        ]
        .concat(),
    ] {
        let script = [check.clone(), pick, end.clone()].concat();
        let result = validate(spend(&module), &script);
        assert!(result.is_err(), "{}", print(&script));
    }
}

#[test]
fn an_if_on_a_constant_runs_only_the_arm_it_takes() {
    let module = module(SUM);
    let branch = |condition: &str| {
        let arms = Item::If {
            then: ops(&[Add, NumEqual]),
            otherwise: ops(&[Sub, NumEqual]),
        };
        vec![int(condition), arms]
    };
    assert_eq!(validate(spend(&module), &branch("1")), Ok(()));
    let error = validate(spend(&module), &branch("0")).unwrap_err();
    assert_eq!(
        error,
        "also applies [] OP_VERIFY(OP_NUMEQUAL(in2, OP_SUB(in1, in0))); \
         [] OP_NUMEQUAL(in2, OP_SUB(in1, in0)); [] OP_SUB(in1, in0); does not apply \
         [] OP_VERIFY(OP_NUMEQUAL(in2, OP_ADD(in0, in1))); [] OP_NUMEQUAL(in2, OP_ADD(in0, in1)); \
         [] OP_ADD(in0, in1)"
    );
}

#[test]
fn variables_updated_in_one_arm_join_on_the_stack_when_that_is_shorter() {
    let source = "contract C() { function spend(int a, int b, int c, int d) {
        int r = a; int s = b;
        if (c < d) { r = a * 3; s = b + d; }
        require(r > s); require(c > 0);
    } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let expected =
        "OP_2OVER OP_GREATERTHAN OP_IF OP_3 OP_MUL OP_SWAP OP_3 OP_ROLL OP_ADD OP_SWAP OP_ELSE \
        OP_3 OP_ROLL OP_DROP OP_ENDIF OP_LESSTHAN OP_VERIFY OP_0 OP_GREATERTHAN";
    assert_eq!(print(&script), expected);
}

#[test]
fn a_variable_updated_in_one_arm_is_written_in_place_when_that_is_shorter() {
    let source = "contract C() { function spend(int x, int y, int z, int a, int b) {
        int g = x * y; int a = x - g; int next = 1;
        if (a != 0) { require(tx.outputs[next].value == a); next = next + 1; }
        if (g != 0) { require(tx.outputs[next].value == g); next = next + 1; }
        require(tx.numOutputs == next);
    } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let expected = "OP_DUP OP_ROT OP_MUL OP_SWAP OP_OVER OP_SUB OP_DUP OP_0 OP_NUMNOTEQUAL OP_IF \
        OP_1 OP_INSPECTOUTPUTVALUE OP_NUMEQUALVERIFY OP_2 OP_ELSE OP_1 OP_NIP OP_ENDIF OP_OVER \
        OP_0 OP_NUMNOTEQUAL OP_IF OP_DUP OP_INSPECTOUTPUTVALUE OP_ROT OP_NUMEQUALVERIFY OP_DUP \
        OP_1ADD OP_ENDIF OP_INSPECTNUMOUTPUTS OP_NUMEQUALVERIFY OP_2DROP OP_2DROP OP_1";
    assert_eq!(print(&script), expected);
}

#[test]
fn deeply_nested_ifs_updating_a_variable_compile() {
    let ifs: String = (0..40)
        .map(|k| format!("if (a > {k}) {{ r = r + b; "))
        .collect();
    let source = format!(
        "contract C() {{ function spend(int a, int b, int c) {{ int r = c; {ifs}{} \
         require(r > a); require(b > 0); }} }}",
        "}".repeat(40)
    );
    let module = module(&source);
    assert!(compile(spend(&module), CompileOptions::default()).is_ok());
}

#[test]
fn an_unused_result_is_dropped_in_an_arm_that_took_from_its_stack() {
    let source = "contract C() { function spend(int a, int b, int c, bytes32 x) {
        if (c > 0) { require(a == b); require(tx.inputs[0].outpoint.txid == x); }
    } }";
    let module = module(source);
    for bits in 0..8 {
        let strategy = Strategy {
            dfs: bits & 1 != 0,
            nested: bits & 2 != 0,
            repush: bits & 4 != 0,
            greedy: false,
            slots: true,
            verify_last: false,
        };
        let block = schedule(spend(&module), strategy, CHEAPEST).expect("schedules");
        validate(spend(&module), &block).expect("validates");
    }
}

#[test]
fn the_arms_of_an_if_meet_with_each_variable_in_its_slot() {
    let source = "contract C() { function spend(int a, int b) {
        int x = a + 1; int y = a + 2; int z = a + 3;
        if (a > 0) { x = y + b; y = x * 2; } else { z = x - b; }
        if (a > 1) { y = z + b; z = y * 2; } else { x = y - b; }
        require(x != 1); require(y != 2); require(z != 3);
    } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let expected = "OP_DUP OP_1ADD OP_OVER OP_2 OP_ADD OP_2 OP_PICK OP_3 OP_ADD OP_3 OP_PICK OP_0 \
        OP_GREATERTHAN OP_IF OP_OVER OP_5 OP_PICK OP_ADD OP_DUP OP_2 OP_MUL OP_2 OP_PUT OP_2 OP_PUT \
        OP_ELSE OP_2 OP_PICK OP_5 OP_PICK OP_SUB OP_NIP OP_ENDIF OP_3 OP_ROLL OP_1 OP_GREATERTHAN \
        OP_IF OP_3 OP_ROLL OP_ADD OP_DUP OP_2 OP_MUL OP_ROT OP_DROP OP_ELSE OP_OVER OP_4 OP_ROLL \
        OP_SUB OP_2 OP_PUT OP_ENDIF OP_ROT OP_1 OP_NUMNOTEQUAL OP_VERIFY OP_SWAP OP_2 \
        OP_NUMNOTEQUAL OP_VERIFY OP_3 OP_NUMNOTEQUAL";
    assert_eq!(print(&script), expected);
}

#[test]
fn a_field_of_an_array_of_structs_is_read_and_written_where_it_lies() {
    let read = "struct T { int p; int q; } contract C() { function spend(T[4] ts, int i, int v) {
        require(ts[i].q > v);
    } }";
    let write = "struct T { int p; int q; } contract C() { function spend(T[4] ts, int i, int v) {
        ts[i].q = v; require(ts[0].q + ts[1].q + ts[2].q + ts[3].q > 9);
    } }";
    let read_in_place = "OP_8 OP_PICK OP_0 OP_4 OP_WITHIN OP_VERIFY OP_DROP OP_7 OP_ROLL OP_2 \
        OP_MUL OP_PICK OP_8 OP_ROLL OP_GREATERTHAN OP_VERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_1";
    let write_in_place = "OP_8 OP_PICK OP_0 OP_4 OP_WITHIN OP_VERIFY OP_DROP OP_8 OP_ROLL OP_8 \
        OP_ROLL OP_2 OP_MUL OP_PUT OP_ROT OP_ADD OP_3 OP_ROLL OP_ADD OP_4 OP_ROLL OP_ADD OP_9 \
        OP_GREATERTHAN OP_NIP OP_NIP OP_NIP";
    for (source, expected) in [(read, read_in_place), (write, write_in_place)] {
        let module = module(source);
        let script = compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block;
        assert_eq!(print(&script), expected);
    }
}

#[test]
fn an_arm_writes_constants_into_the_variables_it_sets() {
    let source = "contract C() { function spend(int a, int b, int c, int d) {
        int r = a; int s = b;
        if (c < d) { r = 7; s = 9; }
        require(r > s); require(c > d);
    } }";
    let module = module(source);
    let script = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    let expected =
        "OP_2OVER OP_GREATERTHAN OP_IF OP_9 OP_7 OP_1 OP_PUT OP_1 OP_PUT OP_ENDIF OP_LESSTHAN \
        OP_VERIFY OP_LESSTHAN";
    assert_eq!(print(&script), expected);
}

fn negate_ifs(block: Block) -> Block {
    let negate = |item| match item {
        Item::If { then, otherwise } => {
            let arms = Item::If {
                then: negate_ifs(otherwise),
                otherwise: negate_ifs(then),
            };
            vec![Item::Op(Not), arms]
        }
        item => vec![item],
    };
    block.into_iter().flat_map(negate).collect()
}

#[test]
fn an_if_on_a_negated_flag_takes_the_other_arm() {
    let source = "contract C() { function spend(int a, int b, int c) {
        bool f = false; int r = c;
        if (a < b) { f = true; r = a; }
        if (f) { require(r > 1); }
        require(r < 9);
    } }";
    let flagged = module(source);
    let script = cheapest(spend(&flagged), false).unwrap();
    assert_eq!(validate(spend(&flagged), &negate_ifs(script)), Ok(()));
    let raw = "contract C() { function spend(int a, int b) { if (a + b) { require(a > 1); } } }";
    let raw = inlined(raw);
    let script = cheapest(spend(&raw), false).unwrap();
    let error = validate(spend(&raw), &negate_ifs(script)).unwrap_err();
    assert!(
        error.contains("not apply [OP_ADD(in0, in1)] OP_VERIFY"),
        "{error}"
    );
}

#[test]
fn counted_opcodes_take_their_count_as_an_operand() {
    let source = "contract C() {
        function except(int i, AssetId a) {
            require(this.tunnel(i, { script: true, value: false, assets: true }, [a]));
        }
        function pairing(ECPoint[1] g1, G2Point[1] g2) { require(ecPairing(g1, g2, 2)); }
    }";
    let module = module(source);
    for (_, function) in module.functions.iter() {
        let script = cheapest(function, false).unwrap();
        assert_eq!(validate(function, &script), Ok(()), "{}", function.name);
        let mut miscounted = script.clone();
        let counted = |item: &Item| matches!(item, Item::Op(Tunnel | EcPairing));
        let at = miscounted.iter().position(counted).unwrap();
        let count = (0..at).rev().find(|&i| miscounted[i] == int("1")).unwrap();
        miscounted[count] = int("2");
        assert!(
            validate(function, &miscounted).is_err(),
            "{}",
            function.name
        );
    }
    let printed = module.print();
    assert!(
        printed.contains("v7: bool = OP_TUNNEL v0, v5, v1, v2, v6"),
        "{printed}"
    );
    let pairing = "v8: bool = OP_ECPAIRING v0, v1, v2, v3, v4, v5, v6, v7";
    assert!(printed.contains(pairing), "{printed}");
}

#[test]
fn an_array_read_and_written_at_a_runtime_index_validates() {
    let source = "contract C() { function spend(int i, int v) {
        int[3] xs = [1, 2, 3];
        xs[i] = v;
        require(xs[i] == v);
        require(xs[0] + xs[2] > 1);
    } }";
    let module = module(source);
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(
        printed.starts_with("OP_DUP OP_0 OP_3 OP_WITHIN OP_VERIFY"),
        "{printed}"
    );
    assert_eq!(printed.matches("OP_WITHIN").count(), 1, "{printed}");
    assert!(!printed.contains("OP_NUMEQUAL OP_"), "{printed}");
    assert!(printed.contains("OP_PUT"), "{printed}");
    let mut unchecked = cheapest(spend(&module), false).unwrap();
    let within = unchecked.iter().position(|item| *item == Item::Op(Within));
    let verify = unchecked
        .iter()
        .skip(within.unwrap())
        .position(|item| *item == Item::Op(Verify));
    unchecked[within.unwrap() + verify.unwrap()] = Item::Op(Drop);
    let error = validate(spend(&module), &unchecked).unwrap_err();
    assert!(error.contains("that no check bounds"), "{error}");
}

#[test]
fn an_array_that_lies_in_order_is_read_where_it_lies() {
    let source = "contract C() { function spend(int[4] xs, int i) { require(xs[i] > 1); } }";
    let module = module(source);
    let expected =
        "OP_4 OP_PICK OP_0 OP_4 OP_WITHIN OP_VERIFY OP_4 OP_ROLL OP_PICK OP_1 OP_GREATERTHAN \
        OP_NIP OP_NIP OP_NIP OP_NIP";
    assert_eq!(
        print(
            &compile(spend(&module), CompileOptions::default())
                .unwrap()
                .block
        ),
        expected
    );
}

#[test]
fn a_check_that_folds_away_leaves_the_last_comparison_as_the_result() {
    let source = "contract C() { function spend(int n) {
        require(!(n >= 4)); require(!(-5 >= 8388608));
    } }";
    let module = module(source);
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert_eq!(printed, "OP_4 OP_GREATERTHANOREQUAL OP_NOT");
}

#[test]
fn an_operand_computed_once_is_computed_where_its_user_takes_it() {
    let source = "contract C() { function spend(int a, int b, int c) {
        require(!((-9 - 2) == (c + b))); require(!(a >= 0));
    } }";
    let module = module(source);
    let printed = print(&fixed_order(spend(&module)));
    assert!(
        printed.starts_with("-11 OP_2SWAP OP_ADD OP_NUMEQUAL"),
        "{printed}"
    );
}

#[test]
fn a_script_is_validated_after_its_opcodes_are_rewritten() {
    let source = "contract C() { function spend(bool b, int n) {
        require(!(!(b))); require(!(n < -4));
    } }";
    let module = module(source);
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(printed.contains("OP_0NOTEQUAL OP_VERIFY"), "{printed}");
}

#[test]
fn arms_that_return_early_leave_the_stack_below_their_results_alike() {
    let source = "contract M() {
        private function median3(int a, int b, int c) int {
            if (a <= b && b <= c) { return b; }
            if (a <= c && c <= b) { return c; }
            if (b <= a && a <= c) { return a; }
            if (b <= c && c <= a) { return c; }
            if (c <= a && a <= b) { return a; }
            return b;
        }
        function spend(int x, int y, int z, int w) { require(median3(x, y, z) > w); }
    }";
    let module = module(source);
    let spend = module
        .functions
        .iter()
        .find(|(_, f)| f.name == "spend")
        .unwrap()
        .1;
    let printed = print(&compile(spend, CompileOptions::default()).unwrap().block);
    assert!(printed.matches("OP_ROLL").count() <= 1, "{printed}");
}

#[test]
fn without_optimize_the_script_follows_the_source_and_still_validates() {
    let source = "contract C() { function spend(int a) { require(a + (2 + 3) > 5); } }";
    let mut program = Program::default();
    let file = program.add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse(source).expect("source parses"),
        imports: Vec::new(),
    });
    let plain = CompileOptions { optimize: false };
    let lowered = lowering::lower(&program, file)
        .expect("lowers")
        .inline_and_optimize(plain);
    let printed = print(&compile(spend(&lowered), plain).unwrap().block);
    assert!(printed.contains("OP_2 OP_3 OP_ADD"), "{printed}");
    let optimized = print(
        &compile(spend(&module(source)), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(!optimized.contains("OP_2 OP_3"), "{optimized}");
}

/// `block` without its `Loc` markers.
fn unmarked(block: &[Item]) -> Block {
    let items = block.iter().filter(|item| !matches!(item, Item::Loc(_)));
    let items = items.map(|item| match item {
        Item::If { then, otherwise } => Item::If {
            then: unmarked(then),
            otherwise: unmarked(otherwise),
        },
        item => item.clone(),
    });
    items.collect()
}

#[test]
fn each_statement_maps_its_run_of_tokens_and_the_cleanup_none() {
    let source = "contract C() { function spend(int a, int b) {
        require(a > 1, \"small a\");
        require(b > 2);
    } }";
    let module = module(source);
    let (tokens, runs) = tokens_and_runs(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    let lines: Vec<usize> = runs.iter().map(|(_, (_, span))| span.start).collect();
    let first = source.find("require(a").unwrap();
    let second = source.find("require(b").unwrap();
    assert_eq!(lines, [first, second], "{tokens:?} {runs:?}");
    let [(a, _), (b, _)] = runs[..] else {
        unreachable!()
    };
    assert!(a[1] <= b[0] && b[1] <= tokens.len(), "{tokens:?} {runs:?}");
}

#[test]
fn an_opcode_maps_to_its_statement_after_an_operand_computed_for_it() {
    let source = "contract C() { function spend(int a, int b) {
        int x = b + 1;
        require(a < x);
    } }";
    let module = module(source);
    let require = source.find("require").unwrap();
    for strategy in strategies(false) {
        let block = schedule(spend(&module), strategy, CHEAPEST).unwrap();
        let (tokens, runs) = tokens_and_runs(&peephole(block, rules::TABLES));
        let at = tokens.iter().position(|token| token == "OP_LESSTHAN");
        let run = runs
            .iter()
            .find(|([first, last], _)| at.is_some_and(|at| (*first..*last).contains(&at)));
        let nested = strategy.nested;
        assert_eq!(
            run.map(|(_, (_, span))| span.start),
            Some(require),
            "nested {nested}: {tokens:?} {runs:?}"
        );
    }
}

#[test]
fn a_constructor_value_read_twice_in_nested_operands_is_pushed_once() {
    let module = module(
        "contract C(int factor) { function spend(int median) {
            require(median * (1000 - factor) < median * (1000 + factor));
        } }",
    );
    for strategy in strategies(false) {
        let block = schedule(spend(&module), strategy, CHEAPEST).unwrap();
        let (tokens, _) = tokens_and_runs(&peephole(block, rules::TABLES));
        let pushes = tokens.iter().filter(|token| *token == "<factor>").count();
        let nested = strategy.nested;
        assert_eq!(pushes, 1, "nested {nested}: {tokens:?}");
    }
}

#[test]
fn the_size_of_a_value_computed_once_schedules_in_every_order() {
    let module = module(
        "contract C() { function spend(bytes d, int n) {
            require(size(digest(d, n)) > 0);
            require(size(d) + n > 0);
        } }",
    );
    for strategy in strategies(false) {
        let script = schedule(spend(&module), strategy, CHEAPEST).expect("schedules");
        assert_eq!(validate(spend(&module), &script), Ok(()));
    }
}

#[test]
fn a_value_compared_with_itself_validates_once_the_comparison_is_rewritten_away() {
    let source = "contract C(pubkey owner) { function spend(signature s, bytes32 t) {
        require(checkSig(s, owner));
        require(t == t);
        require(tx.input.current.value >= 0);
    } }";
    let script = compile(spend(&module(source)), CompileOptions::default())
        .unwrap()
        .block;
    assert!(
        !print(&script).contains("OP_DUP OP_EQUAL"),
        "{}",
        print(&script)
    );
}

#[test]
fn a_source_sum_on_a_checked_index_validates() {
    let module = module(
        "struct Row { int[2] vals; int[498] padding; }
        contract C(Row[2] rows) { function spend(int k, int n) {
            for (j, y) in rows[k].vals { k = k + 1; }
            require(k == n + rows[k - 2].vals.length);
        } }",
    );
    assert!(compile(spend(&module), CompileOptions::default()).is_ok());
}

#[test]
fn a_local_assigned_only_where_no_arm_returned_lowers() {
    let module = module(
        "contract C() {
            private function helper(int input, bool choose) int {
                int n;
                if (choose) { if (true) { return input; } else { n = 9; } } else { n = input; }
                return n;
            }
            function spend(int input, bool choose) { require(helper(input, choose) == input); }
        }",
    );
    assert!(compile(spend(&module), CompileOptions::default()).is_ok());
}

#[test]
fn the_length_of_an_unassigned_array_is_its_declared_length() {
    let module = module(
        "struct Pair { int a; int[2] b; }
        contract C() { function spend(int input) {
            Pair x;
            require(x.b.length == 2);
            x = { a: input, b: [7, 9] };
            require(x.a == input);
        } }",
    );
    assert!(compile(spend(&module), CompileOptions::default()).is_ok());
}

#[test]
fn a_group_input_record_drops_a_proof_inputs_txid_as_the_old_emitter_does() {
    let module = module(
        "contract C() { function spend(int g, int i) {
            let record = tx.assetGroups[g].inputs[i];
            require(record.amount >= record.index);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    let normalize = "OP_0 OP_INSPECTASSETGROUP OP_TOALTSTACK OP_TOALTSTACK OP_SIZE 32 OP_EQUAL \
        OP_IF OP_DROP OP_ENDIF OP_FROMALTSTACK OP_FROMALTSTACK";
    assert!(printed.contains(normalize), "{printed}");
}

#[test]
fn a_group_input_txid_fails_unless_the_input_is_a_proof_input() {
    let module = module(
        "contract C(bytes32 t) { function spend(int g, int i) {
            require(tx.assetGroups[g].inputs[i].txid == t);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    let txid = "OP_0 OP_INSPECTASSETGROUP OP_2DROP OP_SIZE 32 OP_EQUALVERIFY OP_NIP";
    assert!(printed.contains(txid), "{printed}");
}

#[test]
fn a_record_of_a_group_held_in_a_value_lowers_as_one_read_from_the_transaction() {
    let module = module(
        "contract C() { function spend(AssetGroup g) {
            require(g.inputs[0].amount >= g.outputs[1].amount);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(
        printed.contains("OP_INSPECTASSETGROUP OP_TOALTSTACK"),
        "{printed}"
    );
    assert!(printed.contains("OP_1 OP_INSPECTASSETGROUP"), "{printed}");
}

#[test]
fn the_record_count_of_a_group_read_from_the_transaction_lowers() {
    let module = module(
        "contract C() { function spend() {
            require(tx.assetGroups[1].inputs.length < tx.assetGroups[1].outputs.length);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert_eq!(
        printed.matches("OP_INSPECTASSETGROUPNUM").count(),
        2,
        "{printed}"
    );
}

#[test]
fn a_constant_number_converted_to_bytes_folds_to_its_bytes() {
    let module = module(
        "contract C() { function spend(bytes data) {
            require(int2bytes(127, 1) + int2bytes(-128, 2) + int2bytes(0, 0) == data);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(printed.starts_with("0x7f8080 OP_EQUAL"), "{printed}");
}

#[test]
fn a_transaction_read_of_one_byte_is_read_again_at_each_use() {
    let module = module(
        "contract C() { function spend(int fee) {
            require(tx.outputs[this.activeInputIndex - 1].value + fee
                >= tx.inputs[this.activeInputIndex].value);
        } }",
    );
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert_eq!(
        printed.matches("OP_PUSHCURRENTINPUTINDEX").count(),
        2,
        "{printed}"
    );
}

#[test]
fn one_field_of_a_group_input_record_is_read_without_the_rest() {
    let fields = [
        ("amount", "OP_TOALTSTACK OP_DROP OP_SIZE 32 OP_EQUAL OP_IF OP_DROP OP_ENDIF OP_DROP OP_FROMALTSTACK"),
        ("index", "OP_DROP OP_TOALTSTACK OP_SIZE 32 OP_EQUAL OP_IF OP_DROP OP_ENDIF OP_DROP OP_FROMALTSTACK"),
        ("type", "OP_2DROP OP_SIZE 32 OP_EQUAL OP_IF OP_DROP OP_ENDIF"),
    ];
    for (field, normalize) in fields {
        let source = format!(
            "contract C() {{ function spend(int g, int i, int n) {{
                require(tx.assetGroups[g].inputs[i].{field} == n);
            }} }}"
        );
        let printed = print(
            &compile(spend(&module(&source)), CompileOptions::default())
                .unwrap()
                .block,
        );
        assert!(
            printed.contains(&format!("OP_0 OP_INSPECTASSETGROUP {normalize}")),
            "{printed}"
        );
    }
}

#[test]
fn the_peak_counts_both_stacks_and_a_group_records_size_check() {
    let peak = |source: &str| {
        compile(spend(&module(source)), CompileOptions::default())
            .unwrap()
            .peak
    };
    assert_eq!(
        peak("contract C() { function spend(int a, int b) { require(a > b); } }"),
        2
    );
    let record = "contract C() { function spend(int g, int i) {
        require(tx.assetGroups[g].inputs[i].amount > 0);
    } }";
    assert_eq!(peak(record), 5);
    let kind = "contract C() { function spend(int g, int i) {
        require(tx.assetGroups[g].inputs[i].type == 1);
    } }";
    assert_eq!(peak(kind), 4);
}

#[test]
fn a_select_validates_when_a_tighter_check_on_its_index_runs_first() {
    let source = "contract C(int a0, int a1, int a2) { function spend(int s0, int index) {
        require([a0, a1, a2][index] == 21); require([a0, s0][index] == 1);
    } }";
    let module = module(source);
    for strategy in strategies(false) {
        let block = schedule(spend(&module), strategy, CHEAPEST).expect("schedules");
        assert_eq!(
            validate(spend(&module), &block),
            Ok(()),
            "{}",
            print(&block)
        );
    }
}

#[test]
fn a_select_that_differs_in_a_choice_its_index_reaches_is_rejected() {
    let read = |order: &str| {
        module(&format!(
            "contract C(int a0, int a1, int a2) {{ function spend(int s0, int index) {{
                require([{order}][index] == 21); require([a0, s0][index] == 1);
            }} }}"
        ))
    };
    let (ours, swapped) = (read("a0, a1, a2"), read("a1, a0, a2"));
    let block = compile(spend(&ours), CompileOptions::default())
        .unwrap()
        .block;
    assert!(
        validate(spend(&swapped), &block).is_err(),
        "{}",
        print(&block)
    );
}

#[test]
fn a_struct_at_a_runtime_index_is_read_where_it_lies() {
    let source = "struct P { ECPoint[2] g1; G2Point[2] g2; }
        contract C() { function spend(P[2] proofs, int index) {
            require(ecPairing(proofs[index].g1, proofs[index].g2, 2));
        } }";
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // `master` read the twelve fields in place in 130 bytes.
    assert!(size(&block) <= 130, "{} B: {}", size(&block), print(&block));
}

#[test]
fn a_struct_at_a_runtime_index_validates_in_every_order_wherever_its_rows_lie() {
    let source = "struct P { int a; int b; }
        contract C() { function spend(int x, int i) {
            P[2] ps = [{a: x + 1, b: 3}, {a: 5, b: x * 2}];
            P q = ps[i];
            require(q.a + q.b == 7); require(q.b > x);
        } }";
    let module = module(source);
    for strategy in strategies(false) {
        let block = schedule(spend(&module), strategy, CHEAPEST).expect("schedules");
        assert_eq!(
            validate(spend(&module), &block),
            Ok(()),
            "{}",
            print(&block)
        );
    }
}

#[test]
fn a_copy_comes_from_the_nearest_item_even_an_operand_already_brought() {
    let source = "contract C() { function spend(int a, bool f) { require(a > 1); require(!f); } }";
    let module = module(source);
    let printed = print(
        &compile(spend(&module), CompileOptions::default())
            .unwrap()
            .block,
    );
    assert!(
        printed.contains("OP_DUP OP_0NOTEQUAL OP_EQUAL"),
        "{printed}"
    );
}

#[test]
fn the_peak_counts_an_item_a_shorter_shuffle_holds_for_a_moment() {
    let picks = vec![int("2"), Item::Op(Pick), int("2"), Item::Op(Pick)];
    let shorter = peephole(picks, rules::TABLES);
    assert_eq!(shorter, ops(&[Dup3, Drop]));
    let trace = trace_script(&shorter, 3, &mut Terms::default()).expect("runs");
    assert_eq!((trace.stack.len(), trace.peak), (5, 6));
}

#[test]
fn a_large_constant_repeated_after_another_operand_schedules() {
    for call in ["within(x, 128, 128)", "within(x, 4294967295, 4294967295)"] {
        let source = format!("contract C() {{ function spend(int x) {{ require({call}); }} }}");
        let module = module(&source);
        let script = compile(spend(&module), CompileOptions::default());
        assert!(script.is_ok(), "{call}: {:?}", script.err());
    }
}

#[test]
fn sequential_ifs_keep_the_stack_bounded_in_every_order() {
    let ifs: String = (0..200)
        .map(|i| format!("if (x == {i}) {{ y = y + {i}; }} else {{ y = y - 1; }} "))
        .collect();
    let source =
        format!("contract C() {{ function spend(int x) {{ int y = 0; {ifs}require(y > 0); }} }}");
    let module = module(&source);
    for strategy in strategies(false) {
        let script = schedule(spend(&module), strategy, CHEAPEST).expect("schedules");
        let peak = checked_peak(spend(&module), &script).expect("validates");
        assert!(peak < 16, "{peak}");
    }
}

#[test]
fn the_scheduler_prices_a_literal_push_as_the_script_holds_it() {
    let literals = [
        Literal::Bytes(vec![0x05]),
        Literal::Bytes(vec![0x81]),
        Literal::Bytes(vec![7; 80]),
        Literal::Bytes(vec![7; 300]),
        Literal::Int("1".repeat(45)),
    ];
    for literal in literals {
        let push = [Item::Push(Push::Literal(literal.clone()))];
        assert_eq!(size(&push), push_size(&literal), "{literal:?}");
    }
}

#[test]
fn constant_tunnel_flags_go_below_the_asset_they_precede() {
    let source = "contract C() { function spend(int outputIndex) {
            require(this.tunnel(outputIndex, {script: true, value: true, assets: true},
                [tx.inputs[0].assets[0].assetId]));
        } }";
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // `master` pushed the flags before the asset id, in 7 bytes.
    assert!(size(&block) <= 7, "{} B: {}", size(&block), print(&block));
}

#[test]
fn a_single_field_at_a_runtime_index_is_read_where_its_table_lies() {
    let source = "contract K(ScriptPubKey[4] s) { function spend(int w, int v) {
            require(tx.outputs[0].script == s[w]); require(tx.outputs[1].script == s[v]);
        } }";
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // `master` read both in place in 315 bytes.
    assert!(size(&block) <= 315, "{} B: {}", size(&block), print(&block));
}

#[test]
fn a_table_shared_by_arms_lies_first_element_on_top() {
    let source = "contract K(pubkey[4] s) {
        function spend(int[4] who, signature[4] sigs, int count) {
            for (i, w) in who { if (i < count) { require(checkSig(sigs[i], s[w])); } }
            require(count > 0);
        } }";
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // Gathering the table in each arm took 257 bytes.
    assert!(size(&block) <= 225, "{} B: {}", size(&block), print(&block));
}

#[test]
fn a_struct_of_constants_at_a_runtime_index_is_read_as_one_row() {
    let source = "contract K(ScriptPubKey[4] s) { function spend(int[4] who, int count) {
            for (i, w) in who { if (i < count) { require(tx.outputs[i].script == s[w]); } }
            require(count > 0);
        } }";
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // A select per field took 465 bytes.
    assert!(size(&block) <= 405, "{} B: {}", size(&block), print(&block));
}

#[test]
fn an_element_written_in_one_arm_is_overwritten_where_it_lies() {
    let source = r#"contract K() { function spend(bytes[4] xs, bool[4] keep) {
            bytes[4] acc = ["", "", "", ""]; int c = 0;
            for (i, x) in xs { if (keep[i]) { acc[c] = x; c = c + 1; } }
            require(acc[1] == xs[1]); require(c > 0);
        } }"#;
    let module = module(source);
    let block = compile(spend(&module), CompileOptions::default())
        .unwrap()
        .block;
    // Writing a copy and moving it back at the join took 139 bytes.
    assert!(size(&block) <= 118, "{} B: {}", size(&block), print(&block));
}

// Wall-clock bounds: CI runs these alone, since a busy runner slows parallel tests.
mod timed {
    use super::*;

    #[test]
    fn a_deep_expression_schedules_in_time_linear_in_its_depth() {
        let sum = (0..10).fold("a".to_string(), |sum, i| {
            format!("(b + ({sum} * {}))", i + 2)
        });
        let source =
            format!("contract C() {{ function spend(int a, int b) {{ require({sum} > 0); }} }}");
        let module = module(&source);
        let started = Instant::now();
        compile(spend(&module), CompileOptions::default()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_long_chain_of_single_uses_schedules_in_bounded_stack_and_time() {
        let source = "contract C(int k) { function spend(int a) {
            int s = 0;
            for (i) in 0..1500 { s = s + a * i; }
            require(s == k);
        } }";
        let module = module(source);
        let started = Instant::now();
        compile(spend(&module), CompileOptions::default()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
    }
}

#[test]
fn arms_that_end_on_different_checks_keep_them() {
    let file = Program::default().add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse("contract C() { function f() {} }").expect("source parses"),
        imports: Vec::new(),
    });
    let check = |start| {
        Item::Assert((
            file,
            Span {
                start,
                end: start + 1,
            },
        ))
    };
    let arms = Item::If {
        then: vec![Item::Op(CheckSigVerify), check(0)],
        otherwise: vec![Item::Op(NumEqualVerify), check(1)],
    };
    assert_eq!(merge_tails(vec![arms.clone()]), vec![arms]);
}
