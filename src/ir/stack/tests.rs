use super::simulate::{trace_script, validate, Term, Terms};
use super::{print, Block, Item, Push};
use crate::hir::{Program, SourceFile};
use crate::ir::{lower, Function, Literal, Module};
use crate::opcodes::Opcode::{self, *};
use crate::{imports, parser};
use std::fs;

fn module(source: &str) -> Module {
    let mut program = Program::default();
    let file = program.add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse(source).expect("source parses"),
        imports: Vec::new(),
    });
    lower::lower(&program, file).expect("lowers").inline().gvn()
}

fn spend(module: &Module) -> &Function {
    module.functions.iter().next().expect("a function").1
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
            Term::Input(i) => char::from(b"abcdef"[*i]),
            other => panic!("{other:?}"),
        });
        let letters: String = letters.collect();
        assert_eq!(letters, expected, "{}", print(&script));
    }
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
fn every_scheduled_example_validates() {
    let mut scheduled = 0;
    for dir in fs::read_dir("examples").unwrap() {
        for entry in fs::read_dir(dir.unwrap().path()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "ark") {
                continue;
            }
            let analysis = imports::analyze_file(&path, &[], false);
            let Some((program, file)) = analysis.program() else {
                continue;
            };
            let module = lower::lower(program, file).expect("lowers").inline().gvn();
            for (_, function) in module.functions.iter() {
                let Ok(script) = super::schedule::schedule(function) else {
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
                scheduled += 1;
            }
        }
    }
    assert!(scheduled > 20, "{scheduled}");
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
        let script = super::schedule::schedule(spend(&module)).expect("schedules");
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
    let script = super::schedule::schedule(spend(&module)).expect("schedules");
    assert_eq!(validate(spend(&module), &script), Ok(()));
    let expected = "1 OP_PICK 1 OP_GREATERTHAN OP_IF OP_DROP OP_ELSE OP_NIP OP_ENDIF 9 OP_LESSTHAN";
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
        let script = super::schedule::schedule(spend(&module)).expect("schedules");
        assert_eq!(validate(spend(&module), &script), Ok(()));
        assert_eq!(
            print(&script).matches("<k>").count(),
            1,
            "{}",
            print(&script)
        );
    }
}
