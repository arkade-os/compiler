use super::simulate::{trace_script, validate, Term, Terms};
use super::{print, Block, Item, Push};
use crate::hir::{Program, SourceFile};
use crate::ir::{lower, Function, Literal, Module};
use crate::opcodes::Opcode::{self, *};
use crate::parser;

fn module(source: &str) -> Module {
    let mut program = Program::default();
    let file = program.add(&SourceFile {
        path: "main.ark".to_string(),
        ast: parser::parse(source).expect("source parses"),
        imports: Vec::new(),
    });
    lower::lower(&program, file).expect("lowers").inline()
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
    let swapped = script(otherwise.clone(), then.clone());
    let unbalanced = script(then.clone(), [otherwise.clone(), vec![int("1")]].concat());
    let unchecked = script([ops(&[Dup])].concat(), [check, otherwise].concat());
    for script in [swapped, unbalanced, unchecked] {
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
