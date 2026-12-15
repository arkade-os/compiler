//! Checks the IR's invariants: each value is defined once and used only where its definition is
//! in scope, each instruction's operands and results fit it, and each `if`'s arms yield its
//! results. A failure is a compiler bug.

use std::collections::HashSet;
use std::result;

use super::{Def, Function, InstKind, Module, RegionId, Ty, ValueId};
use crate::vm::Literal;
use crate::vm::Opcode;

impl Module {
    /// `inlined` asks that no calls are left.
    pub(crate) fn verify(&self, inlined: bool) -> Result {
        for (_, function) in self.functions.iter() {
            let mut verifier = Verifier {
                module: self,
                function,
                inlined,
                defined: HashSet::new(),
                visible: HashSet::new(),
                placed: HashSet::new(),
            };
            verifier
                .function()
                .map_err(|problem| format!("in `{}`: {problem}", function.name))?;
        }
        Ok(())
    }

    /// The module, which debug builds verify, naming the pass `after` that broke it.
    pub(crate) fn checked(self, after: &str, inlined: bool) -> Module {
        debug_assert_eq!(self.verify(inlined), Ok(()), "invalid IR after {after}");
        self
    }
}

struct Verifier<'a> {
    module: &'a Module,
    function: &'a Function,
    inlined: bool,
    defined: HashSet<ValueId>,
    /// The values of `scope`, for constant-time lookup.
    visible: HashSet<ValueId>,
    placed: HashSet<super::InstId>,
}

type Result<T = ()> = result::Result<T, String>;

impl Verifier<'_> {
    fn function(&mut self) -> Result {
        let body = self.function.body;
        if self.function.regions[body].parent.is_some() {
            return Err("the body is an arm of an `if`".to_string());
        }
        let mut scope = Vec::new();
        for (index, &param) in self.function.regions[body].params.iter().enumerate() {
            self.define(param, Def::Param(body, index), &mut scope)?;
        }
        self.region(body, &mut scope)?;
        let yields = self.types(&self.function.regions[body].yields);
        if !fits(&yields, &self.function.result_types) {
            return Err(format!("the body yields {yields:?}, not its results"));
        }
        Ok(())
    }

    /// Checks `region`, whose instructions can use the values in `scope`.
    fn region(&mut self, region: RegionId, scope: &mut Vec<ValueId>) -> Result {
        let in_scope = scope.len();
        for &id in &self.function.regions[region].insts {
            if !self.placed.insert(id) {
                return Err(format!("instruction #{} is placed twice", id.index()));
            }
            let inst = &self.function.insts[id];
            if inst.region != region {
                return Err(format!("instruction #{} names another region", id.index()));
            }
            for &arg in &inst.args {
                if !self.visible.contains(&arg) {
                    return Err(format!("v{} is used out of its scope", arg.index()));
                }
            }
            self.inst(id, scope)?;
            for (index, &result) in inst.results.iter().enumerate() {
                self.define(result, Def::Result(id, index), scope)?;
            }
        }
        for &value in &self.function.regions[region].yields {
            if !self.visible.contains(&value) {
                return Err(format!("v{} is yielded out of its scope", value.index()));
            }
        }
        for value in scope.drain(in_scope..) {
            self.visible.remove(&value);
        }
        Ok(())
    }

    fn inst(&mut self, id: super::InstId, scope: &mut Vec<ValueId>) -> Result {
        let inst = &self.function.insts[id];
        let args = self.types(&inst.args);
        let results = self.types(&inst.results);
        let fits = match &inst.kind {
            InstKind::Const(literal) => {
                let ty = results.first().copied();
                args.is_empty()
                    && results.len() == 1
                    && match literal {
                        Literal::Int(_) => true,
                        Literal::Bytes(_) => !matches!(ty, Some(Ty::Int | Ty::Bool)),
                    }
            }
            InstKind::Constructor(_) | InstKind::Contract { .. } => {
                args.is_empty() && results.len() == 1
            }
            // Each takes a count of its repeated operands, as the VM reads it.
            InstKind::Op(Opcode::EcPairing) => {
                args.len() >= 8 && (args.len() - 2).is_multiple_of(6) && results.len() == 1
            }
            InstKind::Op(Opcode::Tunnel) => {
                args.len() >= 3 && (args.len() - 3).is_multiple_of(2) && results.len() == 1
            }
            InstKind::Op(opcode) => {
                !scheduler_only(*opcode)
                    && stack_effect(*opcode) == Some((args.len(), results.len()))
            }
            InstKind::Cast => args.len() == 1 && results.len() == 1,
            InstKind::GroupInput { field } => {
                args.len() == 2 && results.len() == if field.is_some() { 1 } else { 3 }
            }
            InstKind::Select => match args.split_first() {
                Some((Ty::Int, elements)) => {
                    !results.is_empty()
                        && !elements.is_empty()
                        && elements.len() % results.len() == 0
                        && elements
                            .chunks(results.len())
                            .all(|row| fits(row, &results))
                }
                _ => false,
            },
            InstKind::Insert => match args.as_slice() {
                [Ty::Int, element, elements @ ..] => {
                    !elements.is_empty()
                        && fits(elements, &results)
                        && results.iter().all(|&result| fits(&[*element], &[result]))
                }
                _ => false,
            },
            InstKind::Call(callee) => {
                if self.inlined {
                    return Err(format!(
                        "instruction #{} is a call left after inlining",
                        id.index()
                    ));
                }
                let Some((_, callee)) = self.module.functions.iter().find(|(f, _)| f == callee)
                else {
                    return Err(format!("instruction #{} calls no function", id.index()));
                };
                let params = callee_params(callee);
                fits(&args, &params) && fits(&callee.result_types, &results)
            }
            InstKind::If { then, otherwise } => {
                for arm in [*then, *otherwise] {
                    let region = &self.function.regions[arm];
                    if region.parent != Some(id) || !region.params.is_empty() {
                        return Err(format!("instruction #{} has a foreign arm", id.index()));
                    }
                    self.region(arm, scope)?;
                    let yields = self.types(&region.yields);
                    if !fits(&yields, &results) {
                        return Err(format!(
                            "an arm of instruction #{} yields {yields:?}, not {results:?}",
                            id.index()
                        ));
                    }
                }
                args == [Ty::Bool]
            }
        };
        if fits {
            Ok(())
        } else {
            Err(format!(
                "instruction #{} ({:?}) takes {args:?} and gives {results:?}",
                id.index(),
                inst.kind
            ))
        }
    }

    fn define(&mut self, value: ValueId, def: Def, scope: &mut Vec<ValueId>) -> Result {
        if self.function.values[value].def != def {
            return Err(format!("v{} names another definition", value.index()));
        }
        if !self.defined.insert(value) {
            return Err(format!("v{} is defined twice", value.index()));
        }
        scope.push(value);
        self.visible.insert(value);
        Ok(())
    }

    fn types(&self, values: &[ValueId]) -> Vec<Ty> {
        values.iter().map(|&v| self.function.values[v].ty).collect()
    }
}

/// Whether values of types `given` can stand where `expected` are: Script has no types, so a
/// narrower bytes type widens to `Bytes`, and an int literal is its encoding.
fn fits(given: &[Ty], expected: &[Ty]) -> bool {
    given.len() == expected.len()
        && given.iter().zip(expected).all(|(&given, &expected)| {
            given == expected
                || expected == Ty::Bytes
                    && matches!(
                        given,
                        Ty::Bytes20 | Ty::Bytes32 | Ty::Pubkey | Ty::Signature
                    )
        })
}

fn callee_params(callee: &Function) -> Vec<Ty> {
    let params = &callee.regions[callee.body].params;
    params.iter().map(|&v| callee.values[v].ty).collect()
}

/// The values `opcode` takes and gives.
fn stack_effect(opcode: Opcode) -> Option<(usize, usize)> {
    match opcode {
        Opcode::Size => Some((1, 1)),
        opcode => opcode.stack_effect(),
    }
}

/// Opcodes that only move, copy, push or branch, which the stack scheduler emits.
fn scheduler_only(opcode: Opcode) -> bool {
    use Opcode::{
        Depth, Drop, Drop2, Dup, Dup2, Dup3, Else, EndIf, False, FromAltStack, If, IfDup, Nip,
        Over, Over2, Pick, Put, Roll, Rot, Rot2, Swap, Swap2, ToAltStack, Tuck,
    };
    opcode.small_int_value().is_some()
        || matches!(
            opcode,
            False
                | Drop
                | Nip
                | Swap
                | ToAltStack
                | FromAltStack
                | Dup
                | Rot
                | Over
                | Pick
                | Put
                | Roll
                | Tuck
                | IfDup
                | Depth
                | Drop2
                | Dup2
                | Dup3
                | Over2
                | Rot2
                | Swap2
                | If
                | Else
                | EndIf
        )
}
