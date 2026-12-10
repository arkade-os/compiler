//! The Arkade IR: each function is a tree of regions over SSA values. An `if` is one instruction
//! that owns a region per arm and whose results are what the arms yield, so it is one `OP_IF`.

mod checks;
mod dce;
pub(crate) mod eval;
mod fold;
mod gvn;
mod inline;
pub(crate) mod lower;
mod print;
mod rebuild;
#[cfg(test)]
mod tests;
mod verify;

use crate::diagnostics::Span;
use crate::hir::FileId;
use crate::language::properties::GroupIoProperty;
use crate::support::arena::{Arena, Idx};
use crate::vm::Opcode;
use crate::CompileOptions;

/// The file and span of the statement an instruction or asm token comes from.
pub(crate) type Origin = Option<(FileId, Span)>;

pub(crate) type FuncId = Idx<Function>;
pub(crate) type ValueId = Idx<Value>;
pub(crate) type InstId = Idx<Inst>;
pub(crate) type RegionId = Idx<Region>;

#[derive(Default)]
pub(crate) struct Module {
    pub(crate) functions: Arena<Function>,
}

pub(crate) struct Function {
    pub(crate) name: String,
    pub(crate) results: Vec<Ty>,
    pub(crate) values: Arena<Value>,
    pub(crate) insts: Arena<Inst>,
    pub(crate) regions: Arena<Region>,
    /// The region whose parameters are the function's and whose yields it returns.
    pub(crate) body: RegionId,
}

/// The type of a stack item. Structs and arrays are split into their fields and elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Ty {
    Int,
    Bool,
    Bytes,
    Bytes20,
    Bytes32,
    Pubkey,
    Signature,
}

pub(crate) struct Value {
    pub(crate) ty: Ty,
    pub(crate) def: Def,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Def {
    Param(RegionId, usize),
    Result(InstId, usize),
}

#[derive(Default)]
pub(crate) struct Region {
    pub(crate) params: Vec<ValueId>,
    pub(crate) insts: Vec<InstId>,
    pub(crate) yields: Vec<ValueId>,
    /// The `if` this region is an arm of, or `None` for a function's body.
    pub(crate) parent: Option<InstId>,
}

pub(crate) struct Inst {
    pub(crate) kind: InstKind,
    pub(crate) args: Vec<ValueId>,
    pub(crate) results: Vec<ValueId>,
    pub(crate) region: RegionId,
    pub(crate) origin: Origin,
    /// The source check a `WITHIN` makes, which is an error where it fails on constants.
    pub(crate) check: Option<Check>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Check {
    /// An index into an array of `len` elements, spelled by its type where lowering knows it,
    /// at the index expression.
    Index {
        len: usize,
        array: Option<String>,
        at: (FileId, Span),
    },
    Threshold,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum InstKind {
    Const(Literal),
    /// A constructor argument, filled in when the contract is deployed.
    Constructor(String),
    /// The witness program of contract `name` deployed with `args`, each a constructor argument
    /// or literal as the artifact spells it, filled in when this contract is deployed.
    Contract {
        name: String,
        args: Vec<String>,
    },
    /// Results in the order the opcode pushes them. `OP_SIZE` gives only the size: it leaves
    /// its operand where it was.
    Op(Opcode),
    /// The operand as another type, which emits nothing.
    Cast,
    /// The record of input `args[1]` of group `args[0]`: its type, index and amount, or only
    /// `field`, a txid being what only a proof input has.
    GroupInput {
        field: Option<GroupIoProperty>,
    },
    /// Element `args[0]` of `args[1..]`.
    Select,
    /// `args[2..]` with element `args[0]` replaced by `args[1]`.
    Insert,
    If {
        then: RegionId,
        otherwise: RegionId,
    },
    Call(FuncId),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Literal {
    /// A decimal number of any size; a `bool` is 0 or 1.
    Int(String),
    Bytes(Vec<u8>),
}

impl Module {
    /// The entry functions, each with every call inlined and the passes `options` asks for.
    pub(crate) fn passes(&self, options: CompileOptions) -> Module {
        self.inline().optimize(options)
    }

    /// The passes after inlining that `options` asks for.
    pub(crate) fn optimize(&self, options: CompileOptions) -> Module {
        match options.optimize {
            true => self.fold().dce().gvn().split_checks(),
            false => self.split_checks(),
        }
    }
}

impl Function {
    pub(crate) fn new(name: &str, params: &[Ty], results: Vec<Ty>) -> Function {
        let mut regions = Arena::default();
        let body = regions.alloc(Region::default());
        let mut function = Function {
            name: name.to_string(),
            results,
            values: Arena::default(),
            insts: Arena::default(),
            regions,
            body,
        };
        for (index, &ty) in params.iter().enumerate() {
            let def = Def::Param(body, index);
            let value = function.values.alloc(Value { ty, def });
            function.regions[body].params.push(value);
        }
        function
    }

    pub(crate) fn params(&self) -> &[ValueId] {
        &self.regions[self.body].params
    }

    /// Appends an instruction to `region`, with a result of each type in `results`.
    pub(crate) fn push(
        &mut self,
        region: RegionId,
        kind: InstKind,
        args: Vec<ValueId>,
        results: &[Ty],
    ) -> InstId {
        let inst = self.insts.alloc(Inst {
            kind,
            args,
            results: Vec::new(),
            region,
            origin: None,
            check: None,
        });
        for (index, &ty) in results.iter().enumerate() {
            let value = self.values.alloc(Value {
                ty,
                def: Def::Result(inst, index),
            });
            self.insts[inst].results.push(value);
        }
        self.regions[region].insts.push(inst);
        inst
    }

    /// The single result of an instruction that has one.
    pub(crate) fn push_value(
        &mut self,
        region: RegionId,
        kind: InstKind,
        args: Vec<ValueId>,
        ty: Ty,
    ) -> ValueId {
        let inst = self.push(region, kind, args, &[ty]);
        self.insts[inst].results[0]
    }

    /// Appends an `if` on `condition` with two empty arms, which must each yield `results`.
    pub(crate) fn push_if(
        &mut self,
        region: RegionId,
        condition: ValueId,
        results: &[Ty],
    ) -> (InstId, RegionId, RegionId) {
        let then = self.regions.alloc(Region::default());
        let otherwise = self.regions.alloc(Region::default());
        let kind = InstKind::If { then, otherwise };
        let inst = self.push(region, kind, vec![condition], results);
        self.regions[then].parent = Some(inst);
        self.regions[otherwise].parent = Some(inst);
        (inst, then, otherwise)
    }
}

impl Ty {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Ty::Int => "int",
            Ty::Bool => "bool",
            Ty::Bytes => "bytes",
            Ty::Bytes20 => "bytes20",
            Ty::Bytes32 => "bytes32",
            Ty::Pubkey => "pubkey",
            Ty::Signature => "signature",
        }
    }
}
