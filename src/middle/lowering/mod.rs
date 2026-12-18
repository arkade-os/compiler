//! Lowers a file's functions from the HIR into the IR. Structs and arrays split into a value per
//! field and element, loops unroll, and each local becomes the value last assigned to it.

mod inline;
mod native;

use std::collections::HashMap;
use std::{mem, result};

use crate::diagnostics::Span;
use crate::front::constants;
use crate::front::program::body::{
    Body, BodySourceMap, Expr, ExprId, LocalId, Place, Res, Root, Stmt,
};
use crate::front::program::body::{StmtId, Target};
use crate::front::program::ty::Ty as HirTy;
use crate::front::program::{self, Binding, DefId, DefKind, Derived, FileId, Program};
use crate::front::types::typeck::Types;
use crate::language::operators::{BinaryOperator, OperatorClass, UnaryOperator};
use crate::language::properties::{group_io_source, GroupIOSource, GroupIoProperty, GroupProperty};
use crate::language::types::{builtin_struct_fields, Segment};
use crate::middle::ir;
use crate::middle::ir::{FuncId, Function, InstId, InstKind, Module, RegionId, Ty, ValueId};
use crate::vm::Literal;
use crate::vm::Opcode;

/// A value split into its leaves, or the types of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tree<T> {
    Leaf(T),
    Fields(Vec<(String, Tree<T>)>),
    Elements(Vec<Tree<T>>),
}

impl<T: Clone> Tree<T> {
    pub(crate) fn leaves(&self) -> Vec<T> {
        match self {
            Tree::Leaf(leaf) => vec![leaf.clone()],
            Tree::Fields(fields) => fields.iter().flat_map(|(_, f)| f.leaves()).collect(),
            Tree::Elements(elements) => elements.iter().flat_map(Tree::leaves).collect(),
        }
    }

    /// This tree's shape with `leaves`, in order, for its leaves.
    fn refill<U>(&self, leaves: &mut impl Iterator<Item = U>) -> Tree<U> {
        match self {
            Tree::Leaf(_) => Tree::Leaf(leaves.next().expect("a leaf per leaf")),
            Tree::Fields(fields) => Tree::Fields(
                (fields.iter())
                    .map(|(name, field)| (name.clone(), field.refill(leaves)))
                    .collect(),
            ),
            Tree::Elements(elements) => {
                Tree::Elements(elements.iter().map(|e| e.refill(leaves)).collect())
            }
        }
    }

    fn field(&self, name: &str) -> Option<&Tree<T>> {
        let Tree::Fields(fields) = self else {
            return None;
        };
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, f)| f)
    }

    fn element(&self, index: usize) -> Option<&Tree<T>> {
        match self {
            Tree::Elements(elements) => elements.get(index),
            _ => None,
        }
    }
}

/// A construct lowering does not cover yet, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unsupported(pub(crate) String);

type Result<T> = result::Result<T, Unsupported>;

fn unsupported<T>(what: impl Into<String>) -> Result<T> {
    Err(Unsupported(what.into()))
}

/// Lowers every public function of `file`'s contract, and each helper they call.
pub(crate) fn lower(program: &Program, file: FileId) -> Result<Module> {
    let mut context = Context {
        program,
        entry_file: file,
        module: Module::default(),
        functions: HashMap::new(),
        test: false,
    };
    let Some(contract) = program.files[file].contract else {
        return Ok(context.module);
    };
    let derived = program.derived(contract);
    let inherited = derived.map(|_| program.inherited_functions(contract));
    let functions = program.children(contract, DefKind::Function);
    for function in functions.chain(inherited.into_iter().flatten()) {
        if program.has_own_script(derived, function) {
            Lowerer::lower_function(&mut context, function, contract, true)?;
        }
    }
    Ok(context.module)
}

/// Lowers each test of `file`'s contract or library, in declaration order, and each helper they
/// call, marking the check of each `require`.
pub(crate) fn lower_tests(program: &Program, file: FileId) -> Result<Module> {
    let mut context = Context {
        program,
        entry_file: file,
        module: Module::default(),
        functions: HashMap::new(),
        test: true,
    };
    let Some(contract) = program.files[file].contract else {
        return Ok(context.module);
    };
    let functions = program.children(contract, DefKind::Function);
    for test in functions.filter(|function| program.tests.contains(function)) {
        Lowerer::lower_function(&mut context, test, contract, true)?;
    }
    Ok(context.module)
}

struct Context<'a> {
    program: &'a Program,
    entry_file: FileId,
    module: Module,
    /// Each function lowered, by its definition and the contract its calls dispatch in.
    functions: HashMap<(DefId, DefId), FuncId>,
    /// Whether the functions are tests, whose `require`s mark their checks.
    test: bool,
}

/// What lowering tracks the current value of: each local, and whether and with what the
/// function has returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Var {
    Local(LocalId),
    Returned,
    Result,
}

impl Var {
    fn sort_key(self) -> (u8, usize) {
        match self {
            Var::Local(local) => (0, local.index()),
            Var::Returned => (1, 0),
            Var::Result => (2, 0),
        }
    }
}

struct Lowerer<'a, 'c> {
    context: &'c mut Context<'a>,
    program: &'a Program,
    body: &'a Body,
    source_map: &'a BodySourceMap,
    types: &'a Types,
    file: FileId,
    /// The contract whose overrides the body's calls run and whose bindings its inherited
    /// parameters read: the entry's, or that of another contract whose helper the entry calls.
    contract: DefId,
    function: Function,
    /// Each variable's current value; `None` until a declared local is assigned. `Returned` is
    /// absent until a path may have returned.
    vars: HashMap<Var, Option<Tree<ValueId>>>,
    /// The statement being lowered, which each instruction it adds keeps.
    origin: Option<(FileId, Span)>,
    /// Loop values that name an element of their iterable, by the iterable and the index.
    aliases: HashMap<LocalId, (ExprId, usize)>,
}

impl<'a, 'c> Lowerer<'a, 'c> {
    /// The IR function `def` lowers to, lowering it on first use. An entry checks its witness
    /// and is never shared with calls, which a private function with its own script may have.
    fn lower_function(
        context: &mut Context<'a>,
        def: DefId,
        contract: DefId,
        entry: bool,
    ) -> Result<FuncId> {
        if let Some(&function) = context.functions.get(&(def, contract)).filter(|_| !entry) {
            return Ok(function);
        }
        let program = context.program;
        let (body, map) = &program.bodies[&def];
        let types = &program.body_types[&def];
        let layouts = (body.params.iter())
            .map(|&param| leaf_types(program, &types.locals[&param]))
            .collect::<Result<Vec<_>>>()?;
        let params: Vec<Ty> = layouts.iter().flat_map(Tree::leaves).collect();
        let result = match program.declared_types.contains_key(&def) {
            true => Some(leaf_types(program, &program.def_ty(def))?),
            false => None,
        };
        let results = result.as_ref().map(Tree::leaves).unwrap_or_default();
        if entry && result.is_some() {
            return unsupported("a public function with a result");
        }
        let mut lowerer = Lowerer {
            context,
            program,
            body,
            source_map: map,
            types,
            file: program.defs[def].file,
            contract,
            function: Function::new(&program.defs[def].name, &params, results),
            vars: HashMap::new(),
            origin: None,
            aliases: HashMap::new(),
        };
        let mut leaves = lowerer.function.params().to_vec().into_iter();
        for (&param, layout) in body.params.iter().zip(&layouts) {
            let value = layout.refill(&mut leaves);
            lowerer.vars.insert(Var::Local(param), Some(value));
        }
        let body_region = lowerer.function.body;
        if entry {
            lowerer.pin_witness(body_region);
        }
        let Root::Statements(statements) = &body.root else {
            return unsupported("a function without statements");
        };
        lowerer.block(body_region, statements)?;
        if result.is_some() {
            let Some(Some(value)) = lowerer.vars.get(&Var::Result) else {
                return unsupported("a function that can end without returning");
            };
            lowerer.function.regions[body_region].yields = value.leaves();
        }
        let Lowerer {
            context,
            mut function,
            ..
        } = lowerer;
        function.def = Some(def);
        let id = context.module.functions.alloc(function);
        if !entry {
            context.functions.insert((def, contract), id);
        }
        Ok(id)
    }

    fn derived(&self) -> Option<&'a Derived> {
        self.program.derived(self.contract)
    }

    /// Witness inputs carry any bytes: each fixed-width one must have its width and each `bool`
    /// be 0 or 1, so `require`, `if` and `==` agree on it.
    fn pin_witness(&mut self, region: RegionId) {
        for value in self.function.params().to_vec() {
            match self.function.values[value].ty {
                Ty::Bytes20 | Ty::Bytes32 => {
                    let width = if self.function.values[value].ty == Ty::Bytes20 {
                        20
                    } else {
                        32
                    };
                    let size = self.op(region, Opcode::Size, &[value], Ty::Int);
                    let width = self.int(region, width);
                    self.check(region, Opcode::EqualVerify, &[size, width]);
                }
                Ty::Bool => {
                    let canonical = self.op(region, Opcode::NotEqual0, &[value], Ty::Bool);
                    self.check(region, Opcode::EqualVerify, &[value, canonical]);
                }
                _ => {}
            }
        }
    }

    /// Lowers `statements` up to a `return`. After an `if` with an arm that always returns, the
    /// rest lowers into the other arm; once a path may have returned, under an `if` on none having.
    fn block(&mut self, region: RegionId, statements: &[StmtId]) -> Result<()> {
        let outer = self.origin;
        let lowered = self.statements(region, statements);
        self.origin = outer;
        lowered
    }

    fn statements(&mut self, region: RegionId, statements: &[StmtId]) -> Result<()> {
        for (position, &statement) in statements.iter().enumerate() {
            self.origin = self
                .source_map
                .stmts
                .get(&statement)
                .map(|&span| (self.file, span));
            if self.all_returned(&self.vars) {
                break;
            }
            if self.vars.contains_key(&Var::Returned) {
                let rest = &statements[position..];
                return self.unless_returned(region, |this, arm| this.block(arm, rest));
            }
            let rest = &statements[position + 1..];
            if let Stmt::If {
                condition,
                then,
                otherwise,
            } = &self.body.stmts[statement]
            {
                let otherwise = otherwise.as_deref().unwrap_or_default();
                if !rest.is_empty() && (self.always_returns(then) || self.always_returns(otherwise))
                {
                    let (after_then, after_else) = match self.always_returns(then) {
                        true => (&[][..], rest),
                        false => (rest, &[][..]),
                    };
                    self.locate(*condition);
                    let condition = self.scalar(region, *condition)?;
                    return self.lower_if(
                        region,
                        condition,
                        |this, arm| {
                            this.scoped(arm, then)?;
                            this.block(arm, after_then)
                        },
                        |this, arm| {
                            this.scoped(arm, otherwise)?;
                            this.block(arm, after_else)
                        },
                    );
                }
            }
            self.statement(region, statement)?;
            if matches!(self.body.stmts[statement], Stmt::Return(_)) {
                break;
            }
        }
        Ok(())
    }

    /// Whether every path through `statements` returns.
    fn always_returns(&self, statements: &[StmtId]) -> bool {
        statements
            .iter()
            .any(|&statement| match &self.body.stmts[statement] {
                Stmt::Return(_) => true,
                Stmt::If {
                    then,
                    otherwise: Some(otherwise),
                    ..
                } => self.always_returns(then) && self.always_returns(otherwise),
                _ => false,
            })
    }

    /// Runs `lower` in `region`, or under an `if` on no path having returned when one may have.
    fn unless_returned(
        &mut self,
        region: RegionId,
        lower: impl FnOnce(&mut Self, RegionId) -> Result<()>,
    ) -> Result<()> {
        let Some(Some(Tree::Leaf(returned))) = self.vars.get(&Var::Returned).cloned() else {
            return lower(self, region);
        };
        self.lower_if(
            region,
            returned,
            |_, _| Ok(()),
            |this, arm| {
                this.vars.remove(&Var::Returned);
                lower(this, arm)
            },
        )
    }

    fn statement(&mut self, region: RegionId, statement: StmtId) -> Result<()> {
        match &self.body.stmts[statement] {
            // A lookup verifies that the group exists; its index, which may be 0, is no condition.
            Stmt::Require { condition, .. }
                if matches!(self.body.exprs[*condition], Expr::GroupLookup { .. }) =>
            {
                self.scalar(region, *condition)?;
                self.assert_last(region);
            }
            Stmt::Require { condition, .. } => {
                let condition = self.scalar(region, *condition)?;
                self.check(region, Opcode::Verify, &[condition]);
                self.assert_last(region);
            }
            Stmt::Let { local, value, .. } => {
                let value = self.expr(region, *value)?;
                self.vars.insert(Var::Local(*local), Some(value));
            }
            Stmt::Declare { local, .. } => {
                self.vars.insert(Var::Local(*local), None);
            }
            Stmt::Assign { target, value } => {
                let value = self.expr(region, *value)?;
                self.assign(region, target, value)?;
            }
            Stmt::If {
                condition,
                then,
                otherwise,
            } => {
                self.locate(*condition);
                let condition = self.scalar(region, *condition)?;
                let otherwise = otherwise.as_deref().unwrap_or_default();
                let then = |this: &mut Self, arm| this.scoped(arm, then);
                self.lower_if(region, condition, then, |this, arm| {
                    this.scoped(arm, otherwise)
                })?;
            }
            Stmt::ForCount { count, body } => {
                for _ in 0..self.const_eval_index(*count)? {
                    self.unless_returned(region, |this, region| this.scoped(region, body))?;
                }
            }
            Stmt::ForRange {
                index,
                start,
                end,
                body,
            } => {
                for i in self.const_eval_index(*start)?..self.const_eval_index(*end)? {
                    self.unless_returned(region, |this, region| {
                        let i = this.int(region, i);
                        this.vars.insert(Var::Local(*index), Some(Tree::Leaf(i)));
                        this.scoped(region, body)
                    })?;
                }
            }
            Stmt::ForIn {
                index,
                value,
                iterable,
                body,
            } => {
                self.locate(*iterable);
                let Tree::Elements(elements) = self.expr(region, *iterable)? else {
                    return unsupported("iterating over a value that is not an array");
                };
                // Over a local, `value` names the element in place: each use reads it again and
                // sees the body's writes. The read above checks the indexes at entry.
                let in_place = self.is_local_place(*iterable);
                for (i, element) in elements.into_iter().enumerate() {
                    self.unless_returned(region, |this, region| {
                        if in_place {
                            this.aliases.insert(*value, (*iterable, i));
                        }
                        let i = this.int(region, i);
                        this.vars.insert(Var::Local(*index), Some(Tree::Leaf(i)));
                        this.vars.insert(Var::Local(*value), Some(element));
                        this.scoped(region, body)
                    })?;
                }
                self.aliases.remove(value);
            }
            Stmt::Call(call) => {
                self.expr(region, *call)?;
            }
            Stmt::Return(value) => {
                if let Some(value) = value {
                    let value = self.expr(region, *value)?;
                    self.vars.insert(Var::Result, Some(value));
                }
                let returned = self.boolean(region, true);
                self.vars.insert(Var::Returned, Some(Tree::Leaf(returned)));
            }
        }
        Ok(())
    }

    fn is_local_place(&self, expr: ExprId) -> bool {
        match &self.body.exprs[expr] {
            Expr::Path(place) | Expr::ArrayIndex { array: place, .. } => {
                matches!(place.res, Res::Local(_))
            }
            Expr::IndexAccess { value, .. } | Expr::FieldAccess { value, .. } => {
                self.is_local_place(*value)
            }
            _ => false,
        }
    }

    /// Maps what follows to `expr`, as an `if` maps its branch to its condition.
    fn locate(&mut self, expr: ExprId) {
        if let Some(&span) = self.source_map.exprs.get(&expr) {
            self.origin = Some((self.file, span));
        }
    }

    /// Lowers `statements`, whose own locals end with them.
    fn scoped(&mut self, region: RegionId, statements: &[StmtId]) -> Result<()> {
        let outer: Vec<Var> = self.vars.keys().copied().collect();
        self.block(region, statements)?;
        self.vars
            .retain(|var, _| outer.contains(var) || !matches!(var, Var::Local(_)));
        Ok(())
    }

    /// An `if` whose results are the variables either arm assigns, each arm yielding its values.
    fn lower_if(
        &mut self,
        region: RegionId,
        condition: ValueId,
        then: impl FnOnce(&mut Self, RegionId) -> Result<()>,
        otherwise: impl FnOnce(&mut Self, RegionId) -> Result<()>,
    ) -> Result<()> {
        let before = self.vars.clone();
        let (branch, then_region, else_region) = self.push_if(region, condition, &[]);
        then(self, then_region)?;
        let mut after_then = mem::replace(&mut self.vars, before.clone());
        otherwise(self, else_region)?;
        let mut after_else = mem::replace(&mut self.vars, before.clone());
        let both_returned = self.all_returned(&after_then) && self.all_returned(&after_else);
        if both_returned {
            after_then.remove(&Var::Returned);
            after_else.remove(&Var::Returned);
        }
        // The then arm of an `if` on the returned flag runs only where a path has returned.
        let flagged = after_then.get(&Var::Returned) == Some(&Some(Tree::Leaf(condition)));
        let (then_returned, else_returned) = (
            flagged || self.all_returned(&after_then),
            self.all_returned(&after_else),
        );
        let mut filled: Vec<Var> = after_then
            .keys()
            .chain(after_else.keys())
            .copied()
            .collect();
        filled.sort_by_key(|var| var.sort_key());
        filled.dedup();
        for var in filled {
            if !before.contains_key(&var) && matches!(var, Var::Local(_)) {
                continue;
            }
            let local = matches!(var, Var::Local(_));
            if !local || then_returned {
                self.fill_placeholder(var, then_region, &mut after_then, &after_else);
            }
            if !local || else_returned {
                self.fill_placeholder(var, else_region, &mut after_else, &after_then);
            }
        }

        let mut joined: Vec<Var> = after_then.keys().copied().collect();
        joined.sort_by_key(|var| var.sort_key());
        joined.retain(|var| {
            let (a, b) = (&after_then[var], after_else.get(var).unwrap_or(&None));
            let before = before.get(var).unwrap_or(&None);
            a.is_some() && b.is_some() && (a != before || b != before)
        });
        let mut types = Vec::new();
        for var in &joined {
            let then_leaves = after_then[var].as_ref().expect("assigned").leaves();
            let else_leaves = after_else[var].as_ref().expect("assigned").leaves();
            self.function.regions[then_region]
                .yields
                .extend(&then_leaves);
            self.function.regions[else_region]
                .yields
                .extend(&else_leaves);
            let declared = self.var_types(*var)?;
            if declared.len() != then_leaves.len() {
                return unsupported("a joined value whose type has another number of leaves");
            }
            types.extend(declared);
        }
        for ty in types {
            let def = ir::Def::Result(branch, self.function.insts[branch].results.len());
            let value = self.function.values.alloc(ir::Value { ty, def });
            self.function.insts[branch].results.push(value);
        }
        let mut outputs = self.function.insts[branch].results.clone().into_iter();
        for var in joined {
            let shape = after_then[&var].as_ref().expect("assigned");
            self.vars.insert(var, Some(shape.refill(&mut outputs)));
        }
        if both_returned {
            let returned = self.boolean(region, true);
            self.vars.insert(Var::Returned, Some(Tree::Leaf(returned)));
        }
        Ok(())
    }

    /// Whether `vars` hold that every path has returned, which no `if` then needs to carry.
    fn all_returned(&self, vars: &HashMap<Var, Option<Tree<ValueId>>>) -> bool {
        let Some(Some(Tree::Leaf(value))) = vars.get(&Var::Returned) else {
            return false;
        };
        let ir::Def::Result(inst, _) = self.function.values[*value].def else {
            return false;
        };
        self.function.insts[inst].kind == InstKind::Const(Literal::Int("1".to_string()))
    }

    /// Gives `arm` a value of `var` when only the other arm assigned it: not returned, or a
    /// placeholder no path that returns reads.
    fn fill_placeholder(
        &mut self,
        var: Var,
        arm: RegionId,
        vars: &mut HashMap<Var, Option<Tree<ValueId>>>,
        other: &HashMap<Var, Option<Tree<ValueId>>>,
    ) {
        let (Some(Some(shape)), None | Some(None)) = (other.get(&var), vars.get(&var)) else {
            return;
        };
        let mut leaves = Vec::new();
        for leaf in shape.leaves() {
            let ty = self.function.values[leaf].ty;
            let zero = match ty {
                Ty::Int | Ty::Bool => Literal::Int("0".to_string()),
                _ => Literal::Bytes(Vec::new()),
            };
            leaves.push(self.push_value(arm, InstKind::Const(zero), Vec::new(), ty));
        }
        vars.insert(var, Some(shape.refill(&mut leaves.into_iter())));
    }

    fn assign(&mut self, region: RegionId, target: &Target, value: Tree<ValueId>) -> Result<()> {
        match target {
            Target::Place(place) => {
                let Res::Local(local) = place.res else {
                    return unsupported("assigning to something other than a local");
                };
                let root = self.vars[&Var::Local(local)].clone();
                let updated = match root {
                    Some(root) => replace(&root, &place.segments, value)?,
                    None if place.segments.is_empty() => value,
                    None => return unsupported("assigning into an unassigned local"),
                };
                self.vars.insert(Var::Local(local), Some(updated));
            }
            Target::ArrayIndex { array, index } => {
                let Res::Local(local) = array.res else {
                    return unsupported("assigning to something other than a local");
                };
                let root = self.vars[&Var::Local(local)]
                    .clone()
                    .expect("an assigned array");
                let Tree::Elements(elements) = subtree(&root, &array.segments)? else {
                    return unsupported("indexing a value that is not an array");
                };
                let element = match self.program.place_ty(&self.types.locals, array) {
                    HirTy::Array(element, _) => self.leaf_types(&element)?,
                    _ => return unsupported("indexing a value that is not an array"),
                };
                let updated = self.insert(region, elements, *index, value, &element)?;
                let updated = replace(&root, &array.segments, updated)?;
                self.vars.insert(Var::Local(local), Some(updated));
            }
            Target::Access(access) => self.store(region, *access, value)?,
        }
        Ok(())
    }

    /// Stores `value` at `access`, a chain of fields and indexes, by rebuilding each value along
    /// it. Each index is lowered again for the store; GVN merges the copies.
    fn store(&mut self, region: RegionId, access: ExprId, value: Tree<ValueId>) -> Result<()> {
        let (base, updated) = match &self.body.exprs[access] {
            Expr::Path(place) => return self.assign(region, &Target::Place(place.clone()), value),
            Expr::ArrayIndex { array, index } => {
                let (array, index) = (array.clone(), *index);
                return self.assign(region, &Target::ArrayIndex { array, index }, value);
            }
            Expr::FieldAccess { value: base, field } => {
                let old = self.expr(region, *base)?;
                (
                    *base,
                    replace(&old, &[Segment::Field(field.clone())], value)?,
                )
            }
            Expr::IndexAccess { value: base, index } => {
                let Tree::Elements(elements) = self.expr(region, *base)? else {
                    return unsupported("indexing a value that is not an array");
                };
                let element = match self.types.exprs.get(base) {
                    Some(HirTy::Array(element, _)) => self.leaf_types(element)?,
                    _ => return unsupported("indexing a value that is not an array"),
                };
                (
                    *base,
                    self.insert(region, &elements, *index, value, &element)?,
                )
            }
            _ => return unsupported("assigning to a value that is not stored"),
        };
        self.store(region, base, updated)
    }

    /// `elements`, each of leaf types `element`, with the one at `index` replaced by `value`.
    fn insert(
        &mut self,
        region: RegionId,
        elements: &[Tree<ValueId>],
        index: ExprId,
        value: Tree<ValueId>,
        element: &[Ty],
    ) -> Result<Tree<ValueId>> {
        if let Some(index) = self.known_index(index, elements.len()) {
            let mut elements = elements.to_vec();
            let Some(slot) = elements.get_mut(index) else {
                return unsupported("a constant index past the end");
            };
            *slot = value;
            return Ok(Tree::Elements(elements));
        }
        let index = self.bounded_index(region, index, elements.len(), None)?;
        let columns: Vec<Vec<ValueId>> = elements.iter().map(Tree::leaves).collect();
        let mut updated = vec![Vec::new(); elements.len()];
        for (leaf, &new) in value.leaves().iter().enumerate() {
            let column: Vec<ValueId> = columns.iter().map(|leaves| leaves[leaf]).collect();
            let types = vec![element[leaf]; column.len()];
            let mut args = vec![index, new];
            args.extend(&column);
            let inst = self.push(region, InstKind::Insert, args, &types);
            let results = self.function.insts[inst].results.clone();
            for (element, result) in updated.iter_mut().zip(results) {
                element.push(result);
            }
        }
        let refilled = elements.iter().zip(updated);
        let refilled = refilled.map(|(element, leaves)| element.refill(&mut leaves.into_iter()));
        Ok(Tree::Elements(refilled.collect()))
    }

    fn scalar(&mut self, region: RegionId, expr: ExprId) -> Result<ValueId> {
        match self.expr(region, expr)? {
            Tree::Leaf(value) => Ok(value),
            _ => unsupported("a struct or array where a single value belongs"),
        }
    }

    fn expr(&mut self, region: RegionId, expr: ExprId) -> Result<Tree<ValueId>> {
        Ok(match &self.body.exprs[expr] {
            Expr::Literal(text) => Tree::Leaf(self.literal(region, text, expr)?),
            Expr::Path(place) => self.place(region, place)?,
            Expr::ArrayIndex { array, index } => match self.group_io(region, array)? {
                Some((group, source)) => {
                    self.record(region, group, &source, (expr, *index), None)?
                }
                None => match self.fixed_place(expr) {
                    Some(element) => self.place(region, &element)?,
                    None => {
                        let root = self.place(region, array)?;
                        self.index(region, &root, *index, expr)?
                    }
                },
            },
            Expr::IndexAccess { value, index } => {
                let value = self.expr(region, *value)?;
                self.index(region, &value, *index, expr)?
            }
            Expr::FieldAccess { value, field } if field == "txid" => {
                let Expr::ArrayIndex { array, index } = &self.body.exprs[*value] else {
                    return self.field(region, *value, field);
                };
                let (array, index) = (array.clone(), *index);
                match self.group_io(region, &array)? {
                    Some((group, source)) => {
                        let txid = Some(GroupIoProperty::Txid);
                        self.record(region, group, &source, (*value, index), txid)?
                    }
                    None => self.field(region, *value, field)?,
                }
            }
            Expr::FieldAccess { value, field } => self.field(region, *value, field)?,
            Expr::ArrayLiteral(elements) => Tree::Elements(
                (elements.iter())
                    .map(|&element| self.expr(region, element))
                    .collect::<Result<_>>()?,
            ),
            Expr::StructLiteral { fields, .. } => {
                let ty = self.types.exprs[&expr].clone();
                let layout = leaf_types(self.program, &ty)?;
                let Tree::Fields(order) = layout else {
                    return unsupported("a struct literal of a type that is not a struct");
                };
                let mut lowered = Vec::new();
                for (name, _) in order {
                    let Some((_, value)) = fields.iter().find(|(field, _)| *field == name) else {
                        return unsupported(format!("a struct literal without `{name}`"));
                    };
                    lowered.push((name, self.expr(region, *value)?));
                }
                Tree::Fields(lowered)
            }
            Expr::Unary { op, value } => {
                if let (UnaryOperator::Neg, Expr::Literal(text)) = (op, &self.body.exprs[*value]) {
                    if text.bytes().all(|byte| byte.is_ascii_digit()) {
                        let negative = match text.trim_start_matches('0') {
                            "" => "0".to_string(),
                            _ => format!("-{text}"),
                        };
                        return Ok(Tree::Leaf(self.literal(region, &negative, expr)?));
                    }
                }
                let value = self.scalar(region, *value)?;
                let ty = self.function.values[value].ty;
                Tree::Leaf(self.op(region, op.opcode(), &[value], ty))
            }
            Expr::Call {
                function: Res::Def(def),
                name,
                args,
            } => {
                let mut operands = Vec::new();
                for &arg in args {
                    operands.extend(self.expr(region, arg)?.leaves());
                }
                let view = Derived {
                    contract: self.contract,
                    bindings: HashMap::new(),
                };
                let def = &self.program.dispatch(Some(&view), *def, name);
                let owner = self.program.owner(*def);
                let contract = match self.program.extends(self.contract, owner) {
                    true => self.contract,
                    false => owner,
                };
                let callee = Lowerer::lower_function(self.context, *def, contract, false)?;
                let results = self.context.module.functions[callee].result_types.clone();
                let inst = self.push(region, InstKind::Call(callee), operands, &results);
                let values = self.function.insts[inst].results.clone();
                match self.program.declared_types.contains_key(def) {
                    true => leaf_types(self.program, &self.program.def_ty(*def))?
                        .refill(&mut values.into_iter()),
                    false => Tree::Elements(Vec::new()),
                }
            }
            Expr::BinaryOp { left, op, right } => {
                Tree::Leaf(self.binary(region, expr, *left, *op, *right)?)
            }
            _ => self.native(region, expr)?,
        })
    }

    /// The leaf types the front end gave `ty`.
    fn leaf_types(&self, ty: &HirTy) -> Result<Vec<Ty>> {
        Ok(leaf_types(self.program, ty)?.leaves())
    }

    /// The leaf types the front end gave `expr`.
    fn expr_types(&self, expr: ExprId) -> Result<Vec<Ty>> {
        match self.types.exprs.get(&expr) {
            Some(ty) => self.leaf_types(ty),
            None => unsupported("an expression without a type"),
        }
    }

    /// The leaf types of what `var` holds: a local's declared type, the function's result, or the
    /// flag that it returned.
    fn var_types(&self, var: Var) -> Result<Vec<Ty>> {
        match var {
            Var::Local(local) => match self.types.locals.get(&local) {
                Some(ty) => self.leaf_types(ty),
                None => unsupported("a local without a type"),
            },
            Var::Returned => Ok(vec![Ty::Bool]),
            Var::Result => Ok(self.function.result_types.clone()),
        }
    }

    fn binary(
        &mut self,
        region: RegionId,
        expr: ExprId,
        left: ExprId,
        op: BinaryOperator,
        right: ExprId,
    ) -> Result<ValueId> {
        if op.class() == OperatorClass::Logical {
            let left = self.scalar(region, left)?;
            let (branch, then, otherwise) = self.push_if(region, left, &[Ty::Bool]);
            let (evaluated, constant) = match op {
                BinaryOperator::And => (then, otherwise),
                _ => (otherwise, then),
            };
            let right = self.scalar(evaluated, right)?;
            self.function.regions[evaluated].yields = vec![right];
            let short = self.boolean(constant, op == BinaryOperator::Or);
            self.function.regions[constant].yields = vec![short];
            return Ok(self.function.insts[branch].results[0]);
        }
        let numeric = |ty: &Ty| matches!(ty, Ty::Int | Ty::Bool);
        let leaf_types = (self.expr_types(left)?, self.expr_types(right)?);
        let numeric = (leaf_types.0.iter().zip(&leaf_types.1))
            .map(|(left, right)| numeric(left) && numeric(right))
            .collect::<Vec<_>>();
        let (left, right) = (self.expr(region, left)?, self.expr(region, right)?);
        if let (Tree::Leaf(left), Tree::Leaf(right)) = (&left, &right) {
            let (left, right) = (*left, *right);
            let [ty] = self.expr_types(expr)?[..] else {
                return unsupported("a comparison or arithmetic result that is not one item");
            };
            if op == BinaryOperator::Add && !numeric[0] {
                return Ok(self.op(region, Opcode::Cat, &[left, right], ty));
            }
            let opcodes = op.opcodes(numeric[0]);
            let mut value = self.op(region, opcodes[0], &[left, right], ty);
            for &opcode in &opcodes[1..] {
                value = self.op(region, opcode, &[value], ty);
            }
            return Ok(value);
        }
        if op.class() != OperatorClass::Equality {
            return unsupported("ordering structs or arrays");
        }
        let mut equal = None;
        let leaves = left.leaves().into_iter().zip(right.leaves());
        for ((left, right), &numeric) in leaves.zip(&numeric) {
            let opcode = if numeric {
                Opcode::NumEqual
            } else {
                Opcode::Equal
            };
            let leaf = self.op(region, opcode, &[left, right], Ty::Bool);
            equal = Some(match equal {
                None => leaf,
                Some(all) => self.op(region, Opcode::BoolAnd, &[all, leaf], Ty::Bool),
            });
        }
        let equal = equal.expect("a struct or array has a leaf");
        Ok(match op {
            BinaryOperator::Ne => self.op(region, Opcode::Not, &[equal], Ty::Bool),
            _ => equal,
        })
    }

    fn place(&mut self, region: RegionId, place: &Place) -> Result<Tree<ValueId>> {
        let mut projected = 0;
        let root = match place.res {
            Res::Local(local) if self.aliases.contains_key(&local) => {
                let (iterable, i) = self.aliases[&local];
                let Tree::Elements(mut elements) = self.expr(region, iterable)? else {
                    return unsupported("iterating over a value that is not an array");
                };
                elements.swap_remove(i)
            }
            Res::Local(local) => match &self.vars[&Var::Local(local)] {
                Some(value) => value.clone(),
                None => return self.declared_length(region, place),
            },
            Res::Def(def) => match self.program.defs[def].kind {
                DefKind::Parameter => {
                    let bound = self.derived().and_then(|i| i.bindings.get(&def));
                    if let Some(Binding::Value(literal)) = bound {
                        let (scalars, used) =
                            bound_scalars(self.program, def, literal, &place.segments)?;
                        projected = used;
                        let values = (scalars.leaves().into_iter())
                            .map(|(text, ty)| self.constant(region, text, ty))
                            .collect::<Result<Vec<_>>>()?;
                        scalars.refill(&mut values.into_iter())
                    } else {
                        let def = match bound {
                            Some(Binding::Parameter(own)) => *own,
                            _ => def,
                        };
                        let (leaves, used) =
                            self.constructor_leaves(region, def, &place.segments)?;
                        projected = used;
                        leaves
                    }
                }
                DefKind::Constant => {
                    let ty = scalar_ty(&self.program.def_ty(def))?;
                    let Some(Ok(value)) = self.program.constants.get(&def) else {
                        return unsupported("a constant without a value");
                    };
                    let value = value.clone();
                    Tree::Leaf(self.constant(region, &value, ty)?)
                }
                _ => return unsupported("a name of a declaration that is not a value"),
            },
            Res::Operator(_) => return unsupported("the operator's key or exit delay"),
            Res::Err => return unsupported("an unresolved name"),
        };
        let bare = Place {
            segments: Vec::new(),
            ..place.clone()
        };
        let mut ty = self.program.place_ty(&self.types.locals, &bare);
        for segment in &place.segments[..projected] {
            ty = match segment {
                Segment::Index(_) => ty.element(),
                Segment::Field(field) => self.program.member_ty(&ty, field),
            };
        }
        let mut value = root;
        let mut segments = place.segments[projected..].iter();
        while let Some(segment) = segments.next() {
            (value, ty) = match segment {
                Segment::Index(index) => match value.element(*index) {
                    Some(element) => (element.clone(), ty.element()),
                    None => return unsupported("a constant index past the end"),
                },
                Segment::Field(io) if ty == HirTy::AssetGroup && group_io_source(io).is_some() => {
                    let Some(Segment::Field(length)) = segments.next() else {
                        return unsupported("an asset group's records other than their length");
                    };
                    debug_assert_eq!(length, "length");
                    let Tree::Leaf(group) = value else {
                        unreachable!("an asset group is one value");
                    };
                    (self.record_count(region, group, io), HirTy::Int)
                }
                Segment::Field(field) => self.member(region, value, &ty, field)?,
            };
        }
        Ok(value)
    }

    /// The length of an array in an unassigned local, which its type gives.
    fn declared_length(&mut self, region: RegionId, place: &Place) -> Result<Tree<ValueId>> {
        let bare = Place {
            segments: Vec::new(),
            ..place.clone()
        };
        let mut ty = self.program.place_ty(&self.types.locals, &bare);
        let Some((Segment::Field(last), path)) = place.segments.split_last() else {
            return unsupported("reading an unassigned local");
        };
        for segment in path {
            ty = match segment {
                Segment::Index(_) => ty.element(),
                Segment::Field(field) => self.program.member_ty(&ty, field),
            };
        }
        match ty {
            HirTy::Array(_, length) if last == "length" => Ok(Tree::Leaf(self.int(region, length))),
            _ => unsupported("reading an unassigned local"),
        }
    }

    fn field(&mut self, region: RegionId, value: ExprId, field: &str) -> Result<Tree<ValueId>> {
        if let Expr::FieldAccess {
            value: group,
            field: io,
        } = &self.body.exprs[value]
        {
            let is_group = self.types.exprs[group] == HirTy::AssetGroup;
            if field == "length" && is_group && group_io_source(io).is_some() {
                let io = io.clone();
                let group = self.scalar(region, *group)?;
                return Ok(self.record_count(region, group, &io));
            }
        }
        if let Some(mut place) = self.fixed_place(value) {
            let def = match place.res {
                Res::Def(def) => Some(def),
                _ => None,
            };
            if def.is_some_and(|def| self.program.defs[def].kind == DefKind::Parameter) {
                place.segments.push(Segment::Field(field.to_string()));
                return self.place(region, &place);
            }
        }
        let ty = self.types.exprs[&value].clone();
        let value = self.expr(region, value)?;
        Ok(self.member(region, value, &ty, field)?.0)
    }

    /// `expr` as one place when it is a path through constant indexes and fields, which a
    /// constructor parameter lowers to the leaves it reaches.
    fn fixed_place(&self, expr: ExprId) -> Option<Place> {
        match &self.body.exprs[expr] {
            Expr::Path(place) => Some(place.clone()),
            Expr::FieldAccess { value, field } => {
                let mut place = self.fixed_place(*value)?;
                place.segments.push(Segment::Field(field.clone()));
                Some(place)
            }
            Expr::ArrayIndex { array, index } => {
                let at = self.fixed_index(array, *index)?;
                let mut element = array.clone();
                element.segments.push(Segment::Index(at));
                Some(element)
            }
            _ => None,
        }
    }

    /// How many records of `io`, `inputs` or `outputs`, `group` has.
    fn record_count(&mut self, region: RegionId, group: ValueId, io: &str) -> Tree<ValueId> {
        let outputs = group_io_source(io) == Some(GroupIOSource::Outputs);
        let source = self.int(region, usize::from(outputs));
        let opcode = Opcode::InspectAssetGroupNum;
        Tree::Leaf(self.op(region, opcode, &[group, source], Ty::Int))
    }

    /// The group and source when `array` names a group's input or output records.
    fn group_io(
        &mut self,
        region: RegionId,
        array: &Place,
    ) -> Result<Option<(ValueId, GroupIOSource)>> {
        let Some((Segment::Field(io), path)) = array.segments.split_last() else {
            return Ok(None);
        };
        let group = Place {
            segments: path.to_vec(),
            ..array.clone()
        };
        let source = group_io_source(io);
        let is_group = self.program.place_ty(&self.types.locals, &group) == HirTy::AssetGroup;
        let (Some(source), true) = (source, is_group) else {
            return Ok(None);
        };
        let Tree::Leaf(group) = self.place(region, &group)? else {
            unreachable!("an asset group is one value");
        };
        Ok(Some((group, source)))
    }

    fn record(
        &mut self,
        region: RegionId,
        group: ValueId,
        source: &GroupIOSource,
        (record, index): (ExprId, ExprId),
        property: Option<GroupIoProperty>,
    ) -> Result<Tree<ValueId>> {
        let index = self.scalar(region, index)?;
        let whole = leaf_types(self.program, &self.types.exprs[&record])?;
        self.group_record(region, vec![group, index], source, property, whole)
    }

    /// Member `field` of `value`, of type `ty`, with its type.
    fn member(
        &mut self,
        region: RegionId,
        value: Tree<ValueId>,
        ty: &HirTy,
        field: &str,
    ) -> Result<(Tree<ValueId>, HirTy)> {
        let member_ty = self.program.member_ty(ty, field);
        let member = match (&value, ty) {
            (Tree::Leaf(group), HirTy::AssetGroup) => {
                let Some(property) = GroupProperty::from_name(field) else {
                    return unsupported(format!("the asset group property `{field}`"));
                };
                let layout = leaf_types(self.program, &member_ty)?;
                self.group_property(region, *group, property, layout)?
            }
            (Tree::Elements(elements), _) if field == "length" => {
                Tree::Leaf(self.int(region, elements.len()))
            }
            (Tree::Leaf(bytes), _) if field == "length" => {
                Tree::Leaf(self.op(region, Opcode::Size, &[*bytes], Ty::Int))
            }
            _ => match value.field(field) {
                Some(member) => member.clone(),
                None => return unsupported(format!("the field `{field}`")),
            },
        };
        Ok((member, member_ty))
    }

    /// The leaves of a constructor parameter, each named as the deployed contract fills it in,
    /// under the constant indexes and fields `segments` start with, and how many of those it
    /// follows. Only the leaves read are made, so `n` reads of `n` leaves add `n` values.
    fn constructor_leaves(
        &mut self,
        region: RegionId,
        def: DefId,
        segments: &[Segment],
    ) -> Result<(Tree<ValueId>, usize)> {
        let layout = leaf_types(self.program, &self.program.def_ty(def))?;
        let names = leaf_names(&self.program.defs[def].name, &layout);
        let types = layout.leaves();
        let positions = layout.refill(&mut (0..));
        let mut selected = &positions;
        let mut used = 0;
        for segment in segments {
            let next = match segment {
                Segment::Index(index) => selected.element(*index),
                Segment::Field(field) => selected.field(field),
            };
            let Some(next) = next else {
                break;
            };
            (selected, used) = (next, used + 1);
        }
        let mut values = Vec::new();
        for leaf in selected.leaves() {
            let kind = InstKind::Constructor(names[leaf].clone());
            values.push(self.push_value(region, kind, Vec::new(), types[leaf]));
        }
        Ok((selected.refill(&mut values.into_iter()), used))
    }

    fn index(
        &mut self,
        region: RegionId,
        value: &Tree<ValueId>,
        index: ExprId,
        access: ExprId,
    ) -> Result<Tree<ValueId>> {
        let Tree::Elements(elements) = value else {
            return unsupported("indexing a value that is not an array");
        };
        if let Some(index) = self.known_index(index, elements.len()) {
            return match elements.get(index) {
                Some(element) => Ok(element.clone()),
                None => unsupported("a constant index past the end"),
            };
        }
        let array = self.types.exprs.get(&access).map(|element| {
            let ty = HirTy::Array(Box::new(element.clone()), elements.len());
            self.program.ark_type(self.file, &ty).as_str()
        });
        let index = self.bounded_index(region, index, elements.len(), array)?;
        let leaves: Vec<ValueId> = elements.iter().flat_map(Tree::leaves).collect();
        let width = elements[0].leaves().len();
        let types = match self.types.exprs.get(&access) {
            Some(element) => self.leaf_types(element)?,
            None => return unsupported("an element read without a type"),
        };
        if types.len() != width {
            return unsupported("an element whose type has another number of leaves");
        }
        let param = |leaf: &ValueId| match self.function.values[*leaf].def {
            ir::Def::Param(_, at) => Some(at),
            ir::Def::Result(..) => None,
        };
        let at: Option<Vec<usize>> = leaves.iter().map(param).collect();
        let pushed = leaves
            .iter()
            .all(|&leaf| match self.function.values[leaf].def {
                ir::Def::Result(def, _) => matches!(
                    self.function.insts[def].kind,
                    InstKind::Const(_) | InstKind::Constructor(_)
                ),
                ir::Def::Param(..) => false,
            });
        let in_order =
            pushed || at.is_some_and(|at| at.windows(2).all(|pair| pair[1] == pair[0] + 1));
        // Rows are read in place only where they lie in order, as parameters do; elsewhere each
        // column is gathered or read on its own.
        let step = if in_order { width } else { 1 };
        let mut selected = Vec::new();
        for column in (0..width).step_by(step) {
            let mut args = vec![index];
            for row in leaves.chunks(width) {
                args.extend(&row[column..column + step]);
            }
            let select = self.push(
                region,
                InstKind::Select,
                args,
                &types[column..column + step],
            );
            selected.extend(self.function.insts[select].results.clone());
        }
        Ok(elements[0].refill(&mut selected.into_iter()))
    }

    /// `index`, checked to be in `0..len`.
    fn bounded_index(
        &mut self,
        region: RegionId,
        index: ExprId,
        len: usize,
        array: Option<String>,
    ) -> Result<ValueId> {
        let at = (
            self.file,
            self.source_map
                .exprs
                .get(&index)
                .copied()
                .unwrap_or_default(),
        );
        let value = self.scalar(region, index)?;
        let (zero, end) = (self.int(region, 0), self.int(region, len));
        let within = self.op(region, Opcode::Within, &[value, zero, end], Ty::Bool);
        self.tag_check(within, ir::Check::Index { len, array, at });
        self.check(region, Opcode::Verify, &[within]);
        Ok(value)
    }

    /// Marks the `WITHIN` that defines `within` as `check`.
    pub(super) fn tag_check(&mut self, within: ValueId, check: ir::Check) {
        if let ir::Def::Result(inst, _) = self.function.values[within].def {
            self.function.insts[inst].check = Some(check);
        }
    }

    /// The index `expr` names before any instruction is lowered: a number literal, or a local
    /// that holds a constant below `len`, as an unrolled loop's counter does. Indexing by value
    /// instead costs instructions in the array's length at every access.
    fn known_index(&self, expr: ExprId, len: usize) -> Option<usize> {
        if let Some(index) = self.literal_index(expr) {
            return Some(index);
        }
        let index = usize::try_from(self.known_int(expr)?).ok();
        index.filter(|&index| index < len)
    }

    /// `expr`'s value when lowering already knows it: a literal, a named constant, a local holding
    /// a constant such as an unrolled loop's counter, or a sum, difference or product of them.
    fn known_int(&self, expr: ExprId) -> Option<i128> {
        match &self.body.exprs[expr] {
            Expr::Literal(text) => text.parse().ok(),
            Expr::Path(place) if place.segments.is_empty() => match place.res {
                // A loop value names its element in place, which the body may have rewritten.
                Res::Local(local) if self.aliases.contains_key(&local) => None,
                Res::Local(local) => {
                    let Some(Some(Tree::Leaf(value))) = self.vars.get(&Var::Local(local)) else {
                        return None;
                    };
                    let ir::Def::Result(inst, _) = self.function.values[*value].def else {
                        return None;
                    };
                    match &self.function.insts[inst].kind {
                        InstKind::Const(Literal::Int(text)) => text.parse().ok(),
                        _ => None,
                    }
                }
                Res::Def(def) if self.program.defs[def].kind == DefKind::Constant => {
                    match self.program.constants.get(&def) {
                        Some(Ok(value)) => value.parse().ok(),
                        _ => None,
                    }
                }
                _ => None,
            },
            Expr::BinaryOp { left, op, right } => {
                let (left, right) = (self.known_int(*left)?, self.known_int(*right)?);
                match op {
                    BinaryOperator::Add => left.checked_add(right),
                    BinaryOperator::Sub => left.checked_sub(right),
                    BinaryOperator::Mul => left.checked_mul(right),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The element `index` names in `array` when lowering knows it: a literal, or an unrolled
    /// counter within bounds.
    fn fixed_index(&self, array: &Place, index: ExprId) -> Option<usize> {
        if let Some(at) = self.literal_index(index) {
            return Some(at);
        }
        match self.program.place_ty(&self.types.locals, array) {
            HirTy::Array(_, len) => self.known_index(index, len),
            _ => None,
        }
    }

    /// Whether `expr` is a number literal, and which.
    fn literal_index(&self, expr: ExprId) -> Option<usize> {
        match &self.body.exprs[expr] {
            Expr::Literal(text) => text.parse().ok(),
            _ => None,
        }
    }

    fn const_eval_index(&self, expr: ExprId) -> Result<usize> {
        let value = constants::evaluate_in(self.program, self.derived(), &self.body.exprs, expr);
        match value.ok().and_then(|value| value.parse().ok()) {
            Some(index) => Ok(index),
            None => unsupported("a bound or index that is not constant"),
        }
    }

    fn literal(&mut self, region: RegionId, text: &str, expr: ExprId) -> Result<ValueId> {
        let ty = scalar_ty(&self.types.exprs[&expr])?;
        self.constant(region, text, ty)
    }

    fn constant(&mut self, region: RegionId, text: &str, ty: Ty) -> Result<ValueId> {
        let literal = match text {
            "true" => Literal::Int("1".to_string()),
            "false" => Literal::Int("0".to_string()),
            _ => match text.strip_prefix("0x") {
                Some(hex) => match decode_hex(hex) {
                    Some(bytes) => Literal::Bytes(bytes),
                    None => return unsupported(format!("the literal `{text}`")),
                },
                None => Literal::Int(text.to_string()),
            },
        };
        Ok(self.push_value(region, InstKind::Const(literal), Vec::new(), ty))
    }

    fn boolean(&mut self, region: RegionId, value: bool) -> ValueId {
        let literal = InstKind::Const(Literal::Int(u8::from(value).to_string()));
        self.push_value(region, literal, Vec::new(), Ty::Bool)
    }

    fn int(&mut self, region: RegionId, number: usize) -> ValueId {
        let literal = InstKind::Const(Literal::Int(number.to_string()));
        self.push_value(region, literal, Vec::new(), Ty::Int)
    }

    fn push(
        &mut self,
        region: RegionId,
        kind: InstKind,
        args: Vec<ValueId>,
        results: &[Ty],
    ) -> InstId {
        let inst = self.function.push(region, kind, args, results);
        self.function.insts[inst].origin = self.origin;
        inst
    }

    fn push_value(
        &mut self,
        region: RegionId,
        kind: InstKind,
        args: Vec<ValueId>,
        ty: Ty,
    ) -> ValueId {
        let inst = self.push(region, kind, args, &[ty]);
        self.function.insts[inst].results[0]
    }

    fn push_if(
        &mut self,
        region: RegionId,
        condition: ValueId,
        results: &[Ty],
    ) -> (InstId, RegionId, RegionId) {
        let (inst, then, otherwise) = self.function.push_if(region, condition, results);
        self.function.insts[inst].origin = self.origin;
        (inst, then, otherwise)
    }

    fn op(&mut self, region: RegionId, opcode: Opcode, args: &[ValueId], ty: Ty) -> ValueId {
        self.push_value(region, InstKind::Op(opcode), args.to_vec(), ty)
    }

    fn check(&mut self, region: RegionId, opcode: Opcode, args: &[ValueId]) {
        self.push(region, InstKind::Op(opcode), args.to_vec(), &[]);
    }

    /// In a test, marks the `OP_VERIFY` a `require` just added to `region` as its own check.
    fn assert_last(&mut self, region: RegionId) {
        let last = self.function.regions[region].insts.last();
        if let Some(&inst) = last.filter(|_| self.context.test) {
            self.function.insts[inst].asserts = self.origin;
        }
    }
}

fn subtree<'t, T>(tree: &'t Tree<T>, segments: &[Segment]) -> Result<&'t Tree<T>>
where
    T: Clone,
{
    let mut tree = tree;
    for segment in segments {
        let next = match segment {
            Segment::Field(field) => tree.field(field),
            Segment::Index(index) => tree.element(*index),
        };
        tree = match next {
            Some(next) => next,
            None => return unsupported("a field or constant index the value lacks"),
        };
    }
    Ok(tree)
}

/// The scalars of `literal`, which the instance binds the parameter `def` to, each with its type,
/// under the constant indexes and fields `segments` start with, and how many of those it follows.
fn bound_scalars<'l>(
    program: &Program,
    def: DefId,
    literal: &'l program::Literal,
    segments: &[Segment],
) -> Result<(Tree<(&'l str, Ty)>, usize)> {
    let (literal, used) = literal.follow(segments);
    let layout = leaf_types(program, &program.def_ty(def))?;
    let layout = subtree(&layout, &segments[..used])?;
    Ok((laid_out(literal, layout)?, used))
}

/// `literal`'s scalars laid out as `layout`, each with its type there. Checking the `is` clause
/// rejects a literal of another shape than its parameter's type, so lowering never fails here.
fn laid_out<'l>(literal: &'l program::Literal, layout: &Tree<Ty>) -> Result<Tree<(&'l str, Ty)>> {
    let part = |segment: Segment, layout| match literal.part(&segment) {
        Some(part) => laid_out(part, layout),
        None => unsupported("a literal that is not of its parameter's type"),
    };
    Ok(match layout {
        Tree::Leaf(ty) => match literal.scalar() {
            Some(text) => Tree::Leaf((text, *ty)),
            None => return unsupported("a literal that is not of its parameter's type"),
        },
        Tree::Elements(elements) => Tree::Elements(
            (elements.iter().enumerate())
                .map(|(index, element)| part(Segment::Index(index), element))
                .collect::<Result<_>>()?,
        ),
        Tree::Fields(fields) => Tree::Fields(
            (fields.iter())
                .map(|(name, field)| Ok((name.clone(), part(Segment::Field(name.clone()), field)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

/// `tree` with the part at `segments` replaced by `value`.
fn replace<T: Clone>(tree: &Tree<T>, segments: &[Segment], value: Tree<T>) -> Result<Tree<T>> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(value);
    };
    let mut tree = tree.clone();
    let child = match (&mut tree, first) {
        (Tree::Fields(fields), Segment::Field(name)) => fields
            .iter_mut()
            .find(|(field, _)| field == name)
            .map(|(_, f)| f),
        (Tree::Elements(elements), Segment::Index(index)) => elements.get_mut(*index),
        _ => None,
    };
    let Some(child) = child else {
        return unsupported("a field or constant index the value lacks");
    };
    *child = replace(child, rest, value)?;
    Ok(tree)
}

/// The leaves of a value of type `ty`.
pub(super) fn leaf_types(program: &Program, ty: &HirTy) -> Result<Tree<Ty>> {
    Ok(match ty {
        HirTy::Array(element, len) => {
            let element = leaf_types(program, element)?;
            Tree::Elements(vec![element; *len])
        }
        HirTy::Struct(def) => Tree::Fields(
            (program.children(*def, DefKind::Field))
                .map(|field| {
                    let name = program.defs[field].name.clone();
                    leaf_types(program, &program.def_ty(field)).map(|layout| (name, layout))
                })
                .collect::<Result<_>>()?,
        ),
        HirTy::Builtin(name) => match builtin_struct_fields(name) {
            Some(fields) => Tree::Fields(
                (fields.iter())
                    .map(|(name, ty)| {
                        leaf_types(program, &HirTy::parse(ty)).map(|l| (name.to_string(), l))
                    })
                    .collect::<Result<_>>()?,
            ),
            None => return unsupported(format!("the type `{name}`")),
        },
        ty => Tree::Leaf(scalar_ty(ty)?),
    })
}

fn scalar_ty(ty: &HirTy) -> Result<Ty> {
    Ok(match ty {
        HirTy::Int | HirTy::AssetGroup => Ty::Int,
        HirTy::Bool => Ty::Bool,
        HirTy::Bytes => Ty::Bytes,
        HirTy::Bytes20 => Ty::Bytes20,
        HirTy::Bytes32 => Ty::Bytes32,
        HirTy::Pubkey => Ty::Pubkey,
        HirTy::Signature => Ty::Signature,
        ty => return unsupported(format!("a value of type {ty:?}")),
    })
}

/// Each leaf's name under `root`, as the artifact spells constructor inputs: `ps.0.x`.
fn leaf_names(root: &str, layout: &Tree<Ty>) -> Vec<String> {
    match layout {
        Tree::Leaf(_) => vec![root.to_string()],
        Tree::Fields(fields) => (fields.iter())
            .flat_map(|(name, field)| leaf_names(&format!("{root}.{name}"), field))
            .collect(),
        Tree::Elements(elements) => (elements.iter().enumerate())
            .flat_map(|(index, element)| leaf_names(&format!("{root}.{index}"), element))
            .collect(),
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect()
}
