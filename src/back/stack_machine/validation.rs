//! Translation validation: runs the IR and the scheduled script over symbolic terms and checks
//! that each path applies the same operations and leaves the same result.
//! Pnueli, Siegel and Singerman, TACAS 1998: https://doi.org/10.1007/BFb0054170
//! Necula, PLDI 2000: https://doi.org/10.1145/349299.349314

use std::collections::{BTreeSet, HashMap, HashSet};
use std::result;

use super::{Item, Push};
use crate::back::stack_machine::assembly;
use crate::language::properties::GroupIoProperty;
use crate::middle::ir::{Function, InstKind, RegionId, ValueId};
use crate::support::arena::{Arena, Idx};
use crate::vm::eval::{as_bool, canonical, eval};
use crate::vm::Literal;
use crate::vm::Opcode;

/// `OP_PICK`, `OP_ROLL` and `OP_PUT` read their depth as a 4-byte script number.
const MAX_DEPTH: usize = 1 << 31;

pub(crate) type TermId = Idx<Term>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Term {
    /// The function's parameter at this index.
    Param(usize),
    Push(Push),
    /// One application of an opcode, whose results are its `Result`s.
    Apply(Opcode, Vec<TermId>),
    Result(TermId, usize),
    /// The value of an `if` on the condition: the first arm's term, or the second's.
    Phi(TermId, TermId, TermId),
    /// The choice at the index, which a check on the path keeps in range.
    Select(TermId, Vec<TermId>),
}

/// Terms built once each, so equal terms have equal ids.
#[derive(Default)]
pub(crate) struct Terms {
    terms: Arena<Term>,
    ids: HashMap<Term, TermId>,
    /// The terms certain to be a minimal 0 or 1, decided once as each is built.
    booleans: HashSet<TermId>,
    /// Each term rebuilt on a path, kept for the next term rebuilt there.
    on_paths: HashMap<Path, HashMap<TermId, TermId>>,
}

impl Terms {
    fn intern(&mut self, term: Term) -> TermId {
        let term = match term {
            Term::Push(Push::Literal(literal)) => Term::Push(Push::Literal(canonical(&literal))),
            term => term,
        };
        if let Some(&id) = self.ids.get(&term) {
            return id;
        }
        let id = self.terms.alloc(term.clone());
        self.ids.insert(term, id);
        if self.builds_boolean(id) {
            self.booleans.insert(id);
        }
        id
    }

    #[cfg(test)]
    pub(crate) fn term(&self, id: TermId) -> &Term {
        &self.terms[id]
    }

    fn one(&mut self) -> TermId {
        self.intern(Term::Push(Push::Literal(Literal::Int("1".to_string()))))
    }

    /// One application of `opcode`, with commutative operands in one order and `>` as `<`.
    fn apply(&mut self, opcode: Opcode, mut args: Vec<TermId>) -> TermId {
        if matches!(opcode, Opcode::GreaterThan | Opcode::GreaterThanOrEqual) {
            let mirror = opcode.swapped().expect("a comparison has a mirror");
            args.reverse();
            return self.apply(mirror, args);
        }
        let stepped = match opcode {
            Opcode::Add1 => Some(Opcode::Add),
            Opcode::Sub1 => Some(Opcode::Sub),
            _ => None,
        };
        if let Some(stepped) = stepped {
            let one = self.intern(Term::Push(Push::Literal(Literal::Int("1".into()))));
            return self.apply(stepped, vec![args[0], one]);
        }
        if opcode.is_commutative() {
            args.sort_by_key(|term| term.index());
        }
        self.intern(Term::Apply(opcode, args))
    }

    /// Records one application of `opcode` on `path`, a fused check as its comparison then
    /// `OP_VERIFY` and `OP_0NOTEQUAL` as two `OP_NOT`s, and returns the application whose `Out`s
    /// are its results.
    fn record(
        &mut self,
        opcode: Opcode,
        args: Vec<TermId>,
        path: &Path,
        applied: &mut Vec<(Path, TermId)>,
    ) -> TermId {
        if opcode == Opcode::NotEqual0 {
            let not = self.record(Opcode::Not, args, path, applied);
            let not = self.out(not, 0);
            return self.record(Opcode::Not, vec![not], path, applied);
        }
        let Some(unfused) = opcode.without_verify() else {
            let application = self.apply(opcode, args);
            if opcode != Opcode::Equal && !self.cannot_fail(application) {
                applied.push((path.clone(), application));
            }
            return application;
        };
        let compared = self.record(unfused, args, path, applied);
        let result = self.out(compared, 0);
        self.record(Opcode::Verify, vec![result], path, applied)
    }

    /// Shared subterms print once per use, so a term prints in space exponential in its size;
    /// the print stops at a fixed length instead.
    fn show(&self, term: TermId) -> String {
        let mut out = String::new();
        self.write(term, &mut out, 300);
        out
    }

    fn write(&self, term: TermId, out: &mut String, end: usize) {
        if out.len() >= end {
            out.push('…');
            return;
        }
        let list = |terms: &[TermId], out: &mut String| {
            for (i, &t) in terms.iter().enumerate() {
                if out.len() >= end {
                    out.push('…');
                    break;
                }
                if i > 0 {
                    out.push_str(", ");
                }
                self.write(t, out, end);
            }
        };
        match &self.terms[term] {
            Term::Param(index) => out.push_str(&format!("in{index}")),
            Term::Push(push) => out.push_str(&assembly::print(&[super::Item::Push(push.clone())])),
            Term::Apply(opcode, args) => {
                out.push_str(&format!("{}(", opcode.name()));
                list(args, out);
                out.push(')');
            }
            Term::Result(applied, 0) => self.write(*applied, out, end),
            Term::Result(applied, index) => {
                self.write(*applied, out, end);
                out.push_str(&format!(".{index}"));
            }
            Term::Phi(c, a, b) => {
                out.push('(');
                self.write(*c, out, end);
                out.push_str(" ? ");
                self.write(*a, out, end);
                out.push_str(" : ");
                self.write(*b, out, end);
                out.push(')');
            }
            Term::Select(index, choices) => {
                out.push('[');
                list(choices, out);
                out.push_str("][");
                self.write(*index, out, end);
                out.push(']');
            }
        }
    }

    /// Result `index` of `application`, as a literal when its operands are literals, and a flag
    /// compared with 1 or negated twice as the flag.
    fn out(&mut self, application: TermId, index: usize) -> TermId {
        if let (0, Some(literal)) = (index, self.evaluate(application)) {
            return self.intern(Term::Push(Push::Literal(literal)));
        }
        if let (0, Term::Apply(Opcode::Not, args)) = (index, &self.terms[application]) {
            if let Some(flag) = self.negated(args[0]) {
                return flag;
            }
        }
        if let (0, Term::Apply(Opcode::Equal, args)) = (index, &self.terms[application]) {
            let one = |term| self.literal(term).and_then(|literal| as_bool(&literal)) == Some(true);
            match args[..] {
                [same, other] if same == other => return self.one(),
                [flag, other] | [other, flag] if self.packet_found(flag) && one(other) => {
                    return flag
                }
                _ => {}
            }
        }
        self.intern(Term::Result(application, index))
    }

    fn evaluate(&self, application: TermId) -> Option<Literal> {
        let Term::Apply(opcode, args) = &self.terms[application] else {
            return None;
        };
        let literals = args.iter().map(|&arg| self.literal(arg));
        eval(*opcode, &literals.collect::<Option<Vec<_>>>()?)
    }

    pub(crate) fn literal(&self, term: TermId) -> Option<Literal> {
        match &self.terms[term] {
            Term::Push(Push::Literal(literal)) => Some(literal.clone()),
            _ => None,
        }
    }

    /// Whether `application` is certain to succeed: an opcode on literals, or a check of 1.
    fn cannot_fail(&self, application: TermId) -> bool {
        match &self.terms[application] {
            Term::Apply(Opcode::Verify, args) => {
                self.literal(args[0]).and_then(|literal| as_bool(&literal)) == Some(true)
            }
            Term::Apply(Opcode::Not, args) => self.boolean(args[0]),
            _ => self.evaluate(application).is_some(),
        }
    }

    /// `applied` with each check of a conjunction as a check of each operand, and without
    /// conjunctions of 0-or-1 results, which cannot fail. Any other conjunction stays: it fails
    /// unless both operands are numbers, and on numbers the two checks agree.
    fn normalize_checks(&mut self, applied: &[(Path, TermId)]) -> Vec<(Path, TermId)> {
        let mut split = Vec::new();
        let mut work: Vec<_> = applied.to_vec();
        while let Some((path, term)) = work.pop() {
            let path: Path = (path.iter())
                .map(|&(c, arm)| self.negated(c).map_or((c, arm), |c| (c, !arm)))
                .collect();
            match self.terms[term].clone() {
                Term::Apply(Opcode::BoolAnd, args) if self.booleans(&args) => {}
                Term::Apply(Opcode::Verify, _) if self.cannot_fail(term) => {}
                Term::Apply(Opcode::Verify, args) => match self.terms[args[0]].clone() {
                    Term::Result(and, 0) => match self.terms[and].clone() {
                        Term::Apply(Opcode::BoolAnd, operands) => {
                            for operand in operands {
                                work.push((
                                    path.clone(),
                                    self.apply(Opcode::Verify, vec![operand]),
                                ));
                            }
                        }
                        _ => split.push((path, term)),
                    },
                    _ => split.push((path, term)),
                },
                _ => split.push((path, term)),
            }
        }
        split
    }

    /// `applied` without sums on an index that a check on their path bounds, before or after
    /// them: once the check passes they cannot fail, and when it fails the spend does anyway.
    fn without_bounded_sums(&mut self, applied: &[(Path, TermId)]) -> Vec<(Path, TermId)> {
        let mut checks = Vec::new();
        for (path, term) in applied {
            if let Term::Apply(Opcode::Verify, args) = &self.terms[*term] {
                if let Some((index, length)) = self.within(args[0]) {
                    checks.push((path.clone(), index, length));
                }
            }
        }
        let mut kept = Vec::new();
        for (path, term) in applied {
            if let Term::Apply(opcode, args) = self.terms[*term].clone() {
                let on_path = checks.iter().filter(|(check, ..)| path.starts_with(check));
                let bounded = on_path.map(|&(_, index, length)| (index, length)).collect();
                if self.bounded_sum(opcode, &args, &bounded) {
                    continue;
                }
            }
            kept.push((path.clone(), *term));
        }
        kept
    }

    /// `applied` with each choice an index cannot reach, by a check on its path, cut: once the
    /// check passes those choices are never taken, and when it fails the spend does anyway.
    fn with_bounded_selects(&mut self, applied: &[(Path, TermId)]) -> Vec<(Path, TermId)> {
        let mut checks = Vec::new();
        for (path, term) in applied {
            if let Term::Apply(Opcode::Verify, args) = &self.terms[*term] {
                if let Some((index, length)) = self.within(args[0]) {
                    checks.push((path.clone(), index, length));
                }
            }
        }
        let cut = |(path, term): &(Path, TermId)| {
            let mut bounded = HashMap::new();
            for (_, index, length) in checks.iter().filter(|(check, ..)| path.starts_with(check)) {
                let tightest = bounded
                    .get(index)
                    .map_or(*length, |&old: &usize| old.min(*length));
                bounded.insert(*index, tightest);
            }
            (path.clone(), self.cut_selects(*term, &bounded))
        };
        applied.iter().map(cut).collect()
    }

    /// `term` rebuilt bottom up with each select's choices past its index's bound cut; a loop
    /// rather than recursion, since terms nest as deep as the script is long.
    fn cut_selects(&mut self, term: TermId, bounded: &HashMap<TermId, usize>) -> TermId {
        self.rebuilt(&[term], bounded, &[])[0]
    }

    /// `terms` on `path`, each `if` that decides taking its arm.
    fn on_path(&mut self, terms: &[TermId], path: &[(TermId, bool)]) -> Vec<TermId> {
        let known = self.on_paths.remove(path).unwrap_or_default();
        let (rebuilt, known) = self.rebuilt_from(known, terms, &HashMap::new(), path);
        self.on_paths.insert(path.to_vec(), known);
        rebuilt
    }

    fn rebuilt(
        &mut self,
        terms: &[TermId],
        bounded: &HashMap<TermId, usize>,
        path: &[(TermId, bool)],
    ) -> Vec<TermId> {
        self.rebuilt_from(HashMap::new(), terms, bounded, path).0
    }

    /// `rebuilt`, starting from the terms `cut` already holds rebuilt.
    fn rebuilt_from(
        &mut self,
        mut cut: HashMap<TermId, TermId>,
        terms: &[TermId],
        bounded: &HashMap<TermId, usize>,
        path: &[(TermId, bool)],
    ) -> (Vec<TermId>, HashMap<TermId, TermId>) {
        if bounded.is_empty() && path.is_empty() {
            return (terms.to_vec(), cut);
        }
        let decided = |terms: &Terms, condition: TermId| {
            path.iter().find_map(|&(c, arm)| match terms.negated(c) {
                _ if c == condition => Some(arm),
                Some(negated) if negated == condition => Some(!arm),
                _ => None,
            })
        };
        let flags = [
            self.intern(Term::Push(Push::Literal(Literal::Int("0".into())))),
            self.one(),
        ];
        for &(condition, arm) in path.iter().filter(|&&(c, _)| self.boolean(c)) {
            cut.insert(condition, flags[usize::from(arm)]);
        }
        let mut work = terms.to_vec();
        while let Some(&next) = work.last() {
            if cut.contains_key(&next) {
                work.pop();
                continue;
            }
            let inner = match &self.terms[next] {
                Term::Param(_) | Term::Push(_) => vec![],
                Term::Apply(_, args) => args.clone(),
                Term::Result(applied, _) => vec![*applied],
                Term::Phi(condition, then, otherwise) => match decided(self, *condition) {
                    Some(arm) => vec![[*otherwise, *then][usize::from(arm)]],
                    None => vec![*condition, *then, *otherwise],
                },
                Term::Select(index, choices) => [&[*index][..], choices].concat(),
            };
            let pending: Vec<_> = inner.into_iter().filter(|t| !cut.contains_key(t)).collect();
            if !pending.is_empty() {
                work.extend(pending);
                continue;
            }
            work.pop();
            let rebuilt = match self.terms[next].clone() {
                Term::Param(_) | Term::Push(_) => next,
                Term::Apply(opcode, args) => {
                    let args = args.iter().map(|arg| cut[arg]).collect();
                    self.apply(opcode, args)
                }
                Term::Result(applied, index) => self.out(cut[&applied], index),
                Term::Phi(condition, then, otherwise) => match decided(self, condition) {
                    Some(arm) => cut[&[otherwise, then][usize::from(arm)]],
                    None => self.phi(cut[&condition], cut[&then], cut[&otherwise]),
                },
                Term::Select(index, choices) => {
                    let reach = bounded.get(&index).map_or(choices.len(), |&length| length);
                    let choices = choices[..reach.min(choices.len())].iter();
                    let choices = choices.map(|choice| cut[choice]).collect();
                    self.select(cut[&index], choices)
                }
            };
            cut.insert(next, rebuilt);
        }
        (terms.iter().map(|term| cut[term]).collect(), cut)
    }

    /// Whether `term` is the 0-or-1 flag a packet read leaves on top.
    fn packet_found(&self, term: TermId) -> bool {
        let Term::Result(applied, 1) = self.terms[term] else {
            return false;
        };
        matches!(
            self.terms[applied],
            Term::Apply(Opcode::InspectPacket | Opcode::InspectInputPacket, _)
        )
    }

    /// Whether each term is a result that is always 0 or 1.
    fn booleans(&self, terms: &[TermId]) -> bool {
        terms.iter().all(|&term| self.boolean(term))
    }

    /// Records `IF` on `condition` as an operation unless it is a minimal 0 or 1 (MINIMALIF).
    fn record_if(
        &mut self,
        condition: TermId,
        path: &Path,
        applied: &mut Vec<(Path, TermId)>,
    ) -> TermId {
        let stripped = self.strip_bool_phi(condition);
        if !self.boolean(condition) && !self.boolean(stripped) {
            let check = self.apply(Opcode::If, vec![stripped]);
            applied.push((path.clone(), check));
        }
        stripped
    }

    /// Whether `term` is certain to be a minimal 0 or 1.
    fn boolean(&self, term: TermId) -> bool {
        self.booleans.contains(&term)
    }

    /// Whether the newly built `term` is certain to be a minimal 0 or 1, given its operands.
    fn builds_boolean(&self, term: TermId) -> bool {
        match self.terms[term] {
            Term::Result(applied, 0) => matches!(
                self.terms[applied],
                Term::Apply(opcode, _) if opcode.pushes_bool()
            ),
            Term::Push(Push::Literal(ref literal)) => as_bool(literal).is_some(),
            Term::Phi(_, then, otherwise) => self.boolean(then) && self.boolean(otherwise),
            Term::Select(_, ref choices) => self.booleans(choices),
            _ => self.packet_found(term),
        }
    }

    /// `c` for `OP_NOT(c)` of a 0 or 1, which takes the other arm of an `if`.
    fn negated(&self, condition: TermId) -> Option<TermId> {
        let Term::Result(applied, 0) = self.terms[condition] else {
            return None;
        };
        match self.terms[applied] {
            Term::Apply(Opcode::Not, ref args) if self.boolean(args[0]) => Some(args[0]),
            _ => None,
        }
    }

    pub(crate) fn select(&mut self, index: TermId, choices: Vec<TermId>) -> TermId {
        let at = self.literal(index).as_ref().and_then(as_index);
        if let Some(&choice) = at.and_then(|at| choices.get(at)) {
            return choice;
        }
        let own = |(at, &choice): (usize, &TermId)| match &self.terms[choice] {
            Term::Select(inner, nested) if *inner == index && at < nested.len() => nested[at],
            _ => choice,
        };
        let choices: Vec<TermId> = choices.iter().enumerate().map(own).collect();
        if choices.iter().all(|&choice| choice == choices[0]) {
            return choices[0];
        }
        self.intern(Term::Select(index, choices))
    }

    /// For each position, `choices` with `new` at it if `index` is there, else what it held.
    fn insert(&mut self, index: TermId, new: TermId, choices: &[TermId]) -> Vec<TermId> {
        let updated = |at: usize, old: TermId| {
            let at_each = (0..choices.len()).map(|j| if j == at { new } else { old });
            at_each.collect::<Vec<_>>()
        };
        let each = choices
            .iter()
            .enumerate()
            .map(|(at, &old)| updated(at, old));
        let each: Vec<_> = each.collect();
        each.into_iter()
            .map(|choices| self.select(index, choices))
            .collect()
    }

    /// `term` as `index * stride + from`, with constant `stride` and `from`, stopping at the
    /// first index `bounded` holds.
    fn offset(&self, term: TermId, bounded: &HashMap<TermId, usize>) -> (TermId, usize, usize) {
        if bounded.contains_key(&term) {
            return (term, 0, 1);
        }
        if let Term::Result(applied, 0) = self.terms[term] {
            if let Term::Apply(opcode @ (Opcode::Add | Opcode::Mul), ref args) = self.terms[applied]
            {
                let constant = |at: usize| self.literal(args[at]).as_ref().and_then(as_index);
                let (rest, c) = match (constant(0), constant(1)) {
                    (None, Some(c)) => (args[0], c),
                    (Some(c), None) => (args[1], c),
                    _ => return (term, 0, 1),
                };
                let (index, from, stride) = self.offset(rest, bounded);
                let folded = match opcode {
                    Opcode::Add => from.checked_add(c).map(|from| (index, from, stride)),
                    _ if from == 0 && c > 0 => {
                        stride.checked_mul(c).map(|stride| (index, 0, stride))
                    }
                    _ => None,
                };
                return folded.unwrap_or((term, 0, 1));
            }
        }
        (term, 0, 1)
    }

    /// Whether `opcode` scales or offsets a bounded index by constants, which cannot overflow.
    fn bounded_sum(
        &mut self,
        opcode: Opcode,
        args: &[TermId],
        bounded: &HashMap<TermId, usize>,
    ) -> bool {
        if !matches!(opcode, Opcode::Add | Opcode::Add1 | Opcode::Mul) {
            return false;
        }
        let sum = self.apply(opcode, args.to_vec());
        let sum = self.out(sum, 0);
        let (index, from, stride) = self.offset(sum, bounded);
        let length = match bounded.contains_key(&sum) {
            true => None,
            false => bounded.get(&index).copied(),
        };
        let end = length.and_then(|length| from.checked_add(length.checked_mul(stride)?));
        end.is_some_and(|end| end <= MAX_DEPTH) && index != sum
    }

    /// A group input record, as `OP_INSPECTASSETGROUP` on source 0, or one field of it; the txid
    /// is the same inspection with a fourth operand, 32, for the size check that fails on a
    /// local input.
    fn group_input(
        &mut self,
        group: TermId,
        index: TermId,
        field: Option<GroupIoProperty>,
        path: &Path,
        applied: &mut Vec<(Path, TermId)>,
    ) -> Vec<TermId> {
        let literal = |terms: &mut Self, n: &str| {
            terms.intern(Term::Push(Push::Literal(Literal::Int(n.to_string()))))
        };
        let mut args = vec![group, index, literal(self, "0")];
        if field == Some(GroupIoProperty::Txid) {
            args.push(literal(self, "32"));
        }
        let application = self.apply(Opcode::InspectAssetGroup, args);
        applied.push((path.clone(), application));
        let outs = match field {
            None => vec![0, 1, 2],
            Some(GroupIoProperty::Type | GroupIoProperty::Txid) => vec![0],
            Some(GroupIoProperty::Index) => vec![1],
            Some(GroupIoProperty::Amount) => vec![2],
        };
        let out = |i| self.intern(Term::Result(application, i));
        outs.into_iter().map(out).collect()
    }

    /// The index and length `term` checks for as `OP_WITHIN(index, 0, length)`. A length of 0
    /// fails its check first, so it counts as 1: the one choice kept is never read.
    fn within(&self, term: TermId) -> Option<(TermId, usize)> {
        let Term::Result(applied, 0) = self.terms[term] else {
            return None;
        };
        let Term::Apply(Opcode::Within, ref args) = self.terms[applied] else {
            return None;
        };
        let bound = |term| self.literal(term).as_ref().and_then(as_index);
        (bound(args[1])? == 0).then_some((args[0], bound(args[2])?.max(1)))
    }

    /// `c` for an `if` on `c ? 1 : 0`, whose truth is that of `c`.
    fn strip_bool_phi(&self, condition: TermId) -> TermId {
        let truths = |then, otherwise| {
            let truth = |term| self.literal(term).as_ref().and_then(as_bool);
            (truth(then), truth(otherwise)) == (Some(true), Some(false))
        };
        match self.terms[condition] {
            Term::Phi(inner, then, otherwise) if truths(then, otherwise) => {
                self.strip_bool_phi(inner)
            }
            _ => condition,
        }
    }

    pub(crate) fn phi(&mut self, condition: TermId, then: TermId, otherwise: TermId) -> TermId {
        let condition = self.strip_bool_phi(condition);
        let arm = |term: TermId, taken: bool| match self.terms[term] {
            Term::Phi(inner, then, otherwise) if inner == condition => {
                [otherwise, then][usize::from(taken)]
            }
            _ => term,
        };
        let (then, otherwise) = (arm(then, true), arm(otherwise, false));
        let zero = self.intern(Term::Push(Push::Literal(Literal::Int("0".into()))));
        let known = |term: TermId, value: TermId| if term == condition { value } else { term };
        let (then, otherwise) = match self.boolean(condition) {
            true => (known(then, self.one()), known(otherwise, zero)),
            false => (then, otherwise),
        };
        if then == otherwise {
            return then;
        }
        if let Some(factored) = self.factored(condition, then, otherwise) {
            return factored;
        }
        let one = self.one();
        let zero = self.intern(Term::Push(Push::Literal(Literal::Int("0".into()))));
        if (then, otherwise) == (one, zero) && self.boolean(condition) {
            return condition;
        }
        if let Some(condition) = self.negated(condition) {
            return self.phi(condition, otherwise, then);
        }
        self.intern(Term::Phi(condition, then, otherwise))
    }

    /// One opcode's result on each arm as that opcode on the operands the `if` picks, the
    /// form code both arms end on takes once it runs after the `if`.
    fn factored(&mut self, condition: TermId, then: TermId, otherwise: TermId) -> Option<TermId> {
        let (Term::Result(a, index), Term::Result(b, other)) =
            (self.terms[then].clone(), self.terms[otherwise].clone())
        else {
            return None;
        };
        let (Term::Apply(opcode, xs), Term::Apply(same, ys)) =
            (self.terms[a].clone(), self.terms[b].clone())
        else {
            return None;
        };
        if index != other || opcode != same || xs.len() != ys.len() {
            return None;
        }
        let args = (xs.into_iter().zip(ys))
            .map(|(x, y)| self.phi(condition, x, y))
            .collect();
        let application = self.apply(opcode, args);
        Some(self.out(application, index))
    }
}

/// The ways to a point `covered` tries before it gives up and rejects the script.
const COVERING_STEPS: usize = 64;

/// The conditions an operation runs under, each with the arm taken.
type Path = Vec<(TermId, bool)>;

/// Every application each path runs, and what is left on the stack.
#[derive(Debug, PartialEq)]
pub(crate) struct Trace {
    pub(crate) applied: Vec<(Path, TermId)>,
    pub(crate) stack: Vec<TermId>,
    pub(crate) peak: usize,
}

type Result<T = ()> = result::Result<T, String>;

/// The most differences, and conditions of each, that a rejection lists.
const SHOWN: usize = 8;

/// Checks that `script`, run on `function`'s witness, does what the function does: the same
/// applications on each path, in any order, and only a true result left.
#[cfg(test)]
pub(crate) fn validate(function: &Function, script: &[Item]) -> Result {
    checked_peak(function, script).map(|_| ())
}

/// The most items `script` holds on both stacks at once, once `validate` accepts it.
pub(crate) fn checked_peak(function: &Function, script: &[Item]) -> Result<usize> {
    let mut terms = Terms::default();
    let expected = trace_ir(function, &mut terms)?;
    let mut actual = trace_script(script, function.params().len(), &mut terms)?;
    let [result] = actual.stack[..] else {
        return Err(format!("the script leaves {} items", actual.stack.len()));
    };
    if result != terms.one() {
        let verify = terms.apply(Opcode::Verify, vec![result]);
        actual.applied.push((Vec::new(), verify));
    }
    same_applications(&mut terms, &expected.applied, &actual.applied)?;
    Ok(actual.peak)
}

/// Checks that `after` yields what `before` yields and applies the same operations.
#[cfg(test)]
pub(crate) fn equivalent(before: &Function, after: &Function) -> Result {
    let mut terms = Terms::default();
    let expected = trace_ir(before, &mut terms)?;
    let actual = trace_ir(after, &mut terms)?;
    if expected.stack != actual.stack {
        return Err(format!(
            "yields {:?}, not {:?}",
            actual.stack, expected.stack
        ));
    }
    same_applications(&mut terms, &expected.applied, &actual.applied)
}

fn same_applications(
    terms: &mut Terms,
    expected: &[(Path, TermId)],
    actual: &[(Path, TermId)],
) -> Result {
    let (expected, actual) = (
        terms.normalize_checks(expected),
        terms.normalize_checks(actual),
    );
    let (expected, actual) = (
        terms.without_bounded_sums(&expected),
        terms.without_bounded_sums(&actual),
    );
    let (expected, actual) = (
        terms.with_bounded_selects(&expected),
        terms.with_bounded_selects(&actual),
    );
    let (expected_set, actual_set) = (undominated(&expected), undominated(&actual));
    let key = |(path, term): &(Path, TermId)| {
        let path: Vec<_> = path.iter().map(|&(c, arm)| (c.index(), arm)).collect();
        (path, term.index())
    };
    let mut uncovered = |events: &[(Path, TermId)], own: &BTreeSet<_>, other: &BTreeSet<_>, by| {
        let left = events
            .iter()
            .filter(|e| own.contains(&key(e)) && !other.contains(&key(e)));
        let left: Vec<_> = left.cloned().collect();
        left.into_iter()
            .any(|(path, term)| !terms.covered(&path, term, by))
    };
    let mismatch = uncovered(&actual, &actual_set, &expected_set, &expected)
        || uncovered(&expected, &expected_set, &actual_set, &actual);
    if mismatch {
        let show = |events: &[(Path, TermId)], other: &BTreeSet<_>| {
            let mut seen = BTreeSet::new();
            let only = events.iter().filter(|(path, term)| {
                let path: Vec<_> = path.iter().map(|&(c, arm)| (c.index(), arm)).collect();
                let key = (path, term.index());
                !other.contains(&key) && seen.insert(key)
            });
            let only: Vec<_> = only.collect();
            let mut shown: Vec<_> = only
                .iter()
                .take(SHOWN)
                .map(|(path, term)| {
                    let mut conditions: Vec<_> = path
                        .iter()
                        .rev()
                        .take(SHOWN)
                        .map(|&(c, arm)| {
                            format!("{}{}", ["!", ""][usize::from(arm)], terms.show(c))
                        })
                        .collect();
                    if path.len() > SHOWN {
                        conditions.push("…".to_string());
                    }
                    conditions.reverse();
                    format!("[{}] {}", conditions.join(", "), terms.show(*term))
                })
                .collect();
            if only.len() > SHOWN {
                shown.push(format!("{} more", only.len() - SHOWN));
            }
            shown.join("; ")
        };
        let extra = show(&actual, &expected_set);
        let missing = show(&expected, &actual_set);
        return Err(format!("also applies {extra}; does not apply {missing}"));
    }
    Ok(())
}

impl Terms {
    /// Whether `by` applies on every way to `path` what `term` applies there: on a prefix, as
    /// a term that is `term` once the rest of `path` decides its `if`s, or on both arms of an
    /// `if` below, as code both arms end on does once it runs after the `if`.
    fn covered(&mut self, path: &Path, term: TermId, by: &[(Path, TermId)]) -> bool {
        self.covered_within(path, term, by, &mut COVERING_STEPS.clone())
    }

    fn covered_within(
        &mut self,
        path: &Path,
        term: TermId,
        by: &[(Path, TermId)],
        steps: &mut usize,
    ) -> bool {
        let Some(left) = steps.checked_sub(1) else {
            return false;
        };
        *steps = left;
        let opcode = |terms: &Terms, term: TermId| match &terms.terms[term] {
            Term::Apply(opcode, args) => Some((*opcode, args.len())),
            _ => None,
        };
        let candidates = (by.iter())
            .filter(|(at, other)| {
                path.starts_with(at) && opcode(self, *other) == opcode(self, term)
            })
            .map(|&(_, other)| other);
        let roots: Vec<_> = [term].into_iter().chain(candidates).collect();
        let rebuilt = self.on_path(&roots, path);
        let here = rebuilt[0];
        if rebuilt[1..].contains(&here) {
            return true;
        }
        let mut below: Vec<TermId> = (by.iter())
            .filter(|(at, other)| {
                at.len() == path.len() + 1
                    && at.starts_with(path)
                    && opcode(self, *other) == opcode(self, term)
            })
            .map(|(at, _)| at[path.len()].0)
            .collect();
        below.dedup();
        below.into_iter().any(|condition| {
            [true, false].into_iter().all(|arm| {
                let arm_path = [&path[..], &[(condition, arm)]].concat();
                self.covered_within(&arm_path, here, by, steps)
            })
        })
    }
}

/// The applications not already applied on a prefix of their path. Operations are pure, so
/// one that ran on every way to a point need not run again there.
fn undominated(applied: &[(Path, TermId)]) -> BTreeSet<(Vec<(usize, bool)>, usize)> {
    let mut set: BTreeSet<_> = applied
        .iter()
        .map(|(path, term)| {
            let path: Vec<_> = path.iter().map(|&(c, arm)| (c.index(), arm)).collect();
            (path, term.index())
        })
        .collect();
    // A check on both arms of a branch applies wherever the branch is reached.
    loop {
        let joined = set.iter().find_map(|(path, term)| {
            let (&(condition, arm), rest) = path.split_last()?;
            let mut other = rest.to_vec();
            other.push((condition, !arm));
            set.contains(&(other.clone(), *term)).then(|| {
                (
                    (path.clone(), *term),
                    (other, *term),
                    (rest.to_vec(), *term),
                )
            })
        });
        let Some((one, other, both)) = joined else {
            break;
        };
        set.remove(&one);
        set.remove(&other);
        set.insert(both);
    }
    let covered: Vec<_> = set
        .iter()
        .filter(|(path, term)| {
            (0..path.len()).any(|len| set.contains(&(path[..len].to_vec(), *term)))
        })
        .cloned()
        .collect();
    for entry in covered {
        set.remove(&entry);
    }
    set
}

/// Runs `script` from a stack holding `inputs` parameters.
pub(crate) fn trace_script(script: &[Item], inputs: usize, terms: &mut Terms) -> Result<Trace> {
    // The first parameter is on top: the witness lists parameters from the top down.
    let stack = (0..inputs)
        .rev()
        .map(|i| terms.intern(Term::Param(i)))
        .collect();
    let mut machine = ScriptTracer {
        terms,
        stack,
        alt: Vec::new(),
        path: Vec::new(),
        applied: Vec::new(),
        bounded: HashMap::new(),
        peak: inputs,
    };
    machine.block(script)?;
    Ok(Trace {
        applied: machine.applied,
        stack: machine.stack,
        peak: machine.peak,
    })
}

struct ScriptTracer<'a> {
    terms: &'a mut Terms,
    stack: Vec<TermId>,
    alt: Vec<TermId>,
    path: Path,
    applied: Vec<(Path, TermId)>,
    /// Indexes the path has checked to be below a length.
    bounded: HashMap<TermId, usize>,
    peak: usize,
}

/// Where a `PICK` or `PUT` reaches: a constant depth, or an index checked below a length,
/// counted from a constant depth.
enum Reach {
    Depth(usize),
    Index {
        index: TermId,
        length: usize,
        from: usize,
        stride: usize,
    },
}

impl ScriptTracer<'_> {
    fn block(&mut self, block: &[Item]) -> Result {
        for item in block {
            if let Item::GroupInput { field } = item {
                // A proof input's record and its size check, above the two operands it takes; a
                // type or txid drops two fields before the check.
                let held = self.stack.len() + self.alt.len() - 2;
                let above = match field {
                    None => 6,
                    Some(GroupIoProperty::Type | GroupIoProperty::Txid) => 4,
                    Some(GroupIoProperty::Amount | GroupIoProperty::Index) => 5,
                };
                self.peak = self.peak.max(held + above);
            }
            self.item(item)?;
            self.peak = self.peak.max(self.stack.len() + self.alt.len());
        }
        Ok(())
    }

    fn item(&mut self, item: &Item) -> Result {
        {
            match item {
                Item::Push(push) => {
                    let term = self.terms.intern(Term::Push(push.clone()));
                    self.stack.push(term);
                }
                Item::Op(opcode) => self.op(*opcode)?,
                Item::Loc(_) | Item::Assert(_) => {}
                Item::GroupInput { field } => {
                    let index = self.pop()?;
                    let group = self.pop()?;
                    let record =
                        self.terms
                            .group_input(group, index, *field, &self.path, &mut self.applied);
                    self.stack.extend(record);
                }
                Item::If { then, otherwise } => {
                    let condition = self.pop()?;
                    let condition =
                        (self.terms).record_if(condition, &self.path, &mut self.applied);
                    let known = self.terms.literal(condition).and_then(|c| as_bool(&c));
                    if let Some(taken) = known {
                        return self.block(if taken { then } else { otherwise });
                    }
                    let entry = (self.stack.clone(), self.alt.clone());
                    let bounded = self.bounded.clone();
                    self.path.push((condition, true));
                    self.block(then)?;
                    let then_exit = (self.stack.clone(), self.alt.clone());
                    (self.stack, self.alt) = entry;
                    self.bounded.clone_from(&bounded);
                    self.path.last_mut().expect("pushed above").1 = false;
                    self.block(otherwise)?;
                    self.path.pop();
                    self.bounded = bounded;
                    self.stack = self.join(condition, &then_exit.0, &self.stack.clone())?;
                    self.alt = self.join(condition, &then_exit.1, &self.alt.clone())?;
                }
            }
        }
        Ok(())
    }

    fn join(
        &mut self,
        condition: TermId,
        then: &[TermId],
        otherwise: &[TermId],
    ) -> Result<Vec<TermId>> {
        if then.len() != otherwise.len() {
            return Err(format!(
                "the arms of an `if` leave {} and {} items",
                then.len(),
                otherwise.len()
            ));
        }
        let joined = then.iter().zip(otherwise);
        Ok(joined
            .map(|(&a, &b)| self.terms.phi(condition, a, b))
            .collect())
    }

    fn pop(&mut self) -> Result<TermId> {
        self.stack
            .pop()
            .ok_or_else(|| "the stack is empty".to_string())
    }

    /// The item `depth` below the top.
    fn index_at(&self, depth: usize) -> Result<usize> {
        let len = self.stack.len();
        match depth < len {
            true => Ok(len - 1 - depth),
            false => Err(format!("no item at depth {depth} of {len}")),
        }
    }

    /// The constant depth a `ROLL` takes from the top.
    fn pop_depth(&mut self) -> Result<usize> {
        match self.pop_reach()? {
            Reach::Depth(depth) => Ok(depth),
            Reach::Index { index, .. } => Err(format!(
                "a depth computed at run time: {}",
                self.terms.show(index)
            )),
        }
    }

    /// Where the depth a `PICK` or `PUT` takes from the top reaches.
    fn pop_reach(&mut self) -> Result<Reach> {
        let term = self.pop()?;
        if let Some(literal) = self.terms.literal(term) {
            let depth =
                as_index(&literal).ok_or(format!("the depth {literal:?} is not an index"))?;
            return Ok(Reach::Depth(depth));
        }
        let (index, from, stride) = self.terms.offset(term, &self.bounded);
        match self.bounded.get(&index) {
            Some(&length) => Ok(Reach::Index {
                index,
                length,
                from,
                stride,
            }),
            None => Err(format!(
                "a depth computed at run time that no check bounds: {}",
                self.terms.show(term)
            )),
        }
    }

    /// `length` items from depth `from` down, `stride` apart.
    fn items(&self, from: usize, length: usize, stride: usize) -> Result<Vec<TermId>> {
        let slots = (0..length).map(|at| {
            let depth = at
                .checked_mul(stride)
                .and_then(|step| from.checked_add(step));
            self.index_at(depth.ok_or("a depth past the stack")?)
        });
        let slots = slots.collect::<Result<Vec<_>>>()?;
        Ok(slots.into_iter().map(|slot| self.stack[slot]).collect())
    }

    fn op(&mut self, opcode: Opcode) -> Result {
        use Opcode::{
            Depth, Drop, Drop2, Dup, Dup2, Dup3, Else, EndIf, False, FromAltStack, If, IfDup, Nip,
            Over, Over2, Pick, Put, Roll, Rot, Rot2, Size, Swap, Swap2, ToAltStack, Tuck,
        };
        if let Some(number) = opcode.small_int_value() {
            let literal = Push::Literal(Literal::Int(number.to_string()));
            let term = self.terms.intern(Term::Push(literal));
            self.stack.push(term);
            return Ok(());
        }
        let copy = |this: &mut Self, depths: &[usize]| -> Result {
            let slots = depths
                .iter()
                .map(|&d| this.index_at(d))
                .collect::<Result<Vec<_>>>()?;
            let items: Vec<_> = slots.iter().map(|&slot| this.stack[slot]).collect();
            this.stack.extend(items);
            Ok(())
        };
        let rotate = |this: &mut Self, count: usize, by: usize| -> Result {
            let start = this.index_at(count - 1)?;
            this.stack[start..].rotate_left(by);
            Ok(())
        };
        match opcode {
            Drop => drop(self.pop()?),
            Drop2 => drop((self.pop()?, self.pop()?)),
            Nip => drop(self.stack.remove(self.index_at(1)?)),
            Dup => copy(self, &[0])?,
            Over => copy(self, &[1])?,
            Dup2 => copy(self, &[1, 0])?,
            Dup3 => copy(self, &[2, 1, 0])?,
            Over2 => copy(self, &[3, 2])?,
            Swap => rotate(self, 2, 1)?,
            Rot => rotate(self, 3, 1)?,
            Swap2 => rotate(self, 4, 2)?,
            Rot2 => rotate(self, 6, 2)?,
            Tuck => {
                let slot = self.index_at(1)?;
                let top = self.stack[slot + 1];
                self.stack.insert(slot, top);
            }
            Pick => match self.pop_reach()? {
                Reach::Depth(depth) => copy(self, &[depth])?,
                Reach::Index {
                    index,
                    length,
                    from,
                    stride,
                } => {
                    let choices = self.items(from, length, stride)?;
                    let picked = self.terms.select(index, choices);
                    self.stack.push(picked);
                }
            },
            Roll => {
                let depth = self.pop_depth()?;
                let item = self.stack.remove(self.index_at(depth)?);
                self.stack.push(item);
            }
            Put => {
                let reach = self.pop_reach()?;
                let item = self.pop()?;
                match reach {
                    Reach::Depth(depth) => {
                        let slot = self.index_at(depth)?;
                        self.stack[slot] = item;
                    }
                    Reach::Index {
                        index,
                        length,
                        from,
                        stride,
                    } => {
                        let choices = self.items(from, length, stride)?;
                        let updated = self.terms.insert(index, item, &choices);
                        for (depth, term) in (from..).step_by(stride).zip(updated) {
                            let slot = self.index_at(depth)?;
                            self.stack[slot] = term;
                        }
                    }
                }
            }
            ToAltStack => {
                let item = self.pop()?;
                self.alt.push(item);
            }
            FromAltStack => {
                let item = self.alt.pop().ok_or("the altstack is empty")?;
                self.stack.push(item);
            }
            If | Else | EndIf | IfDup | Depth | False => {
                return Err(format!("{opcode} in a straight-line block"));
            }
            Size => {
                let item = *self.stack.last().ok_or("the stack is empty")?;
                let applied = self.record(Size, vec![item]);
                let size = self.terms.out(applied, 0);
                self.stack.push(size);
            }
            opcode => {
                let Some((pops, pushes)) = self.effect(opcode)? else {
                    return Err(format!("{opcode} has no known stack effect"));
                };
                let Some(start) = self.stack.len().checked_sub(pops) else {
                    return Err(format!(
                        "{opcode} takes {pops} of {} items",
                        self.stack.len()
                    ));
                };
                let args = self.stack.split_off(start);
                let checked = (opcode == Opcode::Verify)
                    .then(|| self.terms.within(args[0]))
                    .flatten();
                let applied = match self.terms.bounded_sum(opcode, &args, &self.bounded) {
                    true => self.terms.apply(opcode, args),
                    false => self.record(opcode, args),
                };
                if let Some((index, length)) = checked {
                    let tightest = self
                        .bounded
                        .get(&index)
                        .map_or(length, |&old| old.min(length));
                    self.bounded.insert(index, tightest);
                }
                for index in 0..pushes {
                    let out = self.terms.out(applied, index);
                    self.stack.push(out);
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, opcode: Opcode, args: Vec<TermId>) -> TermId {
        self.terms
            .record(opcode, args, &self.path, &mut self.applied)
    }

    /// The items `opcode` takes and gives; a counted opcode reads its count as the VM does.
    fn effect(&self, opcode: Opcode) -> Result<Option<(usize, usize)>> {
        let (depth, each, fixed) = match opcode {
            Opcode::EcPairing => (1, 6, 2),
            Opcode::Tunnel => (0, 2, 3),
            opcode => return Ok(opcode.stack_effect()),
        };
        let count = self
            .stack
            .len()
            .checked_sub(depth + 1)
            .map(|at| self.stack[at]);
        let count = count.and_then(|term| self.terms.literal(term));
        let count = count.and_then(|literal| as_index(&literal));
        let count = count.ok_or_else(|| format!("{opcode} without a literal count"))?;
        Ok(Some((each * count + fixed, 1)))
    }
}

fn as_index(literal: &Literal) -> Option<usize> {
    match literal {
        Literal::Int(number) => number.parse().ok(),
        Literal::Bytes(_) => None,
    }
}

/// Runs `function` over terms, its `if` results becoming `Phi`s.
pub(crate) fn trace_ir(function: &Function, terms: &mut Terms) -> Result<Trace> {
    let mut tracer = IrTracer {
        function,
        terms,
        values: HashMap::new(),
        path: Vec::new(),
        applied: Vec::new(),
        bounded: HashMap::new(),
    };
    for (index, &param) in function.params().iter().enumerate() {
        let input = tracer.terms.intern(Term::Param(index));
        tracer.values.insert(param, input);
    }
    let stack = tracer.region(function.body)?;
    Ok(Trace {
        applied: tracer.applied,
        stack,
        peak: 0,
    })
}

struct IrTracer<'a> {
    function: &'a Function,
    terms: &'a mut Terms,
    values: HashMap<ValueId, TermId>,
    path: Path,
    applied: Vec<(Path, TermId)>,
    /// As the script tracer keeps them, so a sum both sides know cannot overflow is no event.
    bounded: HashMap<TermId, usize>,
}

impl IrTracer<'_> {
    /// Runs `region` and returns the terms it yields.
    fn region(&mut self, region: RegionId) -> Result<Vec<TermId>> {
        for &id in &self.function.regions[region].insts {
            let inst = &self.function.insts[id];
            let args: Vec<TermId> = inst.args.iter().map(|arg| self.values[arg]).collect();
            let push = |terms: &mut Terms, push: Push| vec![terms.intern(Term::Push(push))];
            let results = match &inst.kind {
                InstKind::Const(literal) => push(self.terms, Push::Literal(literal.clone())),
                InstKind::Constructor(name) => push(self.terms, Push::Constructor(name.clone())),
                InstKind::Contract { name, args } => {
                    let contract = Push::Contract {
                        name: name.clone(),
                        args: args.clone(),
                    };
                    push(self.terms, contract)
                }
                InstKind::Cast => args,
                InstKind::Op(opcode) => {
                    let checked = (*opcode == Opcode::Verify)
                        .then(|| self.terms.within(args[0]))
                        .flatten();
                    let applied = match self.terms.bounded_sum(*opcode, &args, &self.bounded) {
                        true => self.terms.apply(*opcode, args),
                        false => self
                            .terms
                            .record(*opcode, args, &self.path, &mut self.applied),
                    };
                    if let Some((index, length)) = checked {
                        let tightest = self
                            .bounded
                            .get(&index)
                            .map_or(length, |&old| old.min(length));
                        self.bounded.insert(index, tightest);
                    }
                    (0..inst.results.len())
                        .map(|index| self.terms.out(applied, index))
                        .collect()
                }
                InstKind::If { then, otherwise } => {
                    let condition = (self.terms).record_if(args[0], &self.path, &mut self.applied);
                    let known = self.terms.literal(condition).and_then(|c| as_bool(&c));
                    if let Some(taken) = known {
                        self.region(if taken { *then } else { *otherwise })?
                    } else {
                        let bounded = self.bounded.clone();
                        self.path.push((condition, true));
                        let then = self.region(*then)?;
                        self.bounded.clone_from(&bounded);
                        self.path.last_mut().expect("pushed above").1 = false;
                        let otherwise = self.region(*otherwise)?;
                        self.path.pop();
                        self.bounded = bounded;
                        let joined = then.into_iter().zip(otherwise);
                        joined
                            .map(|(a, b)| self.terms.phi(condition, a, b))
                            .collect()
                    }
                }
                InstKind::Select => {
                    let width = inst.results.len();
                    let reached = self.reachable_len(args[0], (args.len() - 1) / width);
                    let rows: Vec<&[TermId]> = args[1..=reached * width].chunks(width).collect();
                    let column = |at| rows.iter().map(|row: &&[TermId]| row[at]).collect();
                    (0..width)
                        .map(|at| self.terms.select(args[0], column(at)))
                        .collect()
                }
                InstKind::GroupInput { field } => {
                    let (path, applied) = (&self.path, &mut self.applied);
                    self.terms
                        .group_input(args[0], args[1], *field, path, applied)
                }
                InstKind::Insert => {
                    let reached = self.reachable_len(args[0], args.len() - 2);
                    let mut updated = self.terms.insert(args[0], args[1], &args[2..2 + reached]);
                    updated.extend_from_slice(&args[2 + reached..]);
                    updated
                }
                kind => return Err(format!("tracing {kind:?} is not supported yet")),
            };
            for (&value, term) in inst.results.iter().zip(results) {
                self.values.insert(value, term);
            }
        }
        let yields = &self.function.regions[region].yields;
        Ok(yields.iter().map(|value| self.values[value]).collect())
    }

    /// The choices of `length` an index can reach, which a tighter check on it narrows.
    fn reachable_len(&self, index: TermId, length: usize) -> usize {
        self.bounded
            .get(&index)
            .map_or(length, |&bound| bound.min(length))
    }
}
