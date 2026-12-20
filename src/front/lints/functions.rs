//! Function lints: what a spending function authorizes and constrains, gathered through the
//! helpers it calls.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::{fmt, mem};

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::diagnostics::Span;
use crate::front::program::body::{Expr, ExprId, Stmt, StmtId};
use crate::front::program::{FileId, Program};
use crate::front::rules::body::{checkers, Checker};
use crate::front::syntax::ast::AssetLookupSource;
use crate::front::tapscript::CheckedLeaf;
use crate::language::builtins::BuiltinId;
use crate::language::properties::{InputProperty, OutputProperty, ThisProperty, TxProperty};

/// An output the function constrains at a fixed place; outputs at a computed index are not
/// tracked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OutputIndex {
    Literal(usize),
    ActiveInput,
}

impl OutputIndex {
    fn of(at: &Checker, index: ExprId) -> Option<Self> {
        match at.node(index) {
            Expr::Literal(literal) => literal.parse().ok().map(OutputIndex::Literal),
            Expr::Path(_) => at
                .constant(index)
                .ok()?
                .parse()
                .ok()
                .map(OutputIndex::Literal),
            _ => is_active_input(at, index).then_some(OutputIndex::ActiveInput),
        }
    }
}

fn is_active_input(at: &Checker, expr: ExprId) -> bool {
    matches!(at.node(expr), Expr::This(ThisProperty::ActiveInputIndex))
}

impl fmt::Display for OutputIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputIndex::Literal(index) => write!(f, "{index}"),
            OutputIndex::ActiveInput => f.write_str("this.activeInputIndex"),
        }
    }
}

#[derive(Default)]
struct OutputChecks {
    script: Option<Span>,
    value: Option<Span>,
    assets: bool,
}

#[derive(Default)]
struct Facts {
    /// A transaction signature anywhere in the function, which commits to every output; a
    /// `checkSigFromStack` message does not.
    signed: bool,
    /// No path through the statements walked so far passes.
    ///
    /// LIMITATION: a helper body counts as run to its end, which an early `return` cuts short.
    /// Track returns if a lint needs them.
    never_passes: bool,
    /// For each `if` arm being walked, `never_passes` before the `if`, and the `then` arm's
    /// once it is walked.
    arms: Vec<(bool, Option<bool>)>,
    outputs: BTreeMap<OutputIndex, OutputChecks>,
    bounds_inputs: bool,
    locktime: Vec<Span>,
    /// `checkSigFromStack` messages that are a witness parameter as given.
    unbound_messages: Vec<(String, Span)>,
    /// Signature keys that are a witness parameter as given.
    witness_signers: Vec<(String, Span)>,
    /// Multisig thresholds that are a witness parameter as given.
    witness_thresholds: Vec<(String, Span)>,
    /// While inside imported helpers, the outermost call to one and the depth of nesting:
    /// their spans index another file, so their findings sit at the call.
    import_call: Option<(Span, usize)>,
}

impl Facts {
    fn at(&self, span: Span) -> Span {
        self.import_call.map_or(span, |(call, _)| call)
    }
}

pub(super) fn check(
    (program, file): (&Program, FileId),
    leaves: &[CheckedLeaf],
    findings: &mut Vec<Finding>,
) {
    let offchain: HashSet<&str> = (leaves.iter().filter(|leaf| leaf.forfeit))
        .map(|leaf| leaf.group.as_str())
        .collect();
    for (at, statements) in checkers(program, file) {
        // A declaration is linted on each body that implements it.
        if !program.has_own_script(at.derived, at.function)
            || program.bodiless.contains(&at.function)
        {
            continue;
        }
        let mut facts = Facts::default();
        let witness: HashSet<&str> = at
            .body
            .params
            .iter()
            .map(|&p| at.body.locals[p].name.as_str())
            .collect();
        find_witness_choices(&at, statements, &witness, &mut facts);
        Walk::into_helpers().statements(&at, statements, &mut facts);
        let (name, span) = (at.function_name(), program.defs[at.function].span);
        // A private function has no default leaf, so with only CSV leaves it has no offchain path.
        if program.private.contains(&at.function) && !offchain.contains(name.as_str()) {
            facts.locktime.clear();
        }
        let first = findings.len();
        report(&name, span, &facts, findings);
        super::assign_file(&mut findings[first..], &at);
    }
}

fn report(function: &str, span: Span, facts: &Facts, findings: &mut Vec<Finding>) {
    let name = || function.to_string();
    if facts.never_passes {
        return;
    }
    for (&index, checks) in &facts.outputs {
        match (checks.script, checks.value) {
            (None, Some(value)) if !facts.signed => {
                let kind = FindingKind::OutputScriptUnchecked {
                    function: name(),
                    index,
                };
                findings.push(Finding::new(value, kind));
            }
            (Some(script), None) if !checks.assets && !facts.signed => {
                let kind = FindingKind::OutputValueUnchecked {
                    function: name(),
                    index,
                };
                findings.push(Finding::new(script, kind));
            }
            _ => {}
        }
    }
    if !facts.outputs.is_empty() && !facts.bounds_inputs && !facts.signed {
        let kind = FindingKind::OutputsSharedAcrossInputs { function: name() };
        findings.push(Finding::new(span, kind));
    }
    for (message, span) in &facts.unbound_messages {
        let kind = FindingKind::OracleMessageUnbound {
            function: name(),
            message: message.clone(),
        };
        findings.push(Finding::new(*span, kind));
    }
    for (key, span) in &facts.witness_signers {
        let kind = FindingKind::SignerFromWitness {
            function: name(),
            key: key.clone(),
        };
        findings.push(Finding::new(*span, kind));
    }
    for (threshold, span) in &facts.witness_thresholds {
        let kind = FindingKind::ThresholdFromWitness {
            function: name(),
            threshold: threshold.clone(),
        };
        findings.push(Finding::new(*span, kind));
    }
    for &span in &facts.locktime {
        let kind = FindingKind::OffchainLocktime { function: name() };
        findings.push(Finding::new(span, kind));
    }
}

impl Visitor for Facts {
    fn statement(&mut self, at: &Checker, statement: StmtId) {
        if let Stmt::Require { condition, .. } = &at.body.stmts[statement] {
            self.never_passes |= never_passes(at, *condition);
        }
    }

    fn enter_arm(&mut self, _id: usize, then: bool) {
        let before = mem::take(&mut self.never_passes);
        if then {
            self.arms.push((before, None));
        }
    }

    fn exit_arm(&mut self) {
        let arm = mem::take(&mut self.never_passes);
        let (before, then) = self.arms.last_mut().expect("an arm is being walked");
        match then.take() {
            None => *then = Some(arm),
            Some(then) => {
                // An absent `else` is an arm that always passes.
                self.never_passes = *before || (then && arm);
                self.arms.pop();
            }
        }
    }

    fn enter_import(&mut self, call: Span) {
        let (call, depth) = self.import_call.unwrap_or((call, 0));
        self.import_call = Some((call, depth + 1));
    }

    fn exit_import(&mut self) {
        self.import_call = match self.import_call {
            Some((call, depth)) if depth > 1 => Some((call, depth - 1)),
            _ => None,
        };
    }

    /// A helper without a body may check a signature, so the findings that need an unsigned
    /// function do not fire; each contract implementing it is linted on its body.
    fn bodiless_call(&mut self) {
        self.signed = true;
    }

    fn expression(&mut self, at: &Checker, expr: ExprId) {
        let facts = self;
        match at.node(expr) {
            Expr::Builtin { builtin, .. }
                if matches!(builtin.id, BuiltinId::CheckSig | BuiltinId::CheckMultisig) =>
            {
                facts.signed = true;
            }
            Expr::OutputIntrospection { index, property } => {
                facts.bounds_inputs |= is_active_input(at, *index);
                let Some(index) = OutputIndex::of(at, *index) else {
                    return;
                };
                let span = facts.at(at.span(expr));
                let checks = facts.outputs.entry(index).or_default();
                match property {
                    OutputProperty::Value => checks.value = Some(span),
                    OutputProperty::Script => checks.script = Some(span),
                    OutputProperty::WitnessVersion => {}
                }
            }
            Expr::AssetLookup {
                source: AssetLookupSource::Output,
                index,
                ..
            }
            | Expr::AssetHas {
                source: AssetLookupSource::Output,
                index,
                ..
            }
            | Expr::AssetTryLookup {
                source: AssetLookupSource::Output,
                index,
                ..
            }
            | Expr::AssetCount {
                source: AssetLookupSource::Output,
                index,
            } => {
                if let Some(index) = OutputIndex::of(at, *index) {
                    facts.outputs.entry(index).or_default().assets = true;
                }
            }
            Expr::TxIntrospection(TxProperty::NumInputs) => facts.bounds_inputs = true,
            Expr::BinaryOp { left, op, right } if op.is_comparison() => {
                facts.bounds_inputs |= [left, right].iter().any(|&&side| is_active_input(at, side))
            }
            Expr::InputIntrospection { property, .. } => {
                facts.bounds_inputs |= matches!(property, InputProperty::Outpoint);
            }
            Expr::TxIntrospection(TxProperty::Locktime) => {
                let span = facts.at(at.span(expr));
                if !facts.locktime.contains(&span) {
                    facts.locktime.push(span);
                }
            }
            _ => {}
        }
    }
}

enum Choice {
    Key,
    Threshold,
    Message,
}

/// Records each signature check whose key, threshold or `checkSigFromStack` message is a
/// witness parameter the function names only as such operands; any other mention of it, even
/// `k != owner`, counts as binding it.
fn find_witness_choices(
    at: &Checker,
    statements: &[StmtId],
    witness: &HashSet<&str>,
    facts: &mut Facts,
) {
    #[derive(Default)]
    struct Choices {
        found: Vec<(Choice, String, Span)>,
        uses: HashMap<String, usize>,
        chosen: HashMap<String, usize>,
    }
    impl Visitor for Choices {
        fn expression(&mut self, at: &Checker, expr: ExprId) {
            if let Expr::Builtin { builtin, args } = at.node(expr) {
                let mut operands: Vec<(Choice, ExprId)> = Vec::new();
                match builtin.id {
                    BuiltinId::CheckSig => {
                        operands.extend(args.get(1).map(|&key| (Choice::Key, key)))
                    }
                    BuiltinId::CheckMultisig => {
                        if let Some(Expr::ArrayLiteral(keys)) = args.first().map(|&a| at.node(a)) {
                            operands.extend(keys.iter().map(|&key| (Choice::Key, key)));
                        }
                        operands.extend(args.get(2).map(|&n| (Choice::Threshold, n)));
                    }
                    BuiltinId::CheckSigFromStack | BuiltinId::CheckSigFromStackVerify => {
                        operands.extend(args.get(1).map(|&key| (Choice::Key, key)));
                        operands.extend(args.get(2).map(|&message| (Choice::Message, message)));
                    }
                    _ => {}
                }
                for (choice, operand) in operands {
                    if let Expr::Path(place) = at.node(operand) {
                        if place.written.segments.is_empty() && !at.is_rewritten(operand) {
                            let root = place.written.root.clone();
                            *self.chosen.entry(root.clone()).or_default() += 1;
                            self.found.push((choice, root, at.span(expr)));
                        }
                    }
                }
            }
            if let Expr::Path(place) = at.node(expr) {
                *self.uses.entry(place.written.root.clone()).or_default() += 1;
            }
        }
    }
    let mut walked = Choices::default();
    Walk::default().statements(at, statements, &mut walked);
    let Choices {
        found,
        uses,
        chosen,
    } = walked;
    for (choice, name, span) in found {
        let count = |counts: &HashMap<String, usize>| counts.get(&name).copied().unwrap_or(0);
        if witness.contains(name.as_str()) && count(&uses) == count(&chosen) {
            let found = match choice {
                Choice::Key => &mut facts.witness_signers,
                Choice::Threshold => &mut facts.witness_thresholds,
                Choice::Message => &mut facts.unbound_messages,
            };
            found.push((name, span));
        }
    }
}

/// A requirement that evaluates to false, as in a disabled function.
fn never_passes(at: &Checker, condition: ExprId) -> bool {
    at.constant(condition).as_deref() == Ok("false")
}
