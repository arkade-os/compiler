//! Builtin operand values known only along paths: through a local, a helper's argument or
//! return value, or a loop's index. Each builtin's value checks apply to every value that may
//! reach it on some path, as to a literal operand, whatever its width. Statically dead branches
//! and operands are skipped, as code generation drops them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::{operands, value_errors, ValidationIssue};
use crate::compiler::constants;
use crate::diagnostics::Span;
use crate::models::{
    child_exprs, child_exprs_mut, AssignmentTarget, Contract, ExprKind, Expression, Function,
    LocatedStatement, Path, Statement,
};
use crate::operators::BinaryOperator;
use crate::types::ArkType;

/// The literal values an expression may take on the paths walked; `None` when it may take any.
type Values = Option<BTreeSet<String>>;

/// The values each local or parameter path may hold, such as `x`, `k[1]` or `p.amount`, where
/// they are known.
type Known = BTreeMap<String, BTreeSet<String>>;

// LIMITATION: a binding keeps up to 8 possible values and may take any beyond them, so a bad one
// among more alternatives goes unchecked; raise it if contracts pass builtins more alternatives.
const MAX_VALUES: usize = 8;

fn capped(values: BTreeSet<String>) -> Values {
    (values.len() <= MAX_VALUES).then_some(values)
}

fn one(value: &str) -> Values {
    Some(BTreeSet::from([value.to_string()]))
}

/// The value `values` holds when it holds exactly one.
fn single(values: &Values) -> Option<&str> {
    let values = values.as_ref().filter(|values| values.len() == 1)?;
    values.iter().next().map(String::as_str)
}

/// Report each builtin operand value that some path of a function makes known and that its
/// checks reject.
pub(super) fn check_values(contract: &Contract, issues: &mut Vec<ValidationIssue>) {
    let mut walk = Walk {
        contract,
        returns: HashMap::new(),
        at: None,
        errors: Vec::new(),
    };
    for function in contract
        .functions
        .iter()
        .filter(|f| !f.is_imported() && f.has_body)
    {
        walk.call(function, Known::new());
    }
    let mut seen = HashSet::new();
    for issue in walk.errors {
        if seen.insert((issue.kind.to_string(), issue.span)) {
            issues.push(issue);
        }
    }
}

/// What is known at a point of a walk.
#[derive(Clone, Default)]
struct Env {
    known: Known,
    /// Each `for (i, item) in array` element binding, and the element of `array` it reads at
    /// each use.
    aliases: BTreeMap<String, String>,
}

impl Env {
    /// The key `path` reads, through the element an alias names.
    fn key(&self, path: &Path) -> String {
        let key = path.key();
        match self.aliases.get(&path.root) {
            Some(element) => format!("{element}{}", &key[path.root.len()..]),
            None => key,
        }
    }

    fn get(&self, key: &str) -> Values {
        self.known.get(key).cloned()
    }

    /// Forget what is known of `path` and its elements and fields.
    fn forget(&mut self, path: &str) {
        self.known.retain(|key, _| !within(key, path));
    }

    /// `path` now holds `values`, keyed relative to it.
    fn assign(&mut self, path: &str, values: &[(String, BTreeSet<String>)]) {
        self.forget(path);
        let values = values
            .iter()
            .map(|(k, v)| (format!("{path}{k}"), v.clone()));
        self.known.extend(values);
    }

    /// `path` may now hold `values`, keyed relative to it, or what it held.
    fn assign_either(&mut self, path: &str, values: &[(String, BTreeSet<String>)]) {
        let values: BTreeMap<_, _> = values
            .iter()
            .map(|(k, v)| (format!("{path}{k}"), v))
            .collect();
        self.known.retain(|key, old| {
            !within(key, path)
                || values.get(key).is_some_and(|new| {
                    old.extend(new.iter().cloned());
                    old.len() <= MAX_VALUES
                })
        });
    }

    /// What `self` or `other` may hold, after paths that rejoin.
    fn join(&mut self, other: &Env) {
        self.known.retain(|key, values| {
            other.known.get(key).is_some_and(|others| {
                values.extend(others.iter().cloned());
                values.len() <= MAX_VALUES
            })
        });
    }
}

/// Whether `key` is `path` or one of its elements or fields.
fn within(key: &str, path: &str) -> bool {
    key.strip_prefix(path)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['[', '.']))
}

struct Walk<'a> {
    contract: &'a Contract,
    /// The values each helper may return for each set of parameter values it was walked with.
    returns: HashMap<(String, Known), Values>,
    /// The outermost call into an imported helper, whose spans index another file.
    at: Option<Span>,
    errors: Vec<ValidationIssue>,
}

impl Walk<'_> {
    /// Walk `function` with the values its parameters may hold, once for each set of them, and
    /// return the values it may return.
    fn call(&mut self, function: &Function, known: Known) -> Values {
        let key = (function.name.clone(), known.clone());
        if let Some(values) = self.returns.get(&key) {
            return values.clone();
        }
        let mut env = Env {
            known,
            aliases: BTreeMap::new(),
        };
        let mut returns = Vec::new();
        self.statements(&function.statements, &mut env, &mut returns);
        let values = returns
            .into_iter()
            .try_fold(BTreeSet::new(), |mut all, values| {
                all.extend(values?);
                Some(all)
            })
            .filter(|all| !all.is_empty())
            .and_then(capped);
        self.returns.insert(key, values.clone());
        values
    }

    /// Walk the helper a call names with its arguments, each evaluated once, and return the
    /// values it may return.
    fn call_site(&mut self, name: &str, args: &[Expression], span: Span, env: &Env) -> Values {
        let contract = self.contract;
        let Some(helper) = contract.functions.iter().find(|f| f.name == name) else {
            for arg in args {
                self.eval(arg, env);
            }
            return None;
        };
        let mut parameters = Known::new();
        for (parameter, arg) in helper.parameters.iter().zip(args) {
            let bound = self.bind(arg, env);
            let bound = bound
                .into_iter()
                .map(|(k, v)| (format!("{}{k}", parameter.name), v));
            parameters.extend(bound);
        }
        let outer = self.at;
        if helper.is_imported() {
            self.at.get_or_insert(span);
        }
        let values = self.call(helper, parameters);
        self.at = outer;
        values
    }

    /// Walk `statements`, collecting the values each `return` may return, and tell whether
    /// every path through them returns.
    fn statements(
        &mut self,
        statements: &[LocatedStatement],
        env: &mut Env,
        returns: &mut Vec<Values>,
    ) -> bool {
        statements
            .iter()
            .any(|statement| self.statement(&statement.statement, env, returns))
    }

    fn statement(
        &mut self,
        statement: &Statement,
        env: &mut Env,
        returns: &mut Vec<Values>,
    ) -> bool {
        match statement {
            Statement::Call(value) | Statement::Require(value) => {
                self.eval(value, env);
            }
            Statement::Return(value) => {
                if let Some(value) = value {
                    let values = self.eval(value, env);
                    returns.push(values);
                }
                return true;
            }
            Statement::LetBinding { name, value, .. } => {
                let bound = self.bind(value, env);
                env.assign(name, &bound);
            }
            Statement::Declaration { name, .. } => env.forget(name),
            Statement::VarAssign { target, value } => self.assign(target, value, env),
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => {
                let else_body = else_body.as_deref().unwrap_or_default();
                let condition = self.eval(condition, env);
                return match single(&condition) {
                    Some("true") => self.statements(then_body, env, returns),
                    Some("false") => self.statements(else_body, env, returns),
                    _ => {
                        let mut other = env.clone();
                        let then = self.statements(then_body, env, returns);
                        let otherwise = self.statements(else_body, &mut other, returns);
                        // A path that returns does not reach what follows.
                        match (then, otherwise) {
                            (true, _) => *env = other,
                            (false, true) => {}
                            (false, false) => env.join(&other),
                        }
                        then && otherwise
                    }
                };
            }
            Statement::ForCount { count, body } => {
                let count = self.eval(count, env);
                let count = single(&count).and_then(|count| count.parse().ok());
                for _ in 0..count.unwrap_or(1) {
                    if self.statements(body, env, returns) {
                        return true;
                    }
                }
            }
            Statement::ForRange {
                index_var,
                start,
                end,
                body,
            } => {
                let (start, end) = (self.eval(start, env), self.eval(end, env));
                let bound = |values: &Values| single(values).and_then(|v| v.parse::<usize>().ok());
                let indexes: Vec<_> = match (bound(&start), bound(&end)) {
                    (Some(start), Some(end)) => (start..end).map(Some).collect(),
                    _ => vec![None],
                };
                for index in indexes {
                    let index = index.map(|index| (String::new(), [index.to_string()].into()));
                    env.assign(index_var, &Vec::from_iter(index));
                    if self.statements(body, env, returns) {
                        return true;
                    }
                }
            }
            Statement::ForIn {
                index_var,
                value_var,
                iterable,
                body,
            } => {
                // The element binding reads the array's element at each use; a computed array
                // is bound once, where nothing writes to it.
                let array = match &iterable.kind {
                    ExprKind::Name(path) => env.key(path),
                    _ => {
                        let hidden = format!("$iterable:{}", iterable.span.start);
                        let bound = self.bind(iterable, env);
                        env.assign(&hidden, &bound);
                        hidden
                    }
                };
                let length = match &iterable.ty {
                    ArkType::Array(_, length) => *length,
                    _ => 1,
                };
                let mut returned = false;
                for index in 0..length {
                    env.assign(index_var, &[(String::new(), [index.to_string()].into())]);
                    env.aliases
                        .insert(value_var.clone(), format!("{array}[{index}]"));
                    returned = self.statements(body, env, returns);
                    if returned {
                        break;
                    }
                }
                env.aliases.remove(value_var);
                return returned;
            }
        }
        false
    }

    /// Assign `value`, evaluated once, to `target`: an element at one known index replaces only
    /// that element, one at several may be any of them, and one at an unknown index or through
    /// a computed access may be any element of the binding.
    fn assign(&mut self, target: &AssignmentTarget, value: &Expression, env: &mut Env) {
        let bound = self.bind(value, env);
        let (root, targets) = match target {
            AssignmentTarget::Binding(path) => (env.key(path), Some(vec![env.key(path)])),
            AssignmentTarget::ArrayIndex { array, index } => {
                let array = env.key(array);
                let indexes = self.eval(index, env);
                let targets = indexes.map(|indexes| {
                    let element = |index: &String| format!("{array}[{index}]");
                    indexes.iter().map(element).collect()
                });
                (array, targets)
            }
            AssignmentTarget::Access(access) => {
                self.eval(access, env);
                let path = access.binding_path().map(|p| env.key(&p));
                let target = access.static_path().map(|p| vec![env.key(&p)]);
                (path.unwrap_or_default(), target)
            }
        };
        match targets.as_deref() {
            Some([target]) => env.assign(target, &bound),
            Some(targets) => targets.iter().for_each(|t| env.assign_either(t, &bound)),
            None => env.forget(&root),
        }
    }

    /// The values `value` may give a binding, keyed relative to it element by element and field
    /// by field, its expressions each evaluated once.
    fn bind(&mut self, value: &Expression, env: &Env) -> Vec<(String, BTreeSet<String>)> {
        match &value.kind {
            ExprKind::ArrayLiteral(elements) => {
                let mut bound = Vec::new();
                for (index, element) in elements.iter().enumerate() {
                    let element = self.bind(element, env);
                    bound.extend(
                        element
                            .into_iter()
                            .map(|(k, v)| (format!("[{index}]{k}"), v)),
                    );
                }
                bound
            }
            ExprKind::StructLiteral { fields, .. } => {
                let mut bound = Vec::new();
                for (field, value) in fields {
                    let value = self.bind(value, env);
                    bound.extend(value.into_iter().map(|(k, v)| (format!(".{field}{k}"), v)));
                }
                bound
            }
            ExprKind::Name(path) => {
                let source = env.key(path);
                (env.known.iter())
                    .filter(|(key, _)| within(key, &source))
                    .map(|(key, values)| (key[source.len()..].to_string(), values.clone()))
                    .collect()
            }
            _ => Vec::from_iter(self.eval(value, env).map(|values| (String::new(), values))),
        }
    }

    /// Check the builtins `expression` evaluates on the live paths, each subexpression once,
    /// and return the values it may take.
    fn eval(&mut self, expression: &Expression, env: &Env) -> Values {
        match &expression.kind {
            ExprKind::Literal(value) => one(value),
            ExprKind::Name(path) => env.get(&env.key(path)),
            ExprKind::Call { name, args, .. } => self.call_site(name, args, expression.span, env),
            ExprKind::BinaryOp { left, op, right }
                if matches!(op, BinaryOperator::And | BinaryOperator::Or) =>
            {
                let decisive = (*op == BinaryOperator::Or).to_string();
                let left = self.eval(left, env);
                // The right operand never runs when the left one decides.
                if single(&left) == Some(decisive.as_str()) {
                    return left;
                }
                let right = self.eval(right, env);
                let mut values = BTreeSet::new();
                for value in left? {
                    match value == decisive {
                        true => {
                            values.insert(value);
                        }
                        false => values.extend(right.clone()?),
                    }
                }
                capped(values)
            }
            _ => {
                let operands: Vec<Values> = child_exprs(expression)
                    .into_iter()
                    .map(|child| self.eval(child, env))
                    .collect();
                if operands::operands(expression).is_some() {
                    self.check(expression, &operands);
                }
                self.fold(expression, &operands, env)
            }
        }
    }

    /// Check builtin `expression` with each value each of its `operands` may take.
    fn check(&mut self, expression: &Expression, operands: &[Values]) {
        for (index, values) in operands.iter().enumerate() {
            for value in values.iter().flatten() {
                let mut checked = expression.clone();
                child_exprs_mut(&mut checked)[index].kind = ExprKind::Literal(value.clone());
                for issue in value_errors(&checked) {
                    let span = self.at.or(issue.span);
                    self.errors.push(ValidationIssue { span, ..issue });
                }
            }
        }
    }

    /// The values an operator or element read may take, from those its `operands` may.
    fn fold(&self, expression: &Expression, operands: &[Values], env: &Env) -> Values {
        let literal =
            |value: &String| Box::new(expression.with_kind(ExprKind::Literal(value.clone())));
        let evaluate =
            |kind| constants::evaluate(&expression.with_kind(kind), &mut constants::no_names).ok();
        let mut values = BTreeSet::new();
        match (&expression.kind, operands) {
            (ExprKind::Unary { op, .. }, [Some(operand)]) => {
                for value in operand {
                    let value = literal(value);
                    values.insert(evaluate(ExprKind::Unary { op: *op, value })?);
                }
            }
            (ExprKind::BinaryOp { op, .. }, [Some(left), Some(right)]) => {
                for (left, right) in left.iter().flat_map(|l| right.iter().map(move |r| (l, r))) {
                    let (left, right) = (literal(left), literal(right));
                    values.insert(evaluate(ExprKind::BinaryOp {
                        left,
                        op: *op,
                        right,
                    })?);
                }
            }
            (ExprKind::ArrayIndex { array, .. }, [Some(indexes)]) => {
                let array = env.key(array);
                for index in indexes {
                    values.extend(env.get(&format!("{array}[{index}]"))?);
                }
            }
            (ExprKind::IndexAccess { .. } | ExprKind::FieldAccess { .. }, _) => {
                return env.get(&env.key(&expression.static_path()?));
            }
            _ => return None,
        }
        capped(values)
    }
}
