//! Constant evaluation: the value of each `const`, reading the constants it names through their
//! definitions, so a library's constant needs no renaming to be read in another file. The
//! arithmetic is `language::constants`', which code generation folds with.

use std::collections::HashMap;
use std::result;

use crate::front::program::body::{Body, Expr, ExprId, Place, Res, Root, TypeRef};
use crate::front::program::{Binding, DefId, DefKind, Derived, Literal, Program};
use crate::front::syntax::ast::Segment;
use crate::language::constants::{self, ConstantError};
use crate::language::types::TypeName;
use crate::support::arena::Arena;

type Result<T> = result::Result<T, ConstantError>;

/// The value of each of `constants` in `program`, or the error evaluating it, reading the values
/// `program` already holds for the constants they name.
pub(crate) fn evaluate(
    program: &Program,
    constants: impl IntoIterator<Item = DefId>,
) -> HashMap<DefId, Result<String>> {
    let mut evaluator = Evaluator {
        program,
        derived: None,
        values: HashMap::new(),
        active: Vec::new(),
    };
    for constant in constants {
        // The error is kept in `values`.
        let _ = evaluator.value(constant);
    }
    evaluator.values
}

/// The value of `expr`, one of `exprs` built from literals, constants and operators.
pub(crate) fn evaluate_expr(
    program: &Program,
    exprs: &Arena<Expr>,
    expr: ExprId,
) -> Result<String> {
    evaluate_in(program, None, exprs, expr)
}

/// [`evaluate_expr`] in `derived`, where a parameter it binds to a value reads as that value.
pub(crate) fn evaluate_in(
    program: &Program,
    derived: Option<&Derived>,
    exprs: &Arena<Expr>,
    expr: ExprId,
) -> Result<String> {
    let mut evaluator = Evaluator {
        program,
        derived,
        values: HashMap::new(),
        active: Vec::new(),
    };
    // An operand that is no constant has no kind to check; whether it is read is `evaluate`'s.
    if let Err(
        error @ (ConstantError::RequiresBool { .. }
        | ConstantError::RequiresSameType { .. }
        | ConstantError::ExpectedInteger),
    ) = evaluator.expr_type(exprs, expr)
    {
        return Err(error);
    }
    evaluator.evaluate(exprs, expr)
}

/// The expressions `expr` evaluates. A tunnel policy field that folds is its value, so its
/// operands are left out.
pub(crate) fn evaluated_operands(program: &Program, body: &Body, expr: ExprId) -> Vec<ExprId> {
    let mut operands = body.exprs[expr].children();
    if let Expr::Tunnel { policy, .. } = &body.exprs[expr] {
        let folds = |field: &ExprId| evaluate_expr(program, &body.exprs, *field).is_ok();
        operands.retain(|operand| !policy.contains(operand) || !folds(operand));
    }
    operands
}

struct Evaluator<'a> {
    program: &'a Program,
    derived: Option<&'a Derived>,
    values: HashMap<DefId, Result<String>>,
    /// The constants being evaluated, outermost first.
    active: Vec<DefId>,
}

impl<'a> Evaluator<'a> {
    fn value(&mut self, constant: DefId) -> Result<String> {
        let known = self.program.constants.get(&constant);
        if let Some(value) = known.or_else(|| self.values.get(&constant)) {
            return value.clone();
        }
        let name = self.program.defs[constant].name.clone();
        if self.active.contains(&constant) {
            return Err(ConstantError::Cyclic { name });
        }
        // Recursive evaluation is bounded; use an iterative traversal for deeper expressions.
        if self.active.len() >= 128 {
            return Err(ConstantError::TooDeep);
        }
        let Some((body, _)) = self.program.bodies.get(&constant) else {
            return Err(ConstantError::UnknownConstant { name });
        };
        let Root::Value(value) = body.root else {
            return Err(ConstantError::NotConstantExpression);
        };
        self.active.push(constant);
        // A nested failure already names the constant it came from; keep that one name.
        let result = self
            .expr_type(&body.exprs, value)
            .and_then(|_| self.evaluate(&body.exprs, value))
            .map_err(|error| match error {
                ConstantError::InConstant { .. } | ConstantError::InvalidLiteral { .. } => error,
                _ => ConstantError::InConstant {
                    name: name.clone(),
                    error: Box::new(error),
                },
            });
        self.active.pop();
        let declared = match self.program.declared_types.get(&constant) {
            Some(TypeRef::Builtin(declared)) => Some(declared.as_str()),
            _ => None,
        };
        let result = result.and_then(|value| match constants::fits(declared, &value) {
            true => Ok(value),
            false => Err(ConstantError::InvalidLiteral {
                name,
                ty: TypeName::Named(declared.unwrap_or_default().to_string()),
            }),
        });
        self.values.insert(constant, result.clone());
        result
    }

    /// The value of the constant, or of the scalar of a literal the instance binds a parameter
    /// to, `expr` reads.
    fn read(&mut self, exprs: &Arena<Expr>, expr: ExprId) -> Result<String> {
        if let Some(value) = self.bound(exprs, expr).and_then(Literal::scalar) {
            return Ok(value.to_string());
        }
        let constant = self.constant(exprs, expr)?;
        self.value(constant)
    }

    /// The part of a literal the instance binds a parameter to that `expr` reads, through
    /// constant indexes and fields.
    fn bound(&mut self, exprs: &Arena<Expr>, expr: ExprId) -> Option<&'a Literal> {
        let mut index = |index: ExprId| {
            let index = self.evaluate(exprs, index).ok()?.parse().ok();
            index.map(Segment::Index)
        };
        match &exprs[expr] {
            Expr::Path(place) => self.bound_place(place),
            Expr::ArrayIndex { array, index: at } => {
                let segment = index(*at)?;
                self.bound_place(array)?.part(&segment)
            }
            Expr::IndexAccess { value, index: at } => {
                let segment = index(*at)?;
                self.bound(exprs, *value)?.part(&segment)
            }
            Expr::FieldAccess { value, field } => {
                let field = Segment::Field(field.clone());
                self.bound(exprs, *value)?.part(&field)
            }
            _ => None,
        }
    }

    /// The part of a literal the instance binds a parameter to that `place` reads.
    fn bound_place(&self, place: &Place) -> Option<&'a Literal> {
        let Res::Def(def) = place.res else {
            return None;
        };
        let Binding::Value(literal) = self.derived?.bindings.get(&def)? else {
            return None;
        };
        match literal.follow(&place.segments) {
            (part, followed) if followed == place.segments.len() => Some(part),
            _ => None,
        }
    }

    /// The constant `place` reads, or the error naming what it reads instead.
    fn constant(&self, exprs: &Arena<Expr>, expr: ExprId) -> Result<DefId> {
        let Expr::Path(place) = &exprs[expr] else {
            return Err(ConstantError::NotConstantExpression);
        };
        let name = match place.res {
            Res::Def(def) if self.program.defs[def].kind == DefKind::Constant => {
                if place.segments.is_empty() {
                    return Ok(def);
                }
                self.program.defs[def].name.clone()
            }
            Res::Def(def) => self.program.defs[def].name.clone(),
            Res::Local(_) => place.written.root.clone(),
            Res::Operator(_) | Res::Err => place.written.key(),
        };
        Err(ConstantError::UnknownConstant { name })
    }

    /// Type-check the operands `evaluate` short-circuits past, without evaluating arithmetic.
    fn expr_type(&mut self, exprs: &Arena<Expr>, expr: ExprId) -> Result<&'static str> {
        match &exprs[expr] {
            Expr::Literal(text) => Ok(constants::literal_type(text)),
            Expr::Path(_)
            | Expr::ArrayIndex { .. }
            | Expr::IndexAccess { .. }
            | Expr::FieldAccess { .. } => Ok(constants::literal_type(&self.read(exprs, expr)?)),
            Expr::Unary { op, value } => constants::unary_type(*op, self.expr_type(exprs, *value)?),
            Expr::BinaryOp { left, op, right } => {
                let left = self.expr_type(exprs, *left)?;
                constants::binary_type(left, *op, self.expr_type(exprs, *right)?)
            }
            _ => Err(ConstantError::NotConstantExpression),
        }
    }

    fn evaluate(&mut self, exprs: &Arena<Expr>, expr: ExprId) -> Result<String> {
        match &exprs[expr] {
            Expr::Literal(text) => Ok(text.clone()),
            Expr::Path(_)
            | Expr::ArrayIndex { .. }
            | Expr::IndexAccess { .. }
            | Expr::FieldAccess { .. } => self.read(exprs, expr),
            Expr::Unary { op, value } => constants::fold_unary(*op, self.evaluate(exprs, *value)?),
            Expr::BinaryOp { left, op, right } => {
                let left = self.evaluate(exprs, *left)?;
                match constants::short_circuit(&left, *op) {
                    Some(value) => value,
                    None => constants::fold_binary(left, *op, self.evaluate(exprs, *right)?),
                }
            }
            _ => Err(ConstantError::NotConstantExpression),
        }
    }
}
