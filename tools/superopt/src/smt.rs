//! SMT-LIB terms, one type per sort, so that a formula of the wrong sort does not compile.

use std::fmt;

use num_bigint::{BigInt, Sign};

macro_rules! sort {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// An unknown function of terms of any sorts.
            pub fn call(function: &str, arguments: &[&dyn fmt::Display]) -> Self {
                $name(apply(function, arguments))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

sort!(Int);
sort!(Bool);
sort!(Item);

fn apply<T: fmt::Display>(function: &str, arguments: impl IntoIterator<Item = T>) -> String {
    let arguments: Vec<String> = arguments.into_iter().map(|term| term.to_string()).collect();
    format!("({function} {})", arguments.join(" "))
}

impl Int {
    pub fn literal(value: impl Into<BigInt>) -> Self {
        let value = value.into();
        Int(match value.sign() {
            Sign::Minus => format!("(- {})", value.magnitude()),
            _ => value.to_string(),
        })
    }

    pub fn named(name: &str) -> Self {
        Int(name.to_string())
    }

    /// An unknown function of one integer.
    pub fn of(function: &str, argument: &Int) -> Self {
        Int(apply(function, [argument]))
    }

    pub fn add(&self, other: &Int) -> Self {
        Int(apply("+", [self, other]))
    }

    pub fn sub(&self, other: &Int) -> Self {
        Int(apply("-", [self, other]))
    }

    pub fn mul(&self, other: &Int) -> Self {
        Int(apply("*", [self, other]))
    }

    pub fn neg(&self) -> Self {
        Int(apply("-", [self]))
    }

    pub fn abs(&self) -> Self {
        Int(apply("abs", [self]))
    }

    /// Division that truncates toward zero, as the VM divides.
    pub fn tdiv(&self, other: &Int) -> Self {
        Int(apply("tdiv", [self, other]))
    }

    pub fn ite(condition: &Bool, then: &Int, otherwise: &Int) -> Self {
        Int(format!("(ite {condition} {then} {otherwise})"))
    }

    pub fn equals(&self, other: &Int) -> Bool {
        Bool(apply("=", [self, other]))
    }

    pub fn lt(&self, other: &Int) -> Bool {
        Bool(apply("<", [self, other]))
    }

    pub fn le(&self, other: &Int) -> Bool {
        Bool(apply("<=", [self, other]))
    }

    pub fn gt(&self, other: &Int) -> Bool {
        Bool(apply(">", [self, other]))
    }

    pub fn ge(&self, other: &Int) -> Bool {
        Bool(apply(">=", [self, other]))
    }

    pub fn is(&self, value: i64) -> Bool {
        self.equals(&Int::literal(value))
    }
}

impl Bool {
    pub fn constant(value: bool) -> Self {
        Bool(value.to_string())
    }

    pub fn named(name: &str) -> Self {
        Bool(name.to_string())
    }

    /// An unknown predicate of one integer.
    pub fn of(function: &str, argument: &Int) -> Self {
        Bool(apply(function, [argument]))
    }

    /// An unknown predicate of items.
    pub fn over(function: &str, arguments: &[Item]) -> Self {
        Bool(apply(function, arguments))
    }

    pub fn and<'a>(conditions: impl IntoIterator<Item = &'a Bool>) -> Self {
        Bool(apply("and", conditions))
    }

    pub fn or<'a>(conditions: impl IntoIterator<Item = &'a Bool>) -> Self {
        Bool(apply("or", conditions))
    }

    /// The conjunction, which holds when there are no conditions.
    pub fn all(conditions: &[Bool]) -> Self {
        match conditions {
            [] => Bool::constant(true),
            conditions => Bool::and(conditions),
        }
    }

    pub fn not(&self) -> Self {
        Bool(apply("not", [self]))
    }

    pub fn implies(&self, other: &Bool) -> Self {
        Bool(apply("=>", [self, other]))
    }

    pub fn iff(&self, other: &Bool) -> Self {
        Bool(apply("=", [self, other]))
    }

    /// 1 when the condition holds, else 0.
    pub fn flag(&self) -> Int {
        Int::ite(self, &Int::literal(1), &Int::literal(0))
    }

    pub fn assert(&self) -> String {
        format!("(assert {self})\n")
    }
}

impl Item {
    pub fn named(name: &str) -> Self {
        Item(name.to_string())
    }

    /// The item that encodes a number.
    pub fn enc(number: &Int) -> Self {
        Item(apply("enc", [number]))
    }

    pub fn cat(&self, other: &Item) -> Self {
        Item(apply("cat", [self, other]))
    }

    /// An unknown function of one item.
    pub fn map(&self, function: &str) -> Self {
        Item(apply(function, [self]))
    }

    /// An unknown function of items.
    pub fn over(function: &str, arguments: &[Item]) -> Self {
        Item(apply(function, arguments))
    }

    /// An unknown function of two items.
    pub fn pair(&self, function: &str, other: &Item) -> Self {
        Item(apply(function, [self, other]))
    }

    /// `count` bytes from `begin`.
    pub fn substr(&self, begin: &Int, count: &Int) -> Self {
        Item(format!("(substr {self} {begin} {count})"))
    }

    /// A number in `size` bytes.
    pub fn fixed(number: &Int, size: &Int) -> Self {
        Item(apply("n2b", [number, size]))
    }

    /// The number the bytes encode once redundant top bytes are dropped.
    pub fn number(&self) -> Int {
        Int(apply("b2n", [self]))
    }

    /// An unknown function of one integer.
    pub fn of(function: &str, argument: &Int) -> Self {
        Item(apply(function, [argument]))
    }

    pub fn declare(&self) -> String {
        format!("(declare-const {self} Item)\n")
    }

    pub fn isnum(&self) -> Bool {
        Bool(apply("isnum", [self]))
    }

    pub fn val(&self) -> Int {
        Int(apply("val", [self]))
    }

    pub fn truthy(&self) -> Bool {
        Bool(apply("truthy", [self]))
    }

    pub fn size(&self) -> Int {
        Int(apply("size", [self]))
    }

    pub fn equals(&self, other: &Item) -> Bool {
        Bool(apply("=", [self, other]))
    }
}

/// The size of the item that encodes a number.
pub fn nsize(number: &Int) -> Int {
    Int(apply("nsize", [number]))
}
