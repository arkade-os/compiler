//! Declared types as source spells them, and the builtin types and structs.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A declared type as written: a builtin or struct name such as `pubkey`, or a
/// fixed-size array of one such as `int[3]` or `int[N]`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TypeName {
    Named(String),
    Array(Box<TypeName>, ArraySize),
}

/// An array length; constant folding resolves every `Const` to `Fixed`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArraySize {
    Fixed(usize),
    Const(String),
}

impl ArraySize {
    /// A length literal, or the constant that names one. A literal drops its `_` digit separators;
    /// a constant name starts with a letter, so dropping its underscores never makes a number.
    pub fn parse(text: &str) -> Self {
        match text.replace('_', "").parse() {
            Ok(length) => ArraySize::Fixed(length),
            Err(_) => ArraySize::Const(text.to_string()),
        }
    }
}

impl TypeName {
    /// The type a declaration spells, such as `bytes32` or `Point[N]`. `T[a][b]` holds `a`
    /// elements of `T[b]`.
    pub fn parse(text: &str) -> Self {
        let Some((base, sizes)) = text.strip_suffix(']').and_then(|ty| ty.split_once('[')) else {
            return TypeName::Named(text.to_string());
        };
        sizes
            .rsplit("][")
            .fold(TypeName::Named(base.to_string()), |element, size| {
                TypeName::Array(Box::new(element), ArraySize::parse(size))
            })
    }

    pub fn array(element: TypeName, length: usize) -> Self {
        TypeName::Array(Box::new(element), ArraySize::Fixed(length))
    }

    /// The element type and length of a resolved array type.
    pub fn array_parts(&self) -> Option<(&TypeName, usize)> {
        match self {
            TypeName::Array(element, ArraySize::Fixed(length)) => Some((element, *length)),
            _ => None,
        }
    }

    /// The builtin or struct name, when this is not an array.
    pub fn name(&self) -> Option<&str> {
        match self {
            TypeName::Named(name) => Some(name),
            TypeName::Array(..) => None,
        }
    }

    /// The name, or an array's element name.
    pub fn base_name(&self) -> &str {
        match self {
            TypeName::Named(name) => name,
            TypeName::Array(element, _) => element.base_name(),
        }
    }

    pub fn is_builtin(&self) -> bool {
        self.name().is_some_and(is_builtin_type)
    }

    pub fn is_builtin_struct(&self) -> bool {
        self.name().is_some_and(is_builtin_struct)
    }
}

impl fmt::Display for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (element, size) = match self {
            TypeName::Named(name) => return f.write_str(name),
            TypeName::Array(element, ArraySize::Fixed(length)) => (element, length.to_string()),
            TypeName::Array(element, ArraySize::Const(name)) => (element, name.clone()),
        };
        // The outer size comes first, after the base name: `int[2][3]` holds two `int[3]`.
        let element = element.to_string();
        let (base, sizes) = element.split_at(element.find('[').unwrap_or(element.len()));
        write!(f, "{base}[{size}]{sizes}")
    }
}

impl From<&str> for TypeName {
    fn from(text: &str) -> Self {
        TypeName::parse(text)
    }
}

impl Serialize for TypeName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TypeName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(TypeName::parse(&String::deserialize(deserializer)?))
    }
}

pub fn is_builtin_type(declared_type: &str) -> bool {
    matches!(
        declared_type,
        "pubkey" | "signature" | "bytes" | "bytes20" | "bytes32" | "int" | "bool" | "AssetGroup"
    )
}

/// Native struct fields in source order; producing opcodes push the first field deepest.
pub fn builtin_struct_fields(
    declared_type: &str,
) -> Option<&'static [(&'static str, &'static str)]> {
    match declared_type {
        "AssetId" => Some(&[("txid", "bytes32"), ("gidx", "int")]),
        "Outpoint" => Some(&[("txid", "bytes32"), ("vout", "int")]),
        // An inspected scriptPubKey: witness program, then witness version (-1 for non-witness).
        "ScriptPubKey" => Some(&[("program", "bytes"), ("version", "int")]),
        "AssetEntry" => Some(&[("assetId", "AssetId"), ("amount", "int")]),
        "AssetLookup" => Some(&[("amount", "int"), ("found", "bool")]),
        // Asset group records without the txid, which only a proof input has.
        "AssetGroupInput" | "AssetGroupOutput" => {
            Some(&[("type", "int"), ("index", "int"), ("amount", "int")])
        }
        "ECPoint" => Some(&[("x", "int"), ("y", "int")]),
        // alt_bn128 G2 point; each coordinate is an Fp2 element `c1 * i + c0`.
        "G2Point" => Some(&[
            ("xC1", "int"),
            ("xC0", "int"),
            ("yC1", "int"),
            ("yC0", "int"),
        ]),
        _ => None,
    }
}

pub fn is_builtin_struct(declared_type: &str) -> bool {
    builtin_struct_fields(declared_type).is_some()
}
