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

/// An array length; every one in an artifact is `Fixed`.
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

/// The type of an Arkade value. `Void` and `Unknown` come only from typing; every other
/// variant can be declared in source.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ArkType {
    /// 64-byte Schnorr signature
    Signature,
    /// Arbitrary-length byte array; `pubkey` is an alias
    Bytes,
    /// 20-byte array (e.g., HASH160 output)
    Bytes20,
    /// 32-byte array (e.g., SHA256 output, txid)
    Bytes32,
    /// Standard Bitcoin script integer (CScriptNum, variable-length LE)
    Int,
    /// Boolean: empty is false and 0x01 is true, the only encodings a witness may use
    Bool,
    /// Position of an asset group in the transaction's asset packet
    AssetGroup,

    /// Homogeneous fixed-size array (e.g., `pubkey[3]`)
    Array(Box<ArkType>, usize),
    /// A struct by name, user-defined or built in such as `AssetId`.
    Struct(String),

    /// No stack value: a call to a function without a result.
    Void,

    /// Not resolved; the validator reports the expression.
    Unknown,
}

impl ArkType {
    /// Whether the type widens to `bytes`: it can be concatenated with `+` and compared or
    /// bound to `bytes`, but never to another sized type.
    pub(crate) fn is_bytes_like(&self) -> bool {
        matches!(
            self,
            ArkType::Bytes | ArkType::Bytes20 | ArkType::Bytes32 | ArkType::Signature
        )
    }

    pub(crate) fn accepts(&self, actual: &ArkType) -> bool {
        self == actual
            || *self == ArkType::Bytes && actual.is_bytes_like()
            || matches!(
                (self, actual),
                (ArkType::Array(expected, expected_len), ArkType::Array(actual, actual_len))
                    if expected_len == actual_len && expected.accepts(actual)
            )
    }

    /// Parse from a grammar `data_type` string (e.g., `"pubkey"`, `"bytes32[4]"`).
    pub fn parse(s: &str) -> ArkType {
        TypeName::parse(s).ark_type()
    }

    pub(crate) fn from_name(s: &str) -> ArkType {
        match s {
            "signature" => ArkType::Signature,
            "bytes" | "pubkey" => ArkType::Bytes,
            "bytes20" => ArkType::Bytes20,
            "bytes32" => ArkType::Bytes32,
            "int" => ArkType::Int,
            "bool" => ArkType::Bool,
            "AssetGroup" => ArkType::AssetGroup,
            _ if !s.is_empty() => ArkType::Struct(s.to_string()),
            _ => ArkType::Unknown,
        }
    }

    /// Wire encoding in leaf `witness` output. A stable identifier: client generators switch on
    /// it to pick a serializer.
    pub fn encoding(&self) -> &'static str {
        match self {
            ArkType::Signature => "schnorr-64",
            ArkType::Bytes => "raw",
            ArkType::Bytes20 => "raw-20",
            ArkType::Bytes32 => "raw-32",
            ArkType::Int => "scriptnum",
            ArkType::Bool => "scriptnum",
            ArkType::AssetGroup => "scriptnum",
            ArkType::Array(..) => "array",
            ArkType::Struct(..) => "struct",
            ArkType::Void => "void",
            ArkType::Unknown => "unknown",
        }
    }

    /// Canonical string form matching Arkade Language syntax.
    pub fn as_str(&self) -> String {
        match self {
            ArkType::Signature => "signature".to_string(),
            ArkType::Bytes => "bytes".to_string(),
            ArkType::Bytes20 => "bytes20".to_string(),
            ArkType::Bytes32 => "bytes32".to_string(),
            ArkType::Int => "int".to_string(),
            ArkType::Bool => "bool".to_string(),
            ArkType::AssetGroup => "AssetGroup".to_string(),
            ArkType::Array(..) => TypeName::from(self).to_string(),
            ArkType::Struct(name) => name.clone(),
            ArkType::Void => "void".to_string(),
            ArkType::Unknown => "unknown".to_string(),
        }
    }
}

impl From<&ArkType> for TypeName {
    fn from(ty: &ArkType) -> Self {
        match ty {
            ArkType::Array(element, length) => TypeName::array((&**element).into(), *length),
            _ => TypeName::Named(ty.as_str()),
        }
    }
}

impl TypeName {
    pub fn ark_type(&self) -> ArkType {
        match self {
            TypeName::Named(name) => ArkType::from_name(name),
            TypeName::Array(element, ArraySize::Fixed(length)) => {
                ArkType::Array(Box::new(element.ark_type()), *length)
            }
            TypeName::Array(_, ArraySize::Const(_)) => ArkType::Unknown,
        }
    }
}

/// Whether the type is known down to its array elements.
pub(crate) fn is_resolved(ty: &ArkType) -> bool {
    match ty {
        ArkType::Array(element, _) => is_resolved(element),
        ty => *ty != ArkType::Unknown,
    }
}

pub(crate) fn bytes_of_width(width: Option<usize>) -> ArkType {
    match width {
        Some(20) => ArkType::Bytes20,
        Some(32) => ArkType::Bytes32,
        _ => ArkType::Bytes,
    }
}

/// One step into a value: a struct field or a constant array index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Segment {
    Field(String),
    Index(usize),
}

/// A binding and the struct fields and constant array elements read through it,
/// as in `s.inner.x` or `ps[0].x`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Path {
    pub root: String,
    pub segments: Vec<Segment>,
}

impl Path {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            segments: Vec::new(),
        }
    }

    /// The path a dotted name spells, field by field.
    pub fn from_key(key: &str) -> Self {
        let mut parts = key.split('.');
        Self {
            root: parts.next().unwrap_or_default().to_string(),
            segments: parts
                .map(|field| Segment::Field(field.to_string()))
                .collect(),
        }
    }

    /// The scope key and source spelling, such as `ps[0].x`.
    pub fn key(&self) -> String {
        let mut key = self.root.clone();
        for segment in &self.segments {
            match segment {
                Segment::Field(field) => {
                    key.push('.');
                    key.push_str(field);
                }
                Segment::Index(index) => key.push_str(&format!("[{index}]")),
            }
        }
        key
    }

    pub fn field(mut self, field: impl Into<String>) -> Self {
        self.segments.push(Segment::Field(field.into()));
        self
    }

    pub fn index(mut self, index: usize) -> Self {
        self.segments.push(Segment::Index(index));
        self
    }

    /// The path without its last field, and that field.
    pub fn split_last(&self) -> Option<(Path, &str)> {
        let (Segment::Field(last), segments) = self.segments.split_last()? else {
            return None;
        };
        Some((
            Path {
                root: self.root.clone(),
                segments: segments.to_vec(),
            },
            last,
        ))
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

impl From<&str> for Path {
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

/// A path equals a name when it is that bare binding.
impl PartialEq<str> for Path {
    fn eq(&self, name: &str) -> bool {
        self.segments.is_empty() && self.root == name
    }
}
