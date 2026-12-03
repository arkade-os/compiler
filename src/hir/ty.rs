//! The types of HIR values. A struct is its definition, so two structs of one name in two files
//! are two types; `pubkey` is a type of its own that converts to and from `bytes`.

use super::body::{ArrayLen, Expr, Res, Type};
use super::{DefId, Program};
use crate::models::{self, ArraySize, TypeName};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ty {
    Signature,
    Bytes,
    Pubkey,
    Bytes20,
    Bytes32,
    Int,
    Bool,
    AssetGroup,
    Array(Box<Ty>, usize),
    /// A struct a contract file declares.
    Struct(DefId),
    /// A struct the language defines, such as `AssetId`.
    Builtin(String),
    /// No value: the result of a function without one.
    Void,
    /// Not known: an error, or a type typing cannot tell yet.
    Unknown,
}

impl Ty {
    /// The type a builtin name spells, such as `int`, `pubkey[2]` or `AssetId`.
    pub(crate) fn parse(name: &str) -> Ty {
        match TypeName::parse(name) {
            TypeName::Array(element, ArraySize::Fixed(len)) => {
                Ty::Array(Box::new(Ty::parse(&element.to_string())), len)
            }
            TypeName::Array(..) => Ty::Unknown,
            TypeName::Named(name) => match name.as_str() {
                "signature" => Ty::Signature,
                "bytes" => Ty::Bytes,
                "pubkey" => Ty::Pubkey,
                "bytes20" => Ty::Bytes20,
                "bytes32" => Ty::Bytes32,
                "int" => Ty::Int,
                "bool" => Ty::Bool,
                "AssetGroup" => Ty::AssetGroup,
                name if models::is_builtin_struct(name) => Ty::Builtin(name.to_string()),
                _ => Ty::Unknown,
            },
        }
    }

    /// Whether the type widens to `bytes`: it can be concatenated with `+` and compared or
    /// bound to `bytes`, but never to another sized type.
    pub(crate) fn is_bytes_like(&self) -> bool {
        matches!(
            self,
            Ty::Bytes | Ty::Pubkey | Ty::Bytes20 | Ty::Bytes32 | Ty::Signature
        )
    }

    /// Whether the type is known down to its array elements.
    pub(crate) fn is_resolved(&self) -> bool {
        match self {
            Ty::Array(element, _) => element.is_resolved(),
            ty => *ty != Ty::Unknown,
        }
    }

    pub(crate) fn element(&self) -> Ty {
        match self {
            Ty::Array(element, _) => (**element).clone(),
            _ => Ty::Unknown,
        }
    }

    /// The width a sized bytes type has.
    pub(crate) fn width(&self) -> Option<usize> {
        match self {
            Ty::Bytes20 => Some(20),
            Ty::Bytes32 => Some(32),
            _ => None,
        }
    }

    pub(crate) fn of_width(width: Option<usize>) -> Ty {
        match width {
            Some(20) => Ty::Bytes20,
            Some(32) => Ty::Bytes32,
            _ => Ty::Bytes,
        }
    }
}

impl Program {
    /// The type `ty`, written in source, denotes.
    pub(crate) fn ty(&self, ty: &Type) -> Ty {
        match ty {
            Type::Builtin(name) => Ty::parse(name),
            Type::Struct(Res::Def(def)) => Ty::Struct(*def),
            Type::Struct(_) => Ty::Unknown,
            Type::Array(element, len) => {
                let len = match len {
                    ArrayLen::Fixed(len) => Some(*len),
                    ArrayLen::Const(Res::Def(constant)) => self.constant_len(*constant),
                    ArrayLen::Const(_) => None,
                };
                len.map_or(Ty::Unknown, |len| {
                    Ty::Array(Box::new(self.ty(element)), len)
                })
            }
        }
    }

    /// The type `def`, a parameter, field or constant, declares, or a function's result.
    pub(crate) fn def_ty(&self, def: DefId) -> Ty {
        self.types.get(&def).map_or(Ty::Unknown, |ty| self.ty(ty))
    }

    /// The type of `field` in a value of type `ty`.
    pub(crate) fn field_ty(&self, ty: &Ty, field: &str) -> Ty {
        match ty {
            Ty::Struct(def) => {
                let field = self.member(*def, super::DefKind::Field, field);
                field.map_or(Ty::Unknown, |field| self.def_ty(field))
            }
            Ty::Builtin(name) => models::builtin_struct_fields(name)
                .and_then(|fields| fields.iter().find(|(name, _)| *name == field))
                .map_or(Ty::Unknown, |(_, ty)| Ty::parse(ty)),
            _ => Ty::Unknown,
        }
    }

    /// The type `constant` reads as: its literal value's, as an integer, boolean or sized bytes,
    /// or else the type it declares.
    pub(crate) fn constant_ty(&self, constant: DefId) -> Ty {
        match self.constant_literal(constant) {
            Some("true" | "false") => Ty::Bool,
            Some(value) if value.starts_with("0x") => Ty::of_width(Some((value.len() - 2) / 2)),
            Some(_) => Ty::Int,
            None => self.def_ty(constant),
        }
    }

    /// The value of the integer constant `constant`, once the parser has folded it.
    fn constant_len(&self, constant: DefId) -> Option<usize> {
        self.constant_literal(constant)?.parse().ok()
    }

    /// The literal value of `constant`, once the parser has folded it.
    fn constant_literal(&self, constant: DefId) -> Option<&str> {
        let (body, _) = self.bodies.get(&constant)?;
        let super::body::Root::Value(value) = body.root else {
            return None;
        };
        match &body.exprs[value] {
            Expr::Literal(value) => Some(value),
            _ => None,
        }
    }
}
