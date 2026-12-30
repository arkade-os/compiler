//! The types of HIR values. A struct is its definition, so two structs of one name in two files
//! are two types; `pubkey` is a type of its own that converts to and from `bytes`.

use std::collections::HashMap;

use super::body::{ArrayLen, LocalId, Operator, Place, Res, TypeRef};
use super::{DefId, DefKind, FileId, Program};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Parameter, Segment, StructDefinition};
use crate::language::properties::{group_io_source, GroupProperty};
use crate::language::types::ArkType;
use crate::language::types::{ArraySize, TypeName};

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
                name if ast::is_builtin_struct(name) => Ty::Builtin(name.to_string()),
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
    pub(crate) fn ty(&self, ty: &TypeRef) -> Ty {
        match ty {
            TypeRef::Builtin(name) => Ty::parse(name),
            TypeRef::Struct(Res::Def(def)) => Ty::Struct(*def),
            TypeRef::Struct(_) => Ty::Unknown,
            TypeRef::Array(element, len) => {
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
        self.declared_types
            .get(&def)
            .map_or(Ty::Unknown, |ty| self.ty(ty))
    }

    /// The type of `field` in a value of type `ty`.
    pub(crate) fn field_ty(&self, ty: &Ty, field: &str) -> Ty {
        match ty {
            Ty::Struct(def) => {
                let field = self.member(*def, DefKind::Field, field);
                field.map_or(Ty::Unknown, |field| self.def_ty(field))
            }
            Ty::Builtin(name) => ast::builtin_struct_fields(name)
                .and_then(|fields| fields.iter().find(|(name, _)| *name == field))
                .map_or(Ty::Unknown, |(_, ty)| Ty::parse(ty)),
            _ => Ty::Unknown,
        }
    }

    /// The type of the value `place` reads, given the types of the locals.
    pub(crate) fn place_ty(&self, locals: &HashMap<LocalId, Ty>, place: &Place) -> Ty {
        let mut ty = match place.res {
            Res::Local(local) => locals.get(&local).cloned(),
            // A constant reads as its value, so a sized literal keeps its width.
            Res::Def(def) if self.defs[def].kind == DefKind::Constant => {
                Some(self.constant_ty(def))
            }
            Res::Def(def) if self.defs[def].kind == DefKind::Parameter => Some(self.def_ty(def)),
            Res::Operator(Operator::Key) => Some(Ty::Pubkey),
            Res::Operator(Operator::ExitDelay) => Some(Ty::Int),
            _ => None,
        }
        .unwrap_or(Ty::Unknown);
        let mut segments = place.segments.iter();
        while let Some(segment) = segments.next() {
            ty = match (segment, &ty) {
                (Segment::Index(_), _) => ty.element(),
                // `g.inputs.length`
                (Segment::Field(io), Ty::AssetGroup) if group_io_source(io).is_some() => {
                    match segments.next() {
                        Some(Segment::Field(length)) if length == "length" => Ty::Int,
                        _ => Ty::Unknown,
                    }
                }
                (Segment::Field(field), _) => self.member_ty(&ty, field),
            };
        }
        ty
    }

    /// The type of `field` read from a value of type `ty`: a struct's field, an asset group's
    /// property, or the length of an array or bytes.
    pub(crate) fn member_ty(&self, ty: &Ty, field: &str) -> Ty {
        match ty {
            Ty::AssetGroup => GroupProperty::from_name(field)
                .map_or(Ty::Unknown, |property| Ty::parse(property.value_type())),
            Ty::Array(..) if field == "length" => Ty::Int,
            ty if ty.is_bytes_like() && field == "length" => Ty::Int,
            ty => self.field_ty(ty, field),
        }
    }

    /// `ty` as the AST's typing writes it in `file`: `pubkey` as `bytes`, and a struct by the
    /// name `file` gives it.
    pub(crate) fn ark_type(&self, file: FileId, ty: &Ty) -> ArkType {
        match ty {
            Ty::Signature => ArkType::Signature,
            Ty::Bytes | Ty::Pubkey => ArkType::Bytes,
            Ty::Bytes20 => ArkType::Bytes20,
            Ty::Bytes32 => ArkType::Bytes32,
            Ty::Int => ArkType::Int,
            Ty::Bool => ArkType::Bool,
            Ty::AssetGroup => ArkType::AssetGroup,
            Ty::Array(element, len) => ArkType::Array(Box::new(self.ark_type(file, element)), *len),
            Ty::Struct(def) => {
                let names = &self.files[file].names;
                let local = names
                    .iter()
                    .find(|(_, d)| **d == *def)
                    .map(|(name, _)| name);
                ArkType::Struct(local.unwrap_or(&self.defs[*def].name).clone())
            }
            Ty::Builtin(name) => ArkType::Struct(name.clone()),
            Ty::Void => ArkType::Void,
            Ty::Unknown => ArkType::Unknown,
        }
    }

    /// `written`, a type declared where `ty` resolves it, with array sizes folded and each
    /// struct named as `file` names it.
    pub(crate) fn spelled(&self, file: FileId, written: &TypeName, ty: &Ty) -> TypeName {
        match (written, ty) {
            (TypeName::Array(element, _), Ty::Array(element_ty, len)) => TypeName::Array(
                Box::new(self.spelled(file, element, element_ty)),
                ArraySize::Fixed(*len),
            ),
            (TypeName::Named(_), Ty::Struct(_)) => TypeName::from(&self.ark_type(file, ty)),
            _ => written.clone(),
        }
    }

    /// The constructor parameters of `contract`, typed as `file` names their types.
    pub(crate) fn constructor(&self, file: FileId, contract: DefId) -> Vec<Parameter> {
        let parameters = self.children(contract, DefKind::Parameter);
        parameters.map(|def| self.parameter(file, def)).collect()
    }

    /// Each struct `file` names, by the name it uses.
    pub(crate) fn struct_table(&self, file: FileId) -> Vec<StructDefinition> {
        let names = self.files[file].names.iter();
        let structs = names.filter(|(_, &def)| self.defs[def].kind == DefKind::Struct);
        let structs = structs.map(|(name, &def)| StructDefinition {
            name: name.clone(),
            fields: (self.children(def, DefKind::Field))
                .map(|field| self.parameter(file, field))
                .collect(),
            span: self.defs[def].span,
        });
        structs.collect()
    }

    /// `def`, a constructor parameter or struct field, with its type as `file` names it.
    fn parameter(&self, file: FileId, def: DefId) -> Parameter {
        Parameter {
            name: self.defs[def].name.clone(),
            param_type: self.spelled(file, &self.written_types[&def], &self.def_ty(def)),
            span: self.defs[def].span,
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

    /// The value of the integer constant `constant`.
    fn constant_len(&self, constant: DefId) -> Option<usize> {
        self.constant_literal(constant)?.parse().ok()
    }

    /// The value of `constant`, when it evaluates.
    fn constant_literal(&self, constant: DefId) -> Option<&str> {
        self.constants.get(&constant)?.as_deref().ok()
    }
}
