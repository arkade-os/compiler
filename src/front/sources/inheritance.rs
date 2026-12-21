//! The rules of abstract contracts, checked on a file's HIR once it is added: what an `is`
//! clause may name, how members implement and override each other across a hierarchy, and what
//! binds each base's parameters. An error about another file's member is at this contract's name.

use std::collections::HashMap;
use std::{error, fmt};

use super::{LoadError, LoadFailure};
use crate::diagnostics::{Diagnostic, Span};
use crate::front::constants;
use crate::front::program::body::{Body, Expr, ExprId, Key, Place, Res, Root, TapCheck};
use crate::front::program::ty::Ty;
use crate::front::program::{Base, Binding, DefId, DefKind, FileId, Literal, Program};
use crate::front::syntax::ast;
use crate::front::types::typeck::{self, Types};
use crate::front::Error;
use crate::language::constants::ConstantError;
use crate::language::types::{ArkType, TypeName};
use crate::vm::assembly::Op;
use crate::vm::limits::MAX_ELEMENT_SIZE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InheritanceError {
    OverrideWithoutBase {
        kind: &'static str,
        name: String,
    },
    LibraryExtended {
        name: String,
    },
    NotAbstractBase {
        name: String,
    },
    TestContractExtended {
        name: String,
    },
    TestNameInherited {
        name: String,
        owner: String,
    },
    ExtendedTwice {
        name: String,
    },
    ExtendsItself {
        name: String,
    },
    DuplicateMember {
        kind: &'static str,
        name: String,
    },
    SignatureMismatch(Box<SignatureMismatch>),
    MissingOverride {
        kind: &'static str,
        name: String,
    },
    DeclarationRepeated {
        name: String,
        owner: String,
    },
    NotVirtual {
        kind: &'static str,
        name: String,
        owner: String,
    },
    AmbiguousBody {
        kind: &'static str,
        name: String,
        bases: String,
        contract: String,
    },
    OverrideListMissing {
        kind: &'static str,
        name: String,
        bases: String,
    },
    OverrideListUnneeded {
        kind: &'static str,
        name: String,
    },
    OverrideListExtra {
        kind: &'static str,
        name: String,
        base: String,
        bases: String,
    },
    OverrideListDuplicate {
        kind: &'static str,
        name: String,
        base: String,
    },
    OverrideListIncomplete {
        kind: &'static str,
        name: String,
        base: String,
        bases: String,
    },
    MissingBody {
        kind: &'static str,
        name: String,
        owner: String,
        path: String,
    },
    InheritedNameClash {
        name: String,
        first_kind: &'static str,
        first_owner: String,
        second_kind: &'static str,
        second_owner: String,
    },
    ConstantCollision {
        constant: String,
        kind: &'static str,
        name: String,
        owner: String,
    },
    CaseValueCount {
        expected: usize,
        actual: usize,
    },
    CaseValueSize {
        parameter: String,
    },
    BaseArgumentCount {
        base: String,
        expected: usize,
        actual: usize,
    },
    BaseArgumentNotBindable {
        binder: Binder,
        parameter: String,
    },
    BaseArgumentNotConstant {
        binder: Binder,
        parameter: String,
    },
    BaseArgumentType {
        binder: Binder,
        parameter: String,
        expected: String,
        actual: String,
    },
    BaseArgumentField {
        binder: Binder,
        parameter: String,
        field: String,
        problem: FieldProblem,
    },
    BaseArgumentGidx {
        binder: Binder,
        parameter: String,
        value: String,
    },
    BaseBoundTwice {
        base: String,
    },
    BaseNeverBound {
        base: String,
    },
    InheritedInputShadowed {
        parameter: String,
        kind: &'static str,
        name: String,
        owner: String,
        path: String,
    },
    TweakBaseNotPubkey {
        base: String,
        value: String,
    },
}

/// What is wrong with a field of a struct literal bound to a base parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldProblem {
    Unknown,
    Repeated,
    Missing,
}

/// A member whose signature differs between two contracts of a hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureMismatch {
    kind: &'static str,
    name: String,
    signature: String,
    owner: String,
    expected: String,
    expected_owner: String,
}

impl fmt::Display for InheritanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InheritanceError::OverrideWithoutBase { kind, name } => write!(
                f,
                "{kind} '{name}' is marked `override` but inherits no body or declaration to \
                 override"
            ),
            InheritanceError::LibraryExtended { name } => write!(
                f,
                "library '{name}' cannot be extended; only an abstract contract can"
            ),
            InheritanceError::NotAbstractBase { name } => write!(
                f,
                "contract '{name}' is not abstract; only an abstract contract can be extended, \
                 except by a `test contract`"
            ),
            InheritanceError::TestContractExtended { name } => {
                write!(f, "test contract '{name}' cannot be extended")
            }
            InheritanceError::TestNameInherited { name, owner } => write!(
                f,
                "test function '{name}' has the name of a member inherited from '{owner}', \
                 which it would replace; give the test another name"
            ),
            InheritanceError::ExtendedTwice { name } => write!(f, "'{name}' is extended twice"),
            InheritanceError::ExtendsItself { name } => {
                write!(f, "contract '{name}' cannot extend itself")
            }
            InheritanceError::DuplicateMember { kind, name } => write!(
                f,
                "duplicate {kind} name '{name}'; each {kind} must have a unique name"
            ),
            InheritanceError::SignatureMismatch(mismatch) => {
                let SignatureMismatch {
                    kind,
                    name,
                    signature,
                    owner,
                    expected,
                    expected_owner,
                } = mismatch.as_ref();
                write!(
                    f,
                    "{kind} '{name}' takes {signature} in '{owner}' but {expected} in \
                     '{expected_owner}'"
                )
            }
            InheritanceError::MissingOverride { kind, name } => write!(
                f,
                "{kind} '{name}' overrides an inherited body or declaration; mark it `override`"
            ),
            InheritanceError::DeclarationRepeated { name, owner } => write!(
                f,
                "declaration '{name}' repeats the one inherited from '{owner}'"
            ),
            InheritanceError::NotVirtual { kind, name, owner } => write!(
                f,
                "{kind} '{name}' in '{owner}' is not virtual, so it cannot be overridden; mark \
                 it `virtual`"
            ),
            InheritanceError::AmbiguousBody {
                kind,
                name,
                bases,
                contract,
            } => write!(
                f,
                "{kind} '{name}' is inherited along `is` paths from more than one base; \
                 override it in '{contract}' with `override({bases})`"
            ),
            InheritanceError::OverrideListMissing { kind, name, bases } => write!(
                f,
                "{kind} '{name}' is inherited along `is` paths from more than one base; mark it \
                 `override({bases})`"
            ),
            InheritanceError::OverrideListUnneeded { kind, name } => write!(
                f,
                "{kind} '{name}' is not inherited along `is` paths from more than one base, so \
                 its `override` takes no list"
            ),
            InheritanceError::OverrideListExtra {
                kind,
                name,
                base,
                bases,
            } => write!(
                f,
                "'{base}' is not one of the bases `override` names for {kind} '{name}'; mark it \
                 `override({bases})`"
            ),
            InheritanceError::OverrideListDuplicate { kind, name, base } => write!(
                f,
                "'{base}' is listed twice in the `override` of {kind} '{name}'"
            ),
            InheritanceError::OverrideListIncomplete {
                kind,
                name,
                base,
                bases,
            } => write!(
                f,
                "{kind} '{name}' also overrides '{base}'; mark it `override({bases})`"
            ),
            InheritanceError::MissingBody {
                kind,
                name,
                owner,
                path,
            } => write!(
                f,
                "{kind} '{name}' declared in '{owner}' ({path}) has no body"
            ),
            InheritanceError::InheritedNameClash {
                name,
                first_kind,
                first_owner,
                second_kind,
                second_owner,
            } => write!(
                f,
                "'{name}' is both a {first_kind} in '{first_owner}' and a {second_kind} in \
                 '{second_owner}'"
            ),
            InheritanceError::ConstantCollision {
                constant,
                kind,
                name,
                owner,
            } => write!(
                f,
                "constant '{constant}' collides with {kind} '{name}' in '{owner}'"
            ),
            InheritanceError::BaseArgumentCount {
                base,
                expected,
                actual,
            } => write!(
                f,
                "base '{base}' expects {expected} arguments, got {actual}"
            ),
            InheritanceError::CaseValueCount { expected, actual } => {
                write!(f, "@case gives {actual} values to {expected} parameters")
            }
            InheritanceError::CaseValueSize { parameter } => write!(
                f,
                "@case value '{parameter}' is above the VM element limit of {MAX_ELEMENT_SIZE} \
                 bytes"
            ),
            InheritanceError::BaseArgumentNotBindable { binder, parameter } => write!(
                f,
                "{binder} '{parameter}' must be a constructor parameter, a constant or a literal"
            ),
            InheritanceError::BaseArgumentNotConstant { binder, parameter } => {
                write!(f, "{binder} '{parameter}' must be a constant or a literal")?;
                match binder {
                    Binder::Base(_) => {
                        f.write_str("; only a whole argument can be a constructor parameter")
                    }
                    Binder::Case => Ok(()),
                }
            }
            InheritanceError::BaseArgumentField {
                binder,
                parameter,
                field,
                problem,
            } => {
                write!(f, "{binder} '{parameter}' ")?;
                match problem {
                    FieldProblem::Unknown => write!(f, "has no field '{field}'"),
                    FieldProblem::Repeated => write!(f, "sets the field '{field}' twice"),
                    FieldProblem::Missing => write!(f, "is missing the field '{field}'"),
                }
            }
            InheritanceError::BaseArgumentGidx {
                binder,
                parameter,
                value,
            } => write!(
                f,
                "{binder} '{parameter}' is {value}, out of the asset id gidx range 0 to 65535"
            ),
            InheritanceError::BaseArgumentType {
                binder,
                parameter,
                expected,
                actual,
            } => write!(f, "{binder} '{parameter}' expects {expected}, got {actual}"),
            InheritanceError::BaseBoundTwice { base } => {
                write!(f, "base '{base}' is bound more than once")
            }
            InheritanceError::BaseNeverBound { base } => write!(
                f,
                "base '{base}' is never bound; pass its arguments, as in `{base}(...)`"
            ),
            InheritanceError::InheritedInputShadowed {
                parameter,
                kind,
                name,
                owner,
                path,
            } => write!(
                f,
                "constructor parameter '{parameter}' shadows input '{parameter}' of {kind} \
                 '{name}', inherited from '{owner}' ({path})"
            ),
            InheritanceError::TweakBaseNotPubkey { base, value } => write!(
                f,
                "tweak base '{base}' is bound to {value}, not to a constructor pubkey"
            ),
        }
    }
}

impl error::Error for InheritanceError {}

impl From<InheritanceError> for Error {
    fn from(error: InheritanceError) -> Self {
        LoadError::Inheritance(error).into()
    }
}

/// `error` at `span` in the file being loaded.
fn fail(error: impl Into<Error>, span: Span) -> LoadFailure {
    LoadFailure::Error(error.into().at(span))
}

/// What a member is; one name can declare a member of each kind, as an Arkade Script function
/// and a tapscript of one spend group do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Function,
    Helper,
    Tapscript,
}

impl Kind {
    fn of(program: &Program, member: DefId) -> Kind {
        match program.defs[member].kind {
            DefKind::Tapscript => Kind::Tapscript,
            _ if program.private.contains(&member) => Kind::Helper,
            _ => Kind::Function,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Kind::Function => "function",
            Kind::Helper => "private function",
            Kind::Tapscript => "tapscript",
        }
    }
}

/// `member`'s parameter types and, for a function, whether it is static and its result type: as
/// they resolve, which two members of one signature share, and as written.
fn signature(program: &Program, member: DefId) -> ((Vec<Ty>, bool, Ty), String) {
    let (locals, map, inputs) = match program.tapscripts.get(&member) {
        Some((body, map)) => (&body.locals, map, &body.inputs),
        None => {
            let (body, map) = &program.bodies[&member];
            (&body.locals, map, &body.params)
        }
    };
    let resolved = inputs.iter().map(|&input| {
        let ty = locals[input].ty.as_ref();
        ty.map_or(Ty::Unknown, |ty| program.ty(ty))
    });
    let types: Vec<_> = inputs
        .iter()
        .map(|input| map.types[input].to_string())
        .collect();
    let types = format!("({})", types.join(", "));
    let is_static = program.statics.contains(&member);
    let resolved = (resolved.collect(), is_static, program.def_ty(member));
    if program.defs[member].kind == DefKind::Tapscript {
        return (resolved, types);
    }
    let modifier = if is_static { "static " } else { "" };
    let result = program
        .written_types
        .get(&member)
        .map(|ty| format!(" {ty}"));
    (
        resolved,
        format!("{modifier}{types}{}", result.unwrap_or_default()),
    )
}

/// The first error in `file`'s contract against the rules of its `is` clause, its overrides and
/// declarations, and its bases' arguments.
pub(super) fn check(program: &Program, file: FileId) -> Result<(), LoadFailure> {
    let Some(own) = program.files[file].contract else {
        return Ok(());
    };
    let bases = program.bases.get(&own).map_or(&[][..], Vec::as_slice);
    if bases.is_empty() {
        return match callable(program, own).find(|member| program.overrides.contains(member)) {
            Some(member) => {
                let kind = Kind::of(program, member).describe();
                let name = program.defs[member].name.clone();
                let error = InheritanceError::OverrideWithoutBase { kind, name };
                Err(fail(error, program.defs[member].span))
            }
            None => Ok(()),
        };
    }
    let direct = resolve(program, own, bases)?;
    let constants = constants(program, own, bases, &direct)?;
    members(program, own, &constants)?;
    arguments(program, file, own, bases, &direct)?;
    derived(program, own)
}

/// The functions and tapscripts `contract` declares.
fn callable(program: &Program, contract: DefId) -> impl Iterator<Item = DefId> + '_ {
    let functions = program.children(contract, DefKind::Function);
    functions.chain(program.children(contract, DefKind::Tapscript))
}

/// The contract each of `own`'s bases names: an abstract contract, named once.
fn resolve(program: &Program, own: DefId, bases: &[Base]) -> Result<Vec<DefId>, LoadFailure> {
    let contract = |def: &DefId| {
        matches!(
            program.defs[*def].kind,
            DefKind::Contract | DefKind::Library
        )
    };
    let mut direct = Vec::new();
    for base in bases {
        let name = base.name.clone();
        let Some(def) = base.def.filter(contract) else {
            let error = LoadError::UnknownContract { name, import: None };
            return Err(fail(error, base.span));
        };
        let error = if def == own {
            InheritanceError::ExtendsItself { name }
        } else if program.defs[def].kind == DefKind::Library {
            InheritanceError::LibraryExtended { name }
        } else if program.test_contracts.contains(&def) {
            InheritanceError::TestContractExtended { name }
        } else if !program.extendable(own, def) {
            InheritanceError::NotAbstractBase { name }
        } else if direct.contains(&def) {
            InheritanceError::ExtendedTwice { name }
        } else {
            direct.push(def);
            continue;
        };
        return Err(fail(error, base.span));
    }
    Ok(direct)
}

/// The constants `own` uses unqualified, each at the base that brings it in, once none collides
/// with another or with a member of its own.
fn constants(
    program: &Program,
    own: DefId,
    bases: &[Base],
    direct: &[DefId],
) -> Result<Vec<(DefId, Span)>, LoadFailure> {
    let declared = |constants: &[(DefId, Span)], name: &str| {
        (constants.iter()).any(|&(c, _)| program.defs[c].name == name)
    };
    let mut constants: Vec<(DefId, Span)> = Vec::new();
    let mut visited = Vec::new();
    for (base, &def) in bases.iter().zip(direct) {
        for section in program.ancestry(def) {
            if visited.contains(&section) {
                continue;
            }
            visited.push(section);
            for constant in program.children(section, DefKind::Constant) {
                let name = program.defs[constant].name.clone();
                let own_member = |kind| program.member(own, kind, &name).is_some();
                let error = if declared(&constants, &name) {
                    ConstantError::Duplicate { name }
                } else if own_member(DefKind::Parameter) {
                    ConstantError::CollidesWithParameter { name }
                } else if own_member(DefKind::Function) || own_member(DefKind::Tapscript) {
                    ConstantError::CollidesWithFunction { name }
                } else {
                    constants.push((constant, base.span));
                    continue;
                };
                return Err(fail(error, base.span));
            }
        }
    }
    for constant in program.children(own, DefKind::Constant) {
        let name = program.defs[constant].name.clone();
        if declared(&constants, &name) {
            let error = ConstantError::Duplicate { name };
            return Err(fail(error, program.defs[constant].span));
        }
    }
    Ok(constants)
}

/// Check the functions and tapscripts of `own` and the contracts it extends against each other:
/// each name and kind declared once per contract with one signature, no declaration of a member
/// a contract inherits, a body implementing or replacing another marked `override` and replacing
/// only `virtual` bodies, one inherited from more than one base along `is` paths overridden with
/// `override(A, B)` naming them, an inherited spend group joined only where it is `virtual` or
/// declared, and, in a deployable contract, one body for each; then the names they share with
/// each other and with `constants`. A helper that stays in its file shares no name, and only an
/// `override` of it is an error.
fn members(program: &Program, own: DefId, constants: &[(DefId, Span)]) -> Result<(), LoadFailure> {
    let span = |def: DefId| program.defs[def].span;
    let name_of = |def: DefId| program.defs[def].name.clone();
    // This file locates an error at its own member, or else at its contract's name.
    let at = |section: DefId, member: DefId| match section == own {
        true => span(member),
        false => span(own),
    };
    let has_body = |member: DefId| !program.bodiless.contains(&member);
    let shared = |&(_, member): &(DefId, DefId)| !program.stays_in_file(own, member);
    // A test contract inherits no spend path, and no contract inherits a test.
    let test = program.test_contracts.contains(&own);
    let inheritable = |&member: &DefId| {
        !program.tests.contains(&member)
            && (!test || program.defs[member].kind == DefKind::Function)
            && (!test || program.private.contains(&member))
    };
    let members: Vec<(DefId, DefId)> = (program.ancestry(own).into_iter())
        .flat_map(|section| {
            let callable = callable(program, section).filter(inheritable);
            callable.map(move |member| (section, member))
        })
        .collect();
    // A test of `own` would replace an inherited member of its name wherever `own` calls it.
    let tests = (program.children(own, DefKind::Function)).filter(|f| program.tests.contains(f));
    for test in tests {
        let name = &program.defs[test].name;
        let inherited = (members.iter()).find(|&&(section, member)| {
            section != own && program.defs[member].name == *name && shared(&(section, member))
        });
        if let Some(&(section, _)) = inherited {
            let error = InheritanceError::TestNameInherited {
                name: name.clone(),
                owner: name_of(section),
            };
            return Err(fail(error, span(test)));
        }
    }
    // The functions a tapscript tweaks a key to, whose spend group it joins.
    let tweaks = |tapscript: DefId| {
        let bodies = program.tapscripts.get(&tapscript).into_iter();
        (bodies.flat_map(|(body, _)| &body.requires))
            .flat_map(|require| match &require.check {
                TapCheck::Sig { keys, .. } => keys.as_slice(),
                _ => &[],
            })
            .filter_map(|key| match key {
                Key::Tweak {
                    function: Res::Def(function),
                    ..
                } => Some(*function),
                _ => None,
            })
    };
    let mut groups: Vec<Vec<(DefId, DefId)>> = Vec::new();
    let mut identities = HashMap::new();
    for &(section, member) in &members {
        let identity = (&program.defs[member].name, Kind::of(program, member));
        let group = *identities.entry(identity).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[group].push((section, member));
    }
    for group in &groups {
        let shared_group: Vec<_> = group.iter().copied().filter(shared).collect();
        let Some(&(first_section, first)) = shared_group.first() else {
            continue;
        };
        let (kind, name) = (Kind::of(program, first).describe(), name_of(first));
        let (resolved, expected) = signature(program, first);
        // The contracts that define this member and that `section` reaches along an `is` path
        // passing no other that does, in ancestry order: those a member of `section` overrides.
        let overridden = |section: DefId| -> Vec<DefId> {
            let defines = |contract: DefId| shared_group.iter().any(|&(s, _)| s == contract);
            let (mut reached, mut walk) = (Vec::new(), vec![section]);
            while let Some(contract) = walk.pop() {
                let bases = program.bases.get(&contract).into_iter().flatten();
                for base in bases.filter_map(|base| base.def) {
                    if base == section
                        || reached.contains(&base)
                        || !program.extendable(contract, base)
                    {
                        continue;
                    }
                    reached.push(base);
                    if !defines(base) {
                        walk.push(base);
                    }
                }
            }
            let mut bases: Vec<_> = (shared_group.iter())
                .map(|&(contract, _)| contract)
                .filter(|contract| reached.contains(contract))
                .collect();
            bases.dedup();
            bases
        };
        for (n, &(section, member)) in shared_group.iter().enumerate() {
            if shared_group[..n].iter().any(|&(other, _)| other == section) {
                let kind = match Kind::of(program, member) {
                    Kind::Tapscript => "tapscript",
                    _ => "function",
                };
                let name = name.clone();
                let error = InheritanceError::DuplicateMember { kind, name };
                return Err(fail(error, at(section, member)));
            }
            let (actual, signature) = signature(program, member);
            if actual != resolved {
                let mismatch = SignatureMismatch {
                    kind,
                    name: name.clone(),
                    signature,
                    owner: name_of(section),
                    expected,
                    expected_owner: name_of(first_section),
                };
                let error = InheritanceError::SignatureMismatch(Box::new(mismatch));
                return Err(fail(error, at(section, member)));
            }
            let replaced: Vec<_> = (group.iter().copied())
                .filter(|&(ancestor, other)| has_body(other) && program.extends(section, ancestor))
                .collect();
            // A member that inherits none of its kind joins the spend group of the member of the
            // other kind it inherits, and so overrides it; a tapscript joins the group of an
            // inherited function it tweaks a key to. Either needs that member virtual or a
            // declaration, unless the tapscript it replaces or implements was in that group: a
            // group is named after its function, which is the one `section` runs by that name.
            let inherits = group
                .iter()
                .any(|&(ancestor, _)| program.extends(section, ancestor));
            let other = match program.defs[member].kind {
                DefKind::Tapscript => DefKind::Function,
                _ => DefKind::Tapscript,
            };
            let joined = (!inherits)
                .then(|| program.inherited_member(section, other, &name))
                .flatten();
            let bases = overridden(section);
            let kept = |function: DefId| {
                let group_name = &program.defs[function].name;
                inherits
                    && (*group_name == name
                        || (group.iter()).any(|&(ancestor, tapscript)| {
                            bases.contains(&ancestor)
                                && tweaks(tapscript).any(|f| program.defs[f].name == *group_name)
                        }))
            };
            let tweaked = tweaks(member).filter(|&f| program.inherits(section, f) && !kept(f));
            let fixed_group = (joined.into_iter().chain(tweaked))
                .find(|&other| has_body(other) && !program.virtuals.contains(&other));
            if let Some(fixed) = fixed_group {
                let error = InheritanceError::NotVirtual {
                    kind: Kind::of(program, fixed).describe(),
                    name: name_of(fixed),
                    owner: name_of(program.owner(fixed)),
                };
                return Err(fail(error, at(section, member)));
            }
            // A body overrides the declarations it inherits too, and a declaration repeats them.
            let implements = (group.iter())
                .any(|&(ancestor, other)| !has_body(other) && program.extends(section, ancestor));
            let replaces = replaced.iter().any(shared) || joined.is_some() || implements;
            // A body that stays in its file is replaced only when no shared one is.
            let fixed = (replaced.iter())
                .filter(|&replaced| !replaces || shared(replaced))
                .find(|&&(_, other)| !program.virtuals.contains(&other));
            let name = name.clone();
            let error = match (program.overrides.contains(&member), replaces, fixed) {
                (true, _, Some(&(owner, _))) => InheritanceError::NotVirtual {
                    kind,
                    name,
                    owner: name_of(owner),
                },
                (true, false, _) => InheritanceError::OverrideWithoutBase { kind, name },
                (true, true, _) => {
                    // A base the list must name is unknown in a file that does not import it.
                    let scope = &program.files[program.defs[member].file].scope;
                    let listed = program.override_lists.get(&member).into_iter().flatten();
                    let unimported = listed.filter(|base| base.def.is_none()).find(|base| {
                        bases.iter().any(|&def| {
                            program.defs[def].name == base.name
                                && !scope.values().any(|&d| d == def)
                        })
                    });
                    if let Some(base) = unimported {
                        let name = base.name.clone();
                        let error = LoadError::UnknownContract { name, import: None };
                        return Err(fail(error, base.span));
                    }
                    match override_list(program, member, &bases, kind, name) {
                        Some(error) => error,
                        None => continue,
                    }
                }
                (false, true, _) if has_body(member) && bases.len() > 1 => {
                    let bases = names(program, program.defs[member].file, &bases);
                    InheritanceError::OverrideListMissing { kind, name, bases }
                }
                (false, true, _) if has_body(member) => {
                    InheritanceError::MissingOverride { kind, name }
                }
                (false, true, _) => {
                    let owner = joined.map_or_else(|| bases[0], |joined| program.owner(joined));
                    let owner = name_of(owner);
                    InheritanceError::DeclarationRepeated { name, owner }
                }
                _ => continue,
            };
            return Err(fail(error, at(section, member)));
        }
        // A contract that inherits this member along `is` paths from more than one base overrides
        // it itself.
        let bases = overridden(own);
        if bases.len() > 1 && !shared_group.iter().any(|&(section, _)| section == own) {
            let error = InheritanceError::AmbiguousBody {
                kind,
                name: name.clone(),
                bases: names(program, program.defs[own].file, &bases),
                contract: name_of(own),
            };
            return Err(fail(error, span(own)));
        }
        // Otherwise this contract or the one base it reaches the member in extends every other
        // that defines it, so a deployable contract keeps a body unless one contract only
        // declares the member, since no declaration follows a member its contract inherits.
        if program.abstracts.contains(&own) || shared_group.iter().any(|&(_, m)| has_body(m)) {
            continue;
        }
        let error = InheritanceError::MissingBody {
            kind,
            name: name.clone(),
            owner: name_of(first_section),
            path: program.files[program.defs[first_section].file].path.clone(),
        };
        return Err(fail(error, span(own)));
    }

    // A function and a tapscript of one name form one spend group, which no contract wrote when
    // they come from contracts where neither extends the other.
    for function in program.inherited(own, DefKind::Function) {
        let name = &program.defs[function].name;
        let Some(tapscript) = program.inherited_member(own, DefKind::Tapscript, name) else {
            continue;
        };
        let (first, second) = (program.owner(function), program.owner(tapscript));
        if first != second && !program.extends(first, second) && !program.extends(second, first) {
            let error = InheritanceError::InheritedNameClash {
                name: name.clone(),
                first_kind: Kind::of(program, function).describe(),
                first_owner: name_of(first),
                second_kind: Kind::Tapscript.describe(),
                second_owner: name_of(second),
            };
            return Err(fail(error, span(own)));
        }
    }

    // Inherited constants and helpers share one namespace with this contract's own names.
    let mut functions: HashMap<&String, (DefId, DefId)> = HashMap::new();
    for &(section, member) in members.iter().filter(|member| shared(member)) {
        let kind = Kind::of(program, member);
        if kind == Kind::Tapscript {
            continue;
        }
        let name = &program.defs[member].name;
        let (other_section, other) = *functions.entry(name).or_insert((section, member));
        if Kind::of(program, other) != kind && (section != own || other_section != own) {
            let at = match section == own {
                true => span(member),
                false => at(other_section, other),
            };
            let error = InheritanceError::InheritedNameClash {
                name: name.clone(),
                first_kind: Kind::of(program, other).describe(),
                first_owner: name_of(other_section),
                second_kind: kind.describe(),
                second_owner: name_of(section),
            };
            return Err(fail(error, at));
        }
    }
    let own_constants = program.children(own, DefKind::Constant);
    let own_constants = own_constants.map(|constant| (constant, span(constant)));
    for (constant, at) in constants.iter().copied().chain(own_constants) {
        let name = &program.defs[constant].name;
        let collision = (members.iter()).find(|&&(_, member)| {
            program.inherits(own, member) && program.defs[member].name == *name
        });
        if let Some(&(section, member)) = collision {
            let error = InheritanceError::ConstantCollision {
                constant: name.clone(),
                kind: Kind::of(program, member).describe(),
                name: name_of(member),
                owner: name_of(section),
            };
            return Err(fail(error, at));
        }
    }
    Ok(())
}

/// `bases` as `file` names them, in an `is` clause or an `override` list.
fn names(program: &Program, file: FileId, bases: &[DefId]) -> String {
    let scope = &program.files[file].scope;
    let name = |base: DefId| {
        let local = scope.iter().find(|&(_, &def)| def == base);
        local
            .map_or(&program.defs[base].name, |(name, _)| name)
            .as_str()
    };
    let names: Vec<_> = bases.iter().map(|&base| name(base)).collect();
    names.join(", ")
}

/// The error in the bases `member`'s `override` names, given `bases`, the contracts it overrides
/// a member of: where there is more than one, it lists them all, each once, and else none.
fn override_list(
    program: &Program,
    member: DefId,
    bases: &[DefId],
    kind: &'static str,
    name: String,
) -> Option<InheritanceError> {
    let listed = program
        .override_lists
        .get(&member)
        .map_or(&[][..], Vec::as_slice);
    if bases.len() < 2 {
        return (!listed.is_empty())
            .then_some(InheritanceError::OverrideListUnneeded { kind, name });
    }
    let file = program.defs[member].file;
    let expected = names(program, file, bases);
    if listed.is_empty() {
        let bases = expected;
        return Some(InheritanceError::OverrideListMissing { kind, name, bases });
    }
    let defs: Vec<_> = listed.iter().map(|base| base.def).collect();
    for (n, base) in listed.iter().enumerate() {
        let error = if !base.def.is_some_and(|def| bases.contains(&def)) {
            InheritanceError::OverrideListExtra {
                kind,
                name,
                base: base.name.clone(),
                bases: expected,
            }
        } else if defs[..n].contains(&base.def) {
            let base = base.name.clone();
            InheritanceError::OverrideListDuplicate { kind, name, base }
        } else {
            continue;
        };
        return Some(error);
    }
    let missing = bases.iter().find(|&&base| !defs.contains(&Some(base)))?;
    Some(InheritanceError::OverrideListIncomplete {
        kind,
        name,
        base: names(program, file, &[*missing]),
        bases: expected,
    })
}

/// Check that each base with parameters is bound once, by as many arguments, each of the
/// parameter's type and one of `own`'s constructor parameters, constants or literals.
fn arguments(
    program: &Program,
    file: FileId,
    own: DefId,
    bases: &[Base],
    direct: &[DefId],
) -> Result<(), LoadFailure> {
    for (base, &target) in bases.iter().zip(direct) {
        let Some(args) = &base.args else {
            continue;
        };
        let parameters: Vec<_> = program.children(target, DefKind::Parameter).collect();
        if args.len() != parameters.len() {
            let error = InheritanceError::BaseArgumentCount {
                base: base.name.clone(),
                expected: parameters.len(),
                actual: args.len(),
            };
            return Err(fail(error, base.span));
        }
        for ((body, map), &parameter) in args.iter().zip(&parameters) {
            let Root::Value(value) = body.root else {
                continue;
            };
            let constant = constants::evaluate_expr(program, &body.exprs, value);
            if constant.is_err_and(|error| error.in_declaration()) {
                continue;
            }
            let name = program.defs[parameter].name.clone();
            let literal = matches!(
                body.exprs[value],
                Expr::ArrayLiteral(_) | Expr::StructLiteral { .. }
            );
            let error = if !literal && program.argument(body).is_none() {
                let binder = Binder::Base(base.name.clone());
                let parameter = name;
                let error = InheritanceError::BaseArgumentNotBindable { binder, parameter };
                Some((value, error.into()))
            } else {
                let ty = program.def_ty(parameter);
                let written = program.spelled(file, &program.written_types[&parameter], &ty);
                let argument = Argument {
                    program,
                    file,
                    binder: Binder::Base(base.name.clone()),
                    body,
                    types: typeck::value(program, body),
                };
                argument.mismatch(value, &ty, &written, ast::Path::new(name))
            };
            if let Some((at, error)) = error {
                return Err(fail(error, map.exprs[&at]));
            }
        }
    }
    let sections = program.ancestry(own);
    let clauses: Vec<_> = (sections.iter())
        .flat_map(|&section| {
            let bases = program.bases.get(&section).into_iter().flatten();
            bases.filter_map(move |base| Some((section, base.def?, base)))
        })
        .collect();
    for &section in &sections[..sections.len() - 1] {
        if program
            .children(section, DefKind::Parameter)
            .next()
            .is_none()
        {
            continue;
        }
        let binders = (clauses.iter())
            .filter(|(_, target, base)| *target == section && base.args.is_some())
            .count();
        let named =
            (clauses.iter()).find(|(binder, target, _)| *binder == own && *target == section);
        let at = named.map_or(program.defs[own].span, |(_, _, base)| base.span);
        let base = program.defs[section].name.clone();
        if binders > 1 {
            return Err(fail(InheritanceError::BaseBoundTwice { base }, at));
        }
        if binders == 0 && !program.abstracts.contains(&own) {
            return Err(fail(InheritanceError::BaseNeverBound { base }, at));
        }
    }
    Ok(())
}

/// What gives a parameter its value: a base's argument or a test's `@case`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Binder {
    Base(String),
    Case,
}

impl fmt::Display for Binder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Binder::Base(base) => write!(f, "base '{base}' argument"),
            Binder::Case => f.write_str("@case value"),
        }
    }
}

/// Check that each `@case` of `file`'s tests gives every parameter a constant or literal of its
/// type.
pub(super) fn cases(program: &Program, file: FileId) -> Result<(), LoadFailure> {
    let Some(owner) = program.files[file].contract else {
        return Ok(());
    };
    for test in program.children(owner, DefKind::Function) {
        let cases = program
            .cases
            .get(&test)
            .filter(|_| program.tests.contains(&test));
        for case in cases.into_iter().flatten() {
            let (function, function_map) = &program.bodies[&test];
            if case.values.len() != function.params.len() {
                let (expected, actual) = (function.params.len(), case.values.len());
                let error = InheritanceError::CaseValueCount { expected, actual };
                return Err(fail(error, case.span));
            }
            for ((body, map), &param) in case.values.iter().zip(&function.params) {
                let Root::Value(value) = body.root else {
                    continue;
                };
                let local = &function.locals[param];
                let ty = local.ty.as_ref().map_or(Ty::Unknown, |ty| program.ty(ty));
                let written = program.spelled(file, &function_map.types[&param], &ty);
                let argument = Argument {
                    program,
                    file,
                    binder: Binder::Case,
                    body,
                    types: typeck::value(program, body),
                };
                let path = ast::Path::new(local.name.clone());
                let mismatch = argument.mismatch(value, &ty, &written, path);
                let unknown = || {
                    let part = program.literal(body, value).err()?;
                    let parameter = local.name.clone();
                    let binder = Binder::Case;
                    let error = InheritanceError::BaseArgumentNotConstant { binder, parameter };
                    Some((part, error.into()))
                };
                if let Some((at, error)) = mismatch.or_else(unknown) {
                    return Err(fail(error, map.exprs[&at]));
                }
            }
        }
    }
    Ok(())
}

/// An argument of an `is` clause, in `file`, binding a parameter of `base`.
struct Argument<'a> {
    program: &'a Program,
    file: FileId,
    binder: Binder,
    body: &'a Body,
    types: Types,
}

impl Argument<'_> {
    /// The first part of `value` that does not bind a parameter of type `ty`, written `written`,
    /// read by `path`: of another type, or no constant or literal inside an array or struct
    /// literal, which binds only values known when compiling; with the error naming it.
    fn mismatch(
        &self,
        value: ExprId,
        ty: &Ty,
        written: &TypeName,
        path: ast::Path,
    ) -> Option<(ExprId, Error)> {
        let program = self.program;
        let binder = self.binder.clone();
        let error = |error: InheritanceError| Some((value, error.into()));
        match (&self.body.exprs[value], ty, written) {
            // The scope of an `is` clause is checked after it binds, so a name is checked here.
            (
                Expr::StructLiteral {
                    name: Some(name),
                    ty: Some(named),
                    ..
                },
                ..,
            ) if program.ty(named) == Ty::Unknown => {
                let name = name.clone();
                Some((value, LoadError::UnknownType { name, import: None }.into()))
            }
            (
                Expr::StructLiteral {
                    name: Some(name), ..
                },
                ..,
            ) if ast::is_builtin_type(name) => {
                let name = name.clone();
                Some((value, LoadError::NotStructType { name }.into()))
            }
            (
                Expr::ArrayLiteral(elements),
                Ty::Array(element, len),
                TypeName::Array(written, _),
            ) if elements.len() == *len => (elements.iter().enumerate())
                .find_map(|(i, &e)| self.mismatch(e, element, written, path.clone().index(i))),
            (
                Expr::StructLiteral {
                    ty: named, fields, ..
                },
                Ty::Struct(_) | Ty::Builtin(_),
                _,
            ) if named.as_ref().is_none_or(|named| program.ty(named) == *ty) => {
                let declared = self.fields(ty);
                let field_error = |field: &str, problem| InheritanceError::BaseArgumentField {
                    binder: binder.clone(),
                    parameter: path.key(),
                    field: field.to_string(),
                    problem,
                };
                for (n, (field, part)) in fields.iter().enumerate() {
                    let problem = match declared.iter().find(|(name, ..)| name == field) {
                        None => FieldProblem::Unknown,
                        _ if fields[..n].iter().any(|(other, _)| other == field) => {
                            FieldProblem::Repeated
                        }
                        Some((_, field_ty, written)) => {
                            let path = path.clone().field(field);
                            match self.mismatch(*part, field_ty, written, path) {
                                Some(error) => return Some(error),
                                None => continue,
                            }
                        }
                    };
                    return Some((*part, field_error(field, problem).into()));
                }
                let missing = declared
                    .iter()
                    .find(|(name, ..)| fields.iter().all(|(field, _)| field != name));
                if let Some((field, ..)) = missing {
                    return error(field_error(field, FieldProblem::Missing));
                }
                // An asset id's gidx is a u16, which a literal one is checked against in a body.
                let gidx = fields.iter().find(|(field, _)| field == "gidx");
                let gidx = gidx.filter(|_| *ty == Ty::Builtin("AssetId".to_string()));
                let gidx = gidx.and_then(|&(_, gidx)| {
                    let value = constants::evaluate_expr(program, &self.body.exprs, gidx).ok()?;
                    (value.parse::<u16>().is_err()).then_some((gidx, value))
                });
                gidx.map(|(gidx, value)| {
                    let parameter = path.field("gidx").key();
                    let error = InheritanceError::BaseArgumentGidx {
                        binder,
                        parameter,
                        value,
                    };
                    (gidx, error.into())
                })
            }
            (node, ..) => {
                let actual = self.types.exprs.get(&value);
                let actual = actual.map_or(ArkType::Unknown, |ty| program.ark_type(self.file, ty));
                let expected = program.ark_type(self.file, ty);
                let known = actual != ArkType::Unknown;
                let untyped = matches!(node, Expr::StructLiteral { .. }) && !known;
                if untyped || known && !expected.accepts(&actual) {
                    return error(InheritanceError::BaseArgumentType {
                        binder,
                        parameter: path.key(),
                        expected: written.to_string(),
                        actual: match untyped {
                            true => "a struct literal".to_string(),
                            false => actual.as_str(),
                        },
                    });
                }
                let constant = constants::evaluate_expr(program, &self.body.exprs, value);
                // A case's value is a witness item, which no push in the script bounds.
                let oversized = constant.as_ref().is_ok_and(|constant| {
                    !matches!(constant.as_str(), "true" | "false")
                        && Op::Push(constant.clone()).pushes_more_than(MAX_ELEMENT_SIZE)
                });
                if binder == Binder::Case && oversized {
                    let parameter = path.key();
                    return error(InheritanceError::CaseValueSize { parameter });
                }
                // A part of an array or struct literal binds a scalar, as the whole argument
                // binds one unless it is a constructor parameter.
                let whole = path.segments.is_empty();
                let constant = constant.is_ok();
                (!whole && !constant).then(|| {
                    let parameter = path.key();
                    let error = InheritanceError::BaseArgumentNotConstant { binder, parameter };
                    (value, error.into())
                })
            }
        }
    }

    /// The fields of the struct `ty`, each with its type and its type as written, in order.
    fn fields(&self, ty: &Ty) -> Vec<(String, Ty, TypeName)> {
        let program = self.program;
        match ty {
            Ty::Struct(def) => (program.children(*def, DefKind::Field))
                .map(|field| {
                    let field_ty = program.def_ty(field);
                    let written = match program.written_types.get(&field) {
                        Some(written) => program.spelled(self.file, written, &field_ty),
                        None => TypeName::from(&program.ark_type(self.file, &field_ty)),
                    };
                    (program.defs[field].name.clone(), field_ty, written)
                })
                .collect(),
            Ty::Builtin(name) => (ast::builtin_struct_fields(name).into_iter().flatten())
                .map(|(name, ty)| (name.to_string(), Ty::parse(ty), TypeName::parse(ty)))
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Check what `own`, when it is an instance, takes from the members it inherits: inputs no
/// constructor parameter shadows, and a tweak base bound to a constructor pubkey.
fn derived(program: &Program, own: DefId) -> Result<(), LoadFailure> {
    let Some(derived) = program.derived(own) else {
        return Ok(());
    };
    let name = |def: DefId| program.defs[def].name.clone();
    let kinds = [DefKind::Function, DefKind::Tapscript];
    for member in kinds
        .into_iter()
        .flat_map(|kind| program.inherited(own, kind))
    {
        // The inputs of a spend path, a private function a kept tapscript tweaks to included,
        // reach the artifact beside the constructor's, which share no name, as shadowing ensures
        // in one file.
        let kind = Kind::of(program, member);
        let inputs = match (kind, program.tapscripts.get(&member)) {
            (Kind::Helper, _) if !program.has_own_script(Some(derived), member) => Vec::new(),
            (_, Some((body, _))) => body.inputs.iter().map(|&i| &body.locals[i].name).collect(),
            (_, None) => {
                let (body, _) = &program.bodies[&member];
                body.params.iter().map(|&p| &body.locals[p].name).collect()
            }
        };
        let path = &program.files[program.defs[member].file].path;
        let shadowed =
            (inputs.iter()).find_map(|input| program.member(own, DefKind::Parameter, input));
        if let Some(parameter) = shadowed {
            let error = InheritanceError::InheritedInputShadowed {
                parameter: name(parameter),
                kind: kind.describe(),
                name: name(member),
                owner: name(program.owner(member)),
                path: path.clone(),
            };
            return Err(fail(error, program.defs[parameter].span));
        }
        // Only a constructor pubkey can be a tweak base.
        let Some((body, _)) = program.tapscripts.get(&member) else {
            continue;
        };
        let mut keys = body
            .requires
            .iter()
            .flat_map(|require| match &require.check {
                TapCheck::Sig { keys, .. } => keys.as_slice(),
                _ => &[],
            });
        let literal = keys.find_map(|key| match key {
            Key::Tweak {
                base:
                    Place {
                        res: Res::Def(base),
                        ..
                    },
                ..
            } => match derived.bindings.get(base) {
                Some(Binding::Value(Literal::Scalar(value))) => Some((*base, value)),
                _ => None,
            },
            _ => None,
        });
        if let Some((base, value)) = literal {
            let error = InheritanceError::TweakBaseNotPubkey {
                base: name(base),
                value: value.clone(),
            };
            let diagnostic = Diagnostic::error(path, error.to_string())
                .with_code("validation")
                .with_span(program.defs[member].span);
            return Err(LoadFailure::Diagnostics(vec![diagnostic]));
        }
    }
    Ok(())
}
