//! Abstract contract inheritance: merges into a contract the members its `is` clause brings in,
//! checks overrides, declarations and base arguments, and binds each base's parameters.

use std::collections::{HashMap, HashSet};
use std::{error, fmt};

use super::{locate, visit_statements, LoadError, LoadFailure, Loaded};
use crate::compiler::error::InternalError;
use crate::diagnostics::{CompileError, Span};
use crate::models::{self, Contract, ExprKind, LocatedStatement, Statement};
use crate::{compiler, types};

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
    ExtendedTwice {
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
    DeclarationReplacesBody {
        kind: &'static str,
        name: String,
    },
    AmbiguousBody {
        kind: &'static str,
        name: String,
        first: String,
        second: String,
        contract: String,
    },
    MissingBody {
        kind: &'static str,
        name: String,
        owner: String,
        path: String,
        winner: Option<String>,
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
    BaseArgumentCount {
        base: String,
        expected: usize,
        actual: usize,
    },
    BaseArgumentNotBindable {
        base: String,
        parameter: String,
    },
    BaseArgumentType {
        base: String,
        parameter: String,
        expected: String,
        actual: String,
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
                "{kind} '{name}' is marked `override` but inherits no body to replace"
            ),
            InheritanceError::LibraryExtended { name } => write!(
                f,
                "library '{name}' cannot be extended; only an abstract contract can"
            ),
            InheritanceError::NotAbstractBase { name } => write!(
                f,
                "contract '{name}' is not abstract; only an abstract contract can be extended"
            ),
            InheritanceError::ExtendedTwice { name } => write!(f, "'{name}' is extended twice"),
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
                "{kind} '{name}' replaces an inherited body; mark it `override`"
            ),
            InheritanceError::DeclarationReplacesBody { kind, name } => write!(
                f,
                "{kind} '{name}' already has an inherited body, which a declaration cannot \
                 replace"
            ),
            InheritanceError::AmbiguousBody {
                kind,
                name,
                first,
                second,
                contract,
            } => write!(
                f,
                "{kind} '{name}' has bodies in '{first}' and '{second}', and neither extends the \
                 other; override it in '{contract}'"
            ),
            InheritanceError::MissingBody {
                kind,
                name,
                owner,
                path,
                winner,
            } => {
                write!(
                    f,
                    "{kind} '{name}' declared in '{owner}' ({path}) has no body"
                )?;
                match winner {
                    Some(winner) => write!(f, "; the body in '{winner}' does not extend '{owner}'"),
                    None => Ok(()),
                }
            }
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
            InheritanceError::BaseArgumentNotBindable { base, parameter } => write!(
                f,
                "base '{base}' argument '{parameter}' must be a constructor parameter, a \
                 constant or a literal"
            ),
            InheritanceError::BaseArgumentType {
                base,
                parameter,
                expected,
                actual,
            } => write!(
                f,
                "base '{base}' argument '{parameter}' expects {expected}, got {actual}"
            ),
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

/// `error` located at `span`, as `load` fails with it.
fn failure(error: impl Into<LoadError>, span: Span) -> LoadFailure {
    LoadFailure::from(CompileError::from(error.into()).at(span))
}

impl From<InheritanceError> for LoadError {
    fn from(error: InheritanceError) -> Self {
        LoadError::Inheritance(error)
    }
}

/// The constants of the abstract contracts `bases` names and of those they extend, which this
/// file uses unqualified. Each is at the span of the base that brings it in; a base that names
/// no abstract contract is reported by [`inherit`].
pub(super) fn inherited_constants(
    bases: &[(String, Span)],
    dependencies: &[String],
    loaded: &Loaded,
) -> Vec<(String, models::Constant)> {
    let mut order = Vec::new();
    let mut constants = Vec::new();
    for (name, span) in bases {
        let Some(base) = dependencies.iter().find(|d| {
            let module = loaded.modules.get(*d);
            module.is_some_and(|m| m.contract.name == *name && m.contract.is_abstract)
        }) else {
            continue;
        };
        let visited = order.len();
        extension_order(base, loaded, &mut order);
        for path in &order[visited..] {
            let section = loaded.modules[path]
                .section
                .as_ref()
                .expect("abstract section");
            for constant in section.constants.iter().filter(|c| !c.name.contains('.')) {
                let mut constant = constant.clone();
                constant.span = *span;
                constants.push((path.clone(), constant));
            }
        }
    }
    constants
}

/// Push the abstract contract at `path` after every contract it extends, each once.
fn extension_order(path: &str, loaded: &Loaded, order: &mut Vec<String>) {
    if order.iter().any(|p| p == path) {
        return;
    }
    for base in &loaded.modules[path].bases {
        extension_order(base, loaded, order);
    }
    order.push(path.to_string());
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
    fn describe(self) -> &'static str {
        match self {
            Kind::Function => "function",
            Kind::Helper => "private function",
            Kind::Tapscript => "tapscript",
        }
    }
}

/// A function or tapscript that one contract of a hierarchy declares.
#[derive(Clone, Copy)]
enum Member<'a> {
    Function(&'a models::Function),
    Tapscript(&'a models::NamedTapscript),
}

impl<'a> Member<'a> {
    fn name(&self) -> &'a str {
        match self {
            Member::Function(f) => &f.name,
            Member::Tapscript(t) => &t.name,
        }
    }

    fn span(&self) -> Span {
        match self {
            Member::Function(f) => f.span,
            Member::Tapscript(t) => t.span,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Member::Function(f) if f.is_private => Kind::Helper,
            Member::Function(_) => Kind::Function,
            Member::Tapscript(_) => Kind::Tapscript,
        }
    }

    fn has_body(&self) -> bool {
        match self {
            Member::Function(f) => f.has_body,
            Member::Tapscript(t) => t.has_body,
        }
    }

    fn is_override(&self) -> bool {
        match self {
            Member::Function(f) => f.is_override,
            Member::Tapscript(t) => t.is_override,
        }
    }

    /// Its parameter types and, for a helper, whether it is static and its result type.
    fn signature(&self) -> String {
        let types = |parameters: &[models::Parameter]| {
            let types: Vec<_> = parameters
                .iter()
                .map(|p| p.param_type.to_string())
                .collect();
            format!("({})", types.join(", "))
        };
        match self {
            Member::Function(f) => {
                let modifier = if f.is_static { "static " } else { "" };
                let result = f.return_type.as_ref().map(|ty| format!(" {ty}"));
                format!(
                    "{modifier}{}{}",
                    types(&f.parameters),
                    result.unwrap_or_default()
                )
            }
            Member::Tapscript(t) => types(&t.inputs),
        }
    }
}

/// One contract of a hierarchy: an abstract contract's section, or the extending contract's own
/// members.
struct Section<'a> {
    path: &'a str,
    contract: &'a Contract,
    /// The sections its `is` clause names, in order.
    bases: Vec<usize>,
    /// Every section it extends, directly or through another.
    ancestors: HashSet<usize>,
}

/// What a base parameter is in the contract inheriting it.
#[derive(Clone)]
enum Bound {
    Parameter(String),
    Literal(String),
}

/// Merge into `contract` the members it inherits from the abstract contracts its `is` clause
/// names, returning their paths. A contract that is not abstract inherits each winning body with
/// every base parameter replaced by its argument; an abstract one inherits only declarations,
/// since its bases may be unbound. `length` is the length of this file's text.
pub(super) fn inherit(
    contract: &mut Contract,
    path: &str,
    length: usize,
    dependencies: &[String],
    loaded: &Loaded,
) -> Result<Vec<String>, LoadFailure> {
    let own = contract.clone();
    if own.bases.is_empty() {
        let functions = own.functions.iter().map(Member::Function);
        let mut members = functions.chain(own.tapscripts.iter().map(Member::Tapscript));
        return match members.find(Member::is_override) {
            Some(m) => {
                let kind = m.kind().describe();
                let name = m.name().to_string();
                Err(failure(
                    InheritanceError::OverrideWithoutBase { kind, name },
                    m.span(),
                ))
            }
            None => Ok(Vec::new()),
        };
    }
    let mut direct: Vec<String> = Vec::new();
    for base in &own.bases {
        let name = &base.name;
        let found = dependencies.iter().find(|d| {
            let module = loaded.modules.get(*d);
            module.is_some_and(|m| m.contract.name == *name)
        });
        let name = name.clone();
        let Some(found) = found else {
            return Err(failure(LoadError::UnknownContract { name }, base.span));
        };
        let target = &loaded.modules[found].contract;
        let problem = if target.is_library {
            InheritanceError::LibraryExtended { name }
        } else if !target.is_abstract {
            InheritanceError::NotAbstractBase { name }
        } else if direct.contains(found) {
            InheritanceError::ExtendedTwice { name }
        } else {
            direct.push(found.clone());
            continue;
        };
        return Err(failure(problem, base.span));
    }
    let mut order = Vec::new();
    for base in &direct {
        extension_order(base, loaded, &mut order);
    }
    let index = |path: &String| order.iter().position(|p| p == path).expect("walked base");
    let mut sections: Vec<_> = order
        .iter()
        .map(|path| {
            let module = &loaded.modules[path];
            Section {
                path,
                contract: module.section.as_ref().expect("abstract section"),
                bases: module.bases.iter().map(index).collect(),
                ancestors: HashSet::new(),
            }
        })
        .collect();
    sections.push(Section {
        path,
        contract: &own,
        bases: direct.iter().map(index).collect(),
        ancestors: HashSet::new(),
    });
    for i in 0..sections.len() {
        let mut ancestors = HashSet::new();
        for &j in &sections[i].bases {
            ancestors.insert(j);
            ancestors.extend(sections[j].ancestors.iter().copied());
        }
        sections[i].ancestors = ancestors;
    }
    let me = sections.len() - 1;
    let name_of = |i: usize| &sections[i].contract.name;
    // This file locates an error at its own member or clause, or else at its name.
    let at = |i: usize, span: Span| if i == me { span } else { own.span };

    let mut members = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        let functions = section
            .contract
            .functions
            .iter()
            .filter(|f| !f.is_imported());
        let tapscripts = section.contract.tapscripts.iter().map(Member::Tapscript);
        members.extend(
            functions
                .map(Member::Function)
                .chain(tapscripts)
                .map(|m| (i, m)),
        );
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut identities = HashMap::new();
    for (k, (_, member)) in members.iter().enumerate() {
        let group = *identities
            .entry((member.name(), member.kind()))
            .or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
        groups[group].push(k);
    }
    let mut chosen = HashSet::new();
    for group in &groups {
        let (first_owner, first) = members[group[0]];
        let (kind, name) = (first.kind().describe(), first.name());
        for (n, &k) in group.iter().enumerate() {
            let (i, member) = members[k];
            if group[..n].iter().any(|&other| members[other].0 == i) {
                let kind = match member.kind() {
                    Kind::Tapscript => "tapscript",
                    _ => "function",
                };
                let name = name.to_string();
                let duplicate = InheritanceError::DuplicateMember { kind, name };
                return Err(failure(duplicate, at(i, member.span())));
            }
            if member.signature() != first.signature() {
                let mismatch = InheritanceError::SignatureMismatch(Box::new(SignatureMismatch {
                    kind,
                    name: name.to_string(),
                    signature: member.signature(),
                    owner: name_of(i).clone(),
                    expected: first.signature(),
                    expected_owner: name_of(first_owner).clone(),
                }));
                return Err(failure(mismatch, at(i, member.span())));
            }
            let replaces = group.iter().any(|&other| {
                let (j, other) = members[other];
                other.has_body() && sections[i].ancestors.contains(&j)
            });
            let name = name.to_string();
            let problem = match (member.is_override(), replaces, member.has_body()) {
                (true, false, _) => InheritanceError::OverrideWithoutBase { kind, name },
                (false, true, true) => InheritanceError::MissingOverride { kind, name },
                (false, true, false) => InheritanceError::DeclarationReplacesBody { kind, name },
                _ => continue,
            };
            return Err(failure(problem, at(i, member.span())));
        }
        let bodies: Vec<_> = group
            .iter()
            .copied()
            .filter(|&k| members[k].1.has_body())
            .collect();
        let extends = |i: usize, j: usize| sections[i].ancestors.contains(&j);
        let winner = bodies.iter().copied().find(|&k| {
            let i = members[k].0;
            bodies
                .iter()
                .all(|&other| other == k || extends(i, members[other].0))
        });
        // An abstract contract leaves an unresolved choice to the contracts extending it.
        if winner.is_none() && !own.is_abstract {
            for (n, &a) in bodies.iter().enumerate() {
                for &b in &bodies[n + 1..] {
                    let (i, j) = (members[a].0, members[b].0);
                    if !extends(i, j) && !extends(j, i) {
                        let ambiguous = InheritanceError::AmbiguousBody {
                            kind,
                            name: name.to_string(),
                            first: name_of(i).clone(),
                            second: name_of(j).clone(),
                            contract: own.name.clone(),
                        };
                        return Err(failure(ambiguous, own.span));
                    }
                }
            }
        }
        if !own.is_abstract {
            for &k in group.iter().filter(|&&k| !members[k].1.has_body()) {
                let i = members[k].0;
                if winner.is_some_and(|w| extends(members[w].0, i)) {
                    continue;
                }
                let missing = InheritanceError::MissingBody {
                    kind,
                    name: name.to_string(),
                    owner: name_of(i).clone(),
                    path: sections[i].path.to_string(),
                    winner: winner.map(|w| name_of(members[w].0).clone()),
                };
                return Err(failure(missing, own.span));
            }
        }
        chosen.insert(winner.unwrap_or(group[0]));
    }

    // Inherited constants and helpers share one namespace with this contract's own names.
    let mut functions: HashMap<&str, usize> = HashMap::new();
    for (k, &(i, member)) in members.iter().enumerate() {
        if !chosen.contains(&k) || member.kind() == Kind::Tapscript {
            continue;
        }
        if let Some(&other) = functions.get(member.name()) {
            let (j, other) = members[other];
            if i != me || j != me {
                let span = if i == me {
                    member.span()
                } else {
                    at(j, other.span())
                };
                let clash = InheritanceError::InheritedNameClash {
                    name: member.name().to_string(),
                    first_kind: other.kind().describe(),
                    first_owner: name_of(j).clone(),
                    second_kind: member.kind().describe(),
                    second_owner: name_of(i).clone(),
                };
                return Err(failure(clash, span));
            }
        }
        functions.insert(member.name(), k);
    }
    for constant in own.constants.iter().filter(|c| !c.name.contains('.')) {
        let collision = members.iter().enumerate().find(|(k, (i, member))| {
            chosen.contains(k) && *i != me && member.name() == constant.name
        });
        if let Some((_, &(i, member))) = collision {
            let collision = InheritanceError::ConstantCollision {
                constant: constant.name.clone(),
                kind: member.kind().describe(),
                name: member.name().to_string(),
                owner: name_of(i).clone(),
            };
            return Err(failure(collision, constant.span));
        }
    }

    // Each base with parameters is bound once, by positional arguments that are this file's
    // constructor parameters or literals, constants already folded.
    let clauses: Vec<(usize, usize, &models::Base)> = sections
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            let bases = s.bases.iter().zip(&s.contract.bases);
            bases.map(move |(&j, base)| (i, j, base))
        })
        .collect();
    let scope = types::build_scope_with_structs(&own.parameters, &own.structs);
    for &(_, j, base) in clauses.iter().filter(|c| c.0 == me) {
        let Some(args) = &base.args else {
            continue;
        };
        let parameters = &sections[j].contract.parameters;
        let name = &base.name;
        if args.len() != parameters.len() {
            let count = InheritanceError::BaseArgumentCount {
                base: name.clone(),
                expected: parameters.len(),
                actual: args.len(),
            };
            return Err(failure(count, base.span));
        }
        for (arg, parameter) in args.iter().zip(parameters) {
            let bindable = match &arg.kind {
                ExprKind::Literal(_) => true,
                ExprKind::Name(path) => {
                    path.segments.is_empty() && own.parameters.iter().any(|p| p.name == path.root)
                }
                _ => false,
            };
            let mut typed = arg.clone();
            types::annotate_expression(&mut typed, &scope, &own.structs);
            let (base, parameter_name) = (name.clone(), parameter.name.clone());
            let problem = if !bindable {
                InheritanceError::BaseArgumentNotBindable {
                    base,
                    parameter: parameter_name,
                }
            } else if typed.ty != types::ArkType::Unknown
                && !parameter.param_type.ark_type().accepts(&typed.ty)
            {
                InheritanceError::BaseArgumentType {
                    base,
                    parameter: parameter_name,
                    expected: parameter.param_type.to_string(),
                    actual: typed.ty.as_str(),
                }
            } else {
                continue;
            };
            return Err(failure(problem, arg.span));
        }
    }
    for (j, section) in sections.iter().enumerate().take(me) {
        if section.contract.parameters.is_empty() {
            continue;
        }
        let name = &section.contract.name;
        let binders = clauses
            .iter()
            .filter(|c| c.1 == j && c.2.args.is_some())
            .count();
        let named = clauses.iter().find(|c| c.0 == me && c.1 == j);
        let span = named.map_or(own.span, |c| c.2.span);
        let base = name.clone();
        if binders > 1 {
            return Err(failure(InheritanceError::BaseBoundTwice { base }, span));
        }
        if binders == 0 && !own.is_abstract {
            return Err(failure(InheritanceError::BaseNeverBound { base }, span));
        }
    }
    let mut bound: Vec<HashMap<String, Bound>> = vec![HashMap::new(); sections.len()];
    if !own.is_abstract {
        // A binder extends what it binds, so it comes later in `order` and is resolved first.
        for j in (0..me).rev() {
            let Some(&(i, _, base)) = clauses.iter().find(|c| c.1 == j && c.2.args.is_some())
            else {
                continue;
            };
            let args = base.args.as_deref().unwrap_or_default();
            for (parameter, arg) in sections[j].contract.parameters.iter().zip(args) {
                let value = match &arg.kind {
                    ExprKind::Literal(value) => Some(Bound::Literal(value.clone())),
                    ExprKind::Name(name) if i == me => Some(Bound::Parameter(name.root.clone())),
                    ExprKind::Name(name) => bound[i].get(&name.root).cloned(),
                    _ => None,
                };
                let value = value.ok_or_else(|| {
                    let base = base.name.clone();
                    CompileError::from(InternalError::UnboundBaseArgument { base })
                })?;
                bound[j].insert(parameter.name.clone(), value);
            }
        }
    }

    // Each file's text follows this file's and the one before it, so a span names one file.
    // TODO(hir): a span carries its file, and the offsets go.
    let mut offsets = vec![0; sections.len()];
    let mut inherited = Vec::new();
    let mut next = length + 1;
    for (i, section) in sections.iter().enumerate().take(me) {
        offsets[i] = next;
        let mut declaration = section.contract.declaration;
        shift(&mut declaration, next);
        // An abstract contract inherits declarations only, which no attribute is about.
        let mut attributes = match own.is_abstract {
            true => Vec::new(),
            false => section.contract.attributes.clone(),
        };
        // Its `@expect` is about its own text, which this contract does not inherit whole, such
        // as its parameters, so here it only allows.
        for attribute in attributes.iter_mut().filter(|a| a.name == "expect") {
            attribute.name = "allow".to_string();
        }
        shift_attributes(&mut attributes, next);
        inherited.push(models::Inherited {
            offset: next,
            file: section.path.to_string(),
            declaration,
            attributes,
        });
        next += loaded.modules[section.path].source.len() + 1;
    }
    // An inherited body resolves names in its own file's scope, so none it binds may be one of
    // this contract's constructor parameters.
    let reserved: HashSet<&str> = own.parameters.iter().map(|p| p.name.as_str()).collect();
    let mut functions = Vec::new();
    let mut tapscripts = Vec::new();
    for (k, &(i, member)) in members.iter().enumerate() {
        if !chosen.contains(&k) {
            continue;
        }
        // The inputs of a spend path reach the artifact beside the constructor's, which share no
        // name, as shadowing ensures in one file.
        let inputs = match member {
            _ if i == me || own.is_abstract => &[][..],
            Member::Function(function) if !function.is_private => &function.parameters[..],
            Member::Tapscript(tapscript) => &tapscript.inputs[..],
            Member::Function(_) => &[],
        };
        let clash = inputs
            .iter()
            .find_map(|input| own.parameters.iter().find(|p| p.name == input.name));
        if let Some(parameter) = clash {
            let shadowed = InheritanceError::InheritedInputShadowed {
                parameter: parameter.name.clone(),
                kind: member.kind().describe(),
                name: member.name().to_string(),
                owner: name_of(i).clone(),
                path: sections[i].path.to_string(),
            };
            return Err(failure(shadowed, parameter.span));
        }
        match member {
            Member::Function(function) => {
                let mut function = function.clone();
                if i != me {
                    let declare = own.is_abstract;
                    inherit_function(&mut function, declare, &bound[i], &reserved, offsets[i])?;
                }
                functions.push(function);
            }
            Member::Tapscript(tapscript) => {
                let mut tapscript = tapscript.clone();
                if i != me {
                    let inherited =
                        inherit_tapscript(&mut tapscript, own.is_abstract, &bound[i], offsets[i]);
                    if let Err(error) = inherited {
                        let file = sections[i].path;
                        let error = CompileError::from(LoadError::from(error)).at(member.span());
                        let source = &loaded.modules[file].source;
                        return Err(locate(file, source, error, Some("validation")));
                    }
                }
                tapscripts.push(tapscript);
            }
        }
    }
    functions.extend(own.functions.iter().filter(|f| f.is_imported()).cloned());
    if !own.is_abstract {
        // The library helpers an inherited body calls.
        for section in &sections[..me] {
            for helper in section
                .contract
                .functions
                .iter()
                .filter(|f| f.is_imported())
            {
                if !functions.iter().any(|f| f.name == helper.name) {
                    functions.push(helper.clone());
                }
            }
        }
    }
    contract.functions = functions;
    contract.tapscripts = tapscripts;
    contract.inherited = inherited;
    Ok(direct)
}

/// Make `function`, written in another file, a member of the contract inheriting it: a
/// declaration when `declare`, else its body with each name it binds that `reserved` holds
/// marked, then each base parameter replaced as `bound` binds it. Its spans move by `offset`.
// TODO(hir): a contract refers to the winning body by id and binds base parameters in a
// substitution, instead of copying and rewriting the body.
fn inherit_function(
    function: &mut models::Function,
    declare: bool,
    bound: &HashMap<String, Bound>,
    reserved: &HashSet<&str>,
    offset: usize,
) -> Result<(), CompileError> {
    if declare {
        function.statements.clear();
        function.attributes.clear();
        function.has_body = false;
    }
    let mut names: HashSet<String> = function.parameters.iter().map(|p| p.name.clone()).collect();
    for_each_binding(&mut function.statements, &mut |name| {
        names.insert(name.clone());
    });
    names.retain(|name| reserved.contains(name.as_str()));
    let mark = |name: &mut String| {
        if names.contains(name.as_str()) {
            name.push(models::RENAMED);
        }
    };
    function
        .parameters
        .iter_mut()
        .for_each(|p| mark(&mut p.name));
    for_each_binding(&mut function.statements, &mut |name| mark(name));
    let literals = bound
        .iter()
        .filter_map(|(name, bound)| match bound {
            Bound::Literal(value) => Some((name.clone(), value.clone())),
            Bound::Parameter(_) => None,
        })
        .collect();
    compiler::constants::fold_statements(&mut function.statements, &literals, &mut Vec::new())?;
    visit_statements(&mut function.statements, &mut |expression| {
        if let ExprKind::Name(path) | ExprKind::ArrayIndex { array: path, .. } =
            &mut expression.kind
        {
            // A name the body binds is never a base parameter, so this marks only its own.
            mark(&mut path.root);
            if let Some(Bound::Parameter(name)) = bound.get(&path.root) {
                path.root = name.clone();
            }
        }
        shift(&mut expression.span, offset);
        Ok(())
    })?;
    shift_statements(&mut function.statements, offset);
    shift(&mut function.span, offset);
    shift(&mut function.declaration, offset);
    shift_attributes(&mut function.attributes, offset);
    for parameter in &mut function.parameters {
        shift(&mut parameter.span, offset);
    }
    Ok(())
}

/// [`inherit_function`] for a tapscript, failing when a tweak base is bound to a value, since
/// only a constructor pubkey can be one.
fn inherit_tapscript(
    tapscript: &mut models::NamedTapscript,
    declare: bool,
    bound: &HashMap<String, Bound>,
    offset: usize,
) -> Result<(), InheritanceError> {
    use models::{KeyExpr, TapItem, TapOperand};
    if declare {
        tapscript.items.clear();
        tapscript.item_spans.clear();
        tapscript.attributes.clear();
        tapscript.has_body = false;
    }
    let operand = |operand: &mut TapOperand| {
        let TapOperand::Name(path) = operand else {
            return;
        };
        match bound.get(&path.root) {
            Some(Bound::Parameter(name)) => path.root = name.clone(),
            Some(Bound::Literal(value)) => *operand = TapOperand::Literal(value.clone()),
            None => {}
        }
    };
    for item in &mut tapscript.items {
        match item {
            TapItem::Hash { hash, .. } => operand(hash),
            TapItem::Older { value, .. } | TapItem::After { value, .. } => operand(value),
            TapItem::Sig { keys, .. } => {
                for key in keys {
                    match key {
                        KeyExpr::Ident(path) => match bound.get(&path.root) {
                            Some(Bound::Parameter(name)) => path.root = name.clone(),
                            Some(Bound::Literal(value)) => *key = KeyExpr::Literal(value.clone()),
                            None => {}
                        },
                        KeyExpr::Tweak { base, .. } => match bound.get(base) {
                            Some(Bound::Parameter(name)) => *base = name.clone(),
                            Some(Bound::Literal(value)) => {
                                return Err(InheritanceError::TweakBaseNotPubkey {
                                    base: base.clone(),
                                    value: value.clone(),
                                });
                            }
                            None => {}
                        },
                        KeyExpr::Literal(_) => {}
                    }
                }
            }
        }
    }
    shift(&mut tapscript.span, offset);
    shift(&mut tapscript.declaration, offset);
    shift_attributes(&mut tapscript.attributes, offset);
    for span in tapscript
        .inputs
        .iter_mut()
        .map(|i| &mut i.span)
        .chain(&mut tapscript.item_spans)
    {
        shift(span, offset);
    }
    Ok(())
}

/// Apply `f` to each name `statements` bind, and to each name they assign to, which a local or
/// parameter binds.
fn for_each_binding(statements: &mut [LocatedStatement], f: &mut impl FnMut(&mut String)) {
    use models::AssignmentTarget::{ArrayIndex, Binding};
    for statement in statements {
        match &mut statement.statement {
            Statement::LetBinding { name, .. } | Statement::Declaration { name, .. } => f(name),
            Statement::VarAssign {
                target: Binding(path) | ArrayIndex { array: path, .. },
                ..
            } => f(&mut path.root),
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                for_each_binding(then_body, f);
                for_each_binding(else_body.as_deref_mut().unwrap_or_default(), f);
            }
            Statement::ForIn {
                index_var,
                value_var,
                body,
                ..
            } => {
                f(index_var);
                f(value_var);
                for_each_binding(body, f);
            }
            Statement::ForRange {
                index_var, body, ..
            } => {
                f(index_var);
                for_each_binding(body, f);
            }
            Statement::ForCount { body, .. } => for_each_binding(body, f),
            _ => {}
        }
    }
}

fn shift(span: &mut Span, offset: usize) {
    span.start += offset;
    span.end += offset;
}

fn shift_attributes(attributes: &mut [models::Attribute], offset: usize) {
    for attribute in attributes {
        shift(&mut attribute.span, offset);
        shift(&mut attribute.name_span, offset);
        for arg in &mut attribute.args {
            let (models::AttributeArg::Name(_, span) | models::AttributeArg::Text(_, span)) = arg;
            shift(span, offset);
        }
    }
}

/// Move the spans `statements` and their nested blocks hold, but not their expressions', by
/// `offset`.
fn shift_statements(statements: &mut [LocatedStatement], offset: usize) {
    for statement in statements {
        shift(&mut statement.span, offset);
        for span in statement.names.iter_mut().chain(&mut statement.branches) {
            shift(span, offset);
        }
        shift_attributes(&mut statement.attributes, offset);
        match &mut statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                shift_statements(then_body, offset);
                shift_statements(else_body.as_deref_mut().unwrap_or_default(), offset);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => shift_statements(body, offset),
            _ => {}
        }
    }
}
