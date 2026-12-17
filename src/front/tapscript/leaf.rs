//! Checks a tapscript on the HIR and resolves what its leaf pushes: its requires must state one of
//! the operator's closures, `condition? · timelock? · multisig`, each operand must be fixed when
//! the address is made, and the witness must hold everything the leaf consumes.

use std::collections::HashSet;
use std::result;

use super::{
    CheckedLeaf, LeafInput, LeafScript, LockValue, Pushed, TapscriptError, Timelock, TimelockKind,
};
use crate::diagnostics::Span;
use crate::front::constants;
use crate::front::program::body::{
    self, BodySourceMap, Expr, ExprId, Key, LocalId, Operator, Place, Res, TapBody, TapCheck,
};
use crate::front::program::ty::Ty;
use crate::front::program::{Binding, DefId, DefKind, Derived, Program};
use crate::front::syntax::ast::{digest_accepts, HashFn, Path, Segment, TimeUnit};
use crate::language::constants::ConstantError;
use crate::language::types::{bytes_of_width, ArkType};
use crate::vm::limits::MAX_STACK_ITEMS;

type Result<T, E = (TapscriptError, Span)> = result::Result<T, E>;

/// The tapscripts whose leaves `contract` holds: those an instance inherits, then its own. A
/// declaration has no leaf; each contract implementing it checks the body's.
pub(crate) fn leaves(program: &Program, contract: DefId) -> Vec<DefId> {
    let inherited = match program.derived(contract) {
        Some(_) => program.inherited(contract, DefKind::Tapscript),
        None => Vec::new(),
    };
    let own = program.children(contract, DefKind::Tapscript);
    let leaves = inherited.into_iter().chain(own);
    leaves.filter(|t| !program.bodiless.contains(t)).collect()
}

/// The leaf of `tapscript` in `contract`, which declares or inherits it.
pub(crate) fn check(program: &Program, contract: DefId, tapscript: DefId) -> Result<CheckedLeaf> {
    let (body, map) = &program.tapscripts[&tapscript];
    let checker = Checker {
        program,
        contract,
        derived: program.derived(contract),
        tapscript,
        name: &program.defs[tapscript].name,
        body,
        map,
    };
    let items = checker.items()?;
    checker.key_widths(&items)?;
    let at_name = |error| (error, program.defs[tapscript].span);
    let closure = checker.closure(&items).map_err(at_name)?;
    checker.leaf(&closure).map_err(at_name)
}

/// What a leaf operand names, with constant indexes evaluated.
struct Operand {
    /// The path as written, or a literal.
    written: String,
    read: Read,
}

enum Read {
    /// A literal, a constant, or a parameter the instance binds to a value.
    Value {
        value: String,
        ty: Ty,
    },
    Input(LocalId),
    /// A constructor value, by its path in the deployed contract.
    Constructor {
        path: Path,
        ty: Ty,
    },
    Operator(Operator),
    /// Nothing a leaf can use.
    Unknown,
}

enum LeafKey<'a> {
    Plain(Operand),
    Tweak {
        base: Operand,
        name: &'a str,
        /// The function the tweak binds, when there is one.
        function: Option<DefId>,
    },
}

impl LeafKey<'_> {
    /// The operator key, bare or tweaked: the operator supplies its signature.
    fn is_operator(&self) -> bool {
        let (LeafKey::Plain(key) | LeafKey::Tweak { base: key, .. }) = self;
        matches!(key.read, Read::Operator(Operator::Key))
    }
}

struct Condition<'a> {
    hash_fn: &'a HashFn,
    preimage: Operand,
    hash: Operand,
}

struct Lock {
    kind: TimelockKind,
    unit: Option<TimeUnit>,
    value: Operand,
}

struct Multisig<'a> {
    keys: Vec<LeafKey<'a>>,
    sigs: Vec<Operand>,
}

/// One require's check, with its operands resolved.
enum Item<'a> {
    Condition(Condition<'a>),
    Timelock(Lock),
    Multisig(Multisig<'a>),
}

/// One of the operator's closures: a multisig, alone or after a CLTV, a CSV, a hash condition, or a
/// condition and a CSV.
struct Closure<'i> {
    condition: Option<&'i Condition<'i>>,
    timelock: Option<&'i Lock>,
    multisig: &'i Multisig<'i>,
}

impl Closure<'_> {
    fn is_csv(&self) -> bool {
        self.timelock
            .is_some_and(|lock| lock.kind == TimelockKind::Csv)
    }
}

struct Checker<'a> {
    program: &'a Program,
    contract: DefId,
    derived: Option<&'a Derived>,
    tapscript: DefId,
    name: &'a str,
    body: &'a TapBody,
    map: &'a BodySourceMap,
}

impl<'a> Checker<'a> {
    fn tapscript(&self) -> String {
        self.name.to_string()
    }

    /// Each require's check; an input feeds at most one preimage or signature, since the witness
    /// carries it once.
    fn items(&self) -> Result<Vec<Item<'a>>> {
        let mut consumed = HashSet::new();
        let mut items = Vec::new();
        for (require, &span) in self.body.requires.iter().zip(&self.map.requires) {
            let at_require = |error| (error, span);
            let (item, taken) = match &require.check {
                TapCheck::Hash {
                    hash_fn,
                    preimage,
                    hash,
                } => {
                    let not_input = || TapscriptError::PreimageNotInput {
                        tapscript: self.tapscript(),
                        preimage: self.text(*preimage),
                        constructor: false,
                    };
                    let condition = Condition {
                        hash_fn,
                        preimage: (self.operand(*preimage).ok_or_else(not_input))
                            .map_err(at_require)?,
                        hash: self.hash_value(*hash).map_err(at_require)?,
                    };
                    (Item::Condition(condition), vec![*preimage])
                }
                TapCheck::Timelock {
                    relative,
                    value,
                    unit,
                } => {
                    let kind = match relative {
                        true => TimelockKind::Csv,
                        false => TimelockKind::Cltv,
                    };
                    let value = self.lock_value(*value).map_err(at_require)?;
                    let unit = *unit;
                    (Item::Timelock(Lock { kind, unit, value }), Vec::new())
                }
                TapCheck::Sig { keys, sigs } => {
                    let keys = keys.iter().map(|key| self.key(key));
                    let keys = keys.collect::<Result<_, _>>().map_err(at_require)?;
                    let operands = sigs.iter().map(|&sig| self.binding(sig));
                    let operands = operands.collect::<Result<_, _>>().map_err(at_require)?;
                    let multisig = Multisig {
                        keys,
                        sigs: operands,
                    };
                    (Item::Multisig(multisig), sigs.clone())
                }
            };
            let operands: Vec<&Operand> = match &item {
                Item::Condition(condition) => vec![&condition.preimage],
                Item::Timelock(_) => Vec::new(),
                Item::Multisig(multisig) => multisig.sigs.iter().collect(),
            };
            for (operand, expr) in operands.into_iter().zip(taken) {
                let Read::Input(input) = operand.read else {
                    continue;
                };
                if !consumed.insert(input) {
                    let error = TapscriptError::WitnessInputReused {
                        tapscript: self.tapscript(),
                        input: operand.written.clone(),
                    };
                    return Err((error, self.map.exprs[&expr]));
                }
            }
            items.push(item);
        }
        Ok(items)
    }

    fn text(&self, expr: ExprId) -> String {
        body::text(&self.body.exprs, expr, &|_, _| None)
    }

    /// The binding `expr` reads, or `None` for any other expression or an index that is not
    /// constant.
    fn operand(&self, expr: ExprId) -> Option<Operand> {
        let place = self.place(expr)?;
        Some(Operand {
            written: place.written.key(),
            read: self.read(&place),
        })
    }

    fn place(&self, expr: ExprId) -> Option<Place> {
        let index = |index: ExprId| self.value(index).ok()?.parse().ok().map(Segment::Index);
        let (mut place, segment) = match &self.body.exprs[expr] {
            Expr::Path(place) => return Some(place.clone()),
            Expr::ArrayIndex { array, index: at } => (array.clone(), index(*at)?),
            Expr::IndexAccess { value, index: at } => (self.place(*value)?, index(*at)?),
            Expr::FieldAccess { value, field } => {
                (self.place(*value)?, Segment::Field(field.clone()))
            }
            _ => return None,
        };
        place.written.segments.push(segment.clone());
        place.segments.push(segment);
        Some(place)
    }

    fn value(&self, expr: ExprId) -> Result<String, ConstantError> {
        constants::evaluate_in(self.program, self.derived, &self.body.exprs, expr)
    }

    fn read(&self, place: &Place) -> Read {
        let def = match place.res {
            Res::Local(local) if place.segments.is_empty() => return Read::Input(local),
            Res::Operator(value) if place.segments.is_empty() => return Read::Operator(value),
            Res::Def(def) => def,
            Res::Local(_) | Res::Operator(_) | Res::Err => return Read::Unknown,
        };
        let parameter = match self.derived.and_then(|derived| derived.bindings.get(&def)) {
            Some(Binding::Value(literal)) => {
                let scalar = match literal.follow(&place.segments) {
                    (part, followed) if followed == place.segments.len() => part.scalar(),
                    _ => None,
                };
                return match (scalar, self.segments_ty(def, &place.segments)) {
                    (Some(value), Some(ty)) => Read::Value {
                        value: value.to_string(),
                        ty,
                    },
                    _ => Read::Unknown,
                };
            }
            Some(Binding::Parameter(own)) => *own,
            None => def,
        };
        match self.program.defs[parameter].kind {
            DefKind::Constant if place.segments.is_empty() => {
                let value = self
                    .program
                    .constants
                    .get(&def)
                    .and_then(|v| v.as_ref().ok());
                let ty = self.program.def_ty(def);
                value.map_or(Read::Unknown, |value| Read::Value {
                    value: value.clone(),
                    ty,
                })
            }
            DefKind::Parameter => {
                let path = Path {
                    root: self.program.defs[parameter].name.clone(),
                    segments: place.segments.clone(),
                };
                match self.segments_ty(parameter, &place.segments) {
                    Some(ty) => Read::Constructor { path, ty },
                    None => Read::Unknown,
                }
            }
            _ => Read::Unknown,
        }
    }

    /// The type of the part of `def` that `segments` read, or `None` where they read nothing.
    fn segments_ty(&self, def: DefId, segments: &[Segment]) -> Option<Ty> {
        let mut ty = self.program.def_ty(def);
        for segment in segments {
            ty = match (segment, &ty) {
                (Segment::Index(index), Ty::Array(element, len)) if index < len => {
                    (**element).clone()
                }
                (Segment::Field(field), _) => self.program.field_ty(&ty, field),
                (Segment::Index(_), _) => Ty::Unknown,
            };
        }
        (ty != Ty::Unknown).then_some(ty)
    }

    fn binding(&self, expr: ExprId) -> Result<Operand, TapscriptError> {
        self.operand(expr)
            .ok_or_else(|| TapscriptError::IndexNotConstant {
                tapscript: self.tapscript(),
                binding: self.text(expr),
            })
    }

    /// A hash: a literal, or the binding it reads.
    fn hash_value(&self, expr: ExprId) -> Result<Operand, TapscriptError> {
        match &self.body.exprs[expr] {
            Expr::Literal(value) => Ok(Operand {
                written: value.clone(),
                read: Read::Value {
                    value: value.clone(),
                    ty: Ty::Bytes,
                },
            }),
            _ => self.binding(expr),
        }
    }

    /// A timelock's value: an expression of constants as its value, or the binding it reads.
    fn lock_value(&self, expr: ExprId) -> Result<Operand, TapscriptError> {
        if let Ok(value) = self.value(expr) {
            return Ok(Operand {
                written: value.clone(),
                read: Read::Value { value, ty: Ty::Int },
            });
        }
        self.operand(expr)
            .ok_or_else(|| TapscriptError::TimelockNotOperand {
                tapscript: self.tapscript(),
                value: self.text(expr),
            })
    }

    fn key(&self, key: &'a Key) -> Result<LeafKey<'a>, TapscriptError> {
        Ok(match key {
            Key::Expr(expr) => LeafKey::Plain(self.binding(*expr)?),
            Key::Tweak {
                base,
                name,
                function,
            } => LeafKey::Tweak {
                base: Operand {
                    written: base.written.key(),
                    read: self.read(base),
                },
                name,
                function: match function {
                    Res::Def(function) => {
                        Some(self.program.dispatch(self.derived, *function, name))
                    }
                    _ => None,
                },
            },
        })
    }

    /// BIP-342 checks accept any signature for a key of a non-zero length other than 32.
    fn key_widths(&self, items: &[Item]) -> Result<()> {
        for (item, &span) in items.iter().zip(&self.map.requires) {
            let Item::Multisig(multisig) = item else {
                continue;
            };
            for key in &multisig.keys {
                let Some(key) = literal_key(key) else {
                    continue;
                };
                let bytes = key.len().saturating_sub(2) / 2;
                if bytes != 32 {
                    let error = TapscriptError::KeyWidth {
                        tapscript: self.tapscript(),
                        key: key.to_string(),
                        bytes,
                    };
                    return Err((error, span));
                }
            }
        }
        Ok(())
    }

    /// The closure `items` state, in source order: the compiler does not reorder, so any
    /// out-of-order, duplicate or unrepresentable combination is an error.
    fn closure<'i>(&self, items: &'i [Item]) -> Result<Closure<'i>, TapscriptError> {
        let tapscript = || self.tapscript();
        let (mut condition, mut timelock, mut multisig) = (None, None, None);
        for item in items {
            match item {
                Item::Condition(item) => {
                    if multisig.is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::ConditionAfterMultisig { tapscript });
                    }
                    if timelock.is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::ConditionAfterTimelock { tapscript });
                    }
                    if condition.replace(item).is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::SecondCondition { tapscript });
                    }
                }
                Item::Timelock(item) => {
                    if multisig.is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::TimelockAfterMultisig { tapscript });
                    }
                    if timelock.replace(item).is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::SecondTimelock { tapscript });
                    }
                }
                Item::Multisig(item) => {
                    if multisig.replace(item).is_some() {
                        let tapscript = tapscript();
                        return Err(TapscriptError::SecondSignatureCheck { tapscript });
                    }
                }
            }
        }
        let multisig = multisig.ok_or_else(|| TapscriptError::MissingSignatureCheck {
            tapscript: tapscript(),
        })?;
        if condition.is_some() && timelock.is_some_and(|lock| lock.kind == TimelockKind::Cltv) {
            let tapscript = tapscript();
            return Err(TapscriptError::ConditionWithCltv { tapscript });
        }
        Ok(Closure {
            condition,
            timelock,
            multisig,
        })
    }

    fn leaf(&self, closure: &Closure) -> Result<CheckedLeaf, TapscriptError> {
        let keys = &closure.multisig.keys;
        self.function_leaf(closure)?;
        let pushed = self.keys(keys)?;
        self.signatures(closure.multisig)?;
        let condition = closure.condition.map(|condition| self.condition(condition));
        let condition = condition.transpose()?;
        let timelock = closure.timelock.map(|lock| self.timelock(lock));
        let timelock = timelock.transpose()?;
        // LIMITATION: whether a CLTV may use seconds or blocks is left to the operator; check it
        // here once the compiler has a source for that policy.
        let forfeit = !closure.is_csv();
        if forfeit && !keys.iter().any(LeafKey::is_operator) {
            let tapscript = self.tapscript();
            return Err(TapscriptError::ForfeitWithoutOperator { tapscript });
        }
        // The whole witness, then a pushed key or hash, or a pinned preimage's size and width.
        let pinned = matches!(condition, Some((_, Some(_), _)));
        let items = self.body.inputs.len() + 1 + usize::from(pinned);
        if items > MAX_STACK_ITEMS {
            let tapscript = self.tapscript();
            return Err(TapscriptError::StackLimit { tapscript, items });
        }
        let group = self.tweaked(keys)?.map_or(self.name, |(name, _)| name);
        let injected: Vec<LocalId> = (keys.iter().zip(&closure.multisig.sigs))
            .filter_map(|(key, sig)| match sig.read {
                Read::Input(input) if key.is_operator() => Some(input),
                _ => None,
            })
            .collect();
        let witness = self.body.inputs.iter().map(|input| LeafInput {
            name: self.body.locals[*input].name.clone(),
            ty: self.map.types[input].clone(),
            injected: injected.contains(input),
        });
        Ok(CheckedLeaf {
            tapscript: self.tapscript,
            script: LeafScript {
                condition,
                timelock,
                keys: pushed,
            },
            name: self.tapscript(),
            group: group.to_string(),
            witness: witness.collect(),
            forfeit,
        })
    }

    /// `function`, unless it is one that no leaf can tweak a key to.
    fn tweakable(&self, function: DefId) -> Result<DefId, TapscriptError> {
        if self.program.tests.contains(&function) {
            return Err(TapscriptError::TestBinding {
                tapscript: self.tapscript(),
                func: self.program.defs[function].name.clone(),
            });
        }
        let is_static = self.program.statics.contains(&function);
        if is_static || self.program.declared_types.contains_key(&function) {
            return Err(TapscriptError::HelperBinding {
                tapscript: self.tapscript(),
                func: self.program.defs[function].name.clone(),
                is_static,
            });
        }
        Ok(function)
    }

    /// The one function `keys` tweak to, as written and resolved: a leaf joins one spend group.
    fn tweaked<'k>(
        &self,
        keys: &'k [LeafKey],
    ) -> Result<Option<(&'k str, Option<DefId>)>, TapscriptError> {
        let mut tweaks = keys.iter().filter_map(|key| match key {
            LeafKey::Tweak { name, function, .. } => Some((*name, *function)),
            LeafKey::Plain(_) => None,
        });
        let first = tweaks.next();
        if tweaks.any(|tweak| Some(tweak) != first) {
            let tapscript = self.tapscript();
            return Err(TapscriptError::TweakTargetsDiffer { tapscript });
        }
        Ok(first)
    }

    /// A leaf named after a function tweaks a key to that function, so the leaf binds its Arkade
    /// Script. Unless the function is private, the leaf has no CSV delay, since a CSV leaf sits
    /// beside the function's default leaf, which carries that name.
    fn function_leaf(&self, closure: &Closure) -> Result<(), TapscriptError> {
        let (program, contract, kind) = (self.program, self.contract, DefKind::Function);
        let own = program.member(contract, kind, self.name);
        let function = own.or_else(|| program.inherited_member(contract, kind, self.name));
        let Some(function) = function else {
            return Ok(());
        };
        self.tweakable(function)?;
        let tapscript = self.tapscript();
        match self.tweaked(&closure.multisig.keys)? {
            None => Err(TapscriptError::MissingFunctionTweak { tapscript }),
            Some((func, target)) if target != Some(function) => {
                let func = func.to_string();
                Err(TapscriptError::TweakToOtherFunction { tapscript, func })
            }
            Some(_) if closure.is_csv() && !program.private.contains(&function) => {
                Err(TapscriptError::CsvDelayOnFunctionLeaf { tapscript })
            }
            Some(_) => Ok(()),
        }
    }

    /// `operand` pushed as `role`: the path and type of a scalar constructor value, or `None`. An
    /// input is an error, since the script is fixed when the address is made.
    fn fixed<'o>(
        &self,
        operand: &'o Operand,
        role: &'static str,
    ) -> Result<Option<(&'o Path, ArkType)>, TapscriptError> {
        match &operand.read {
            Read::Input(_) => Err(TapscriptError::InputInLeafScript {
                tapscript: self.tapscript(),
                name: operand.written.clone(),
                role,
            }),
            Read::Constructor { path, ty } => {
                let ty = self
                    .program
                    .ark_type(self.program.defs[self.tapscript].file, ty);
                let scalar = !matches!(ty, ArkType::Struct(_) | ArkType::Array(..));
                Ok(scalar.then_some((path, ty)))
            }
            Read::Value { .. } | Read::Operator(_) | Read::Unknown => Ok(None),
        }
    }

    /// The constructor pubkey `operand` reads, if it reads one.
    fn pubkey(&self, operand: &Operand) -> Result<Option<String>, TapscriptError> {
        let fixed = self.fixed(operand, "key")?;
        let pubkey = fixed.filter(|(_, ty)| *ty == ArkType::Bytes);
        Ok(pubkey.map(|(path, _)| path.key()))
    }

    fn keys(&self, keys: &[LeafKey]) -> Result<Vec<Pushed>, TapscriptError> {
        let mut pushed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(key) = literal_key(key) {
                pushed.push(Pushed::Literal(key.to_string()));
                continue;
            }
            let tapscript = self.tapscript();
            pushed.push(match key {
                LeafKey::Plain(_) if key.is_operator() => Pushed::Operator(Operator::Key),
                LeafKey::Plain(operand) => match self.pubkey(operand)? {
                    Some(name) => Pushed::Constructor(name),
                    None => {
                        let key = operand.written.clone();
                        return Err(TapscriptError::UnknownKey { tapscript, key });
                    }
                },
                LeafKey::Tweak {
                    base,
                    name,
                    function,
                } => {
                    let func = name.to_string();
                    let pubkey = match key.is_operator() {
                        true => None,
                        false => Some(self.pubkey(base)?.ok_or_else(|| {
                            TapscriptError::InvalidTweakBase {
                                tapscript: tapscript.clone(),
                                base: base.written.clone(),
                                func: func.clone(),
                            }
                        })?),
                    };
                    let Some(function) = function else {
                        return Err(TapscriptError::UnknownTweakFunction {
                            tapscript,
                            base: base.written.clone(),
                            func,
                        });
                    };
                    self.tweakable(*function)?;
                    match pubkey {
                        None => Pushed::TweakedOperator(func),
                        Some(base) => Pushed::TweakedConstructor { base, func },
                    }
                }
            });
        }
        let ambiguous = keys.iter().find_map(|key| match key {
            LeafKey::Tweak { base, name, .. } if !key.is_operator() => {
                let other = |key: &LeafKey| match key {
                    LeafKey::Tweak {
                        base: b, name: f, ..
                    } => b.written == base.written && f != name,
                    LeafKey::Plain(_) => false,
                };
                keys.iter().any(other).then_some(&base.written)
            }
            _ => None,
        });
        if let Some(base) = ambiguous {
            let (tapscript, base) = (self.tapscript(), base.clone());
            return Err(TapscriptError::AmbiguousTweakTargets { tapscript, base });
        }
        self.tweaked(keys)?;
        Ok(pushed)
    }

    /// A missing or misaligned signature yields a witness that cannot satisfy the closure.
    fn signatures(&self, Multisig { keys, sigs }: &Multisig) -> Result<(), TapscriptError> {
        if sigs.len() != keys.len() {
            return Err(TapscriptError::SignatureCountMismatch {
                tapscript: self.tapscript(),
                keys: keys.len(),
                signatures: sigs.len(),
            });
        }
        let signature = |sig: &&Operand| match sig.read {
            Read::Input(input) => self.input_ty(input) == Ty::Signature,
            _ => false,
        };
        match sigs.iter().find(|sig| !signature(sig)) {
            Some(sig) => Err(TapscriptError::UndeclaredSignature {
                tapscript: self.tapscript(),
                signature: sig.written.clone(),
            }),
            None => Ok(()),
        }
    }

    fn input_ty(&self, input: LocalId) -> Ty {
        let ty = self.body.locals[input].ty.as_ref();
        ty.map_or(Ty::Unknown, |ty| self.program.ty(ty))
    }

    /// The digest, the preimage width its input's type pins, and the hash.
    fn condition(
        &self,
        Condition {
            hash_fn,
            preimage,
            hash,
        }: &Condition,
    ) -> Result<(HashFn, Option<usize>, Pushed), TapscriptError> {
        let Read::Input(input) = preimage.read else {
            return Err(TapscriptError::PreimageNotInput {
                tapscript: self.tapscript(),
                preimage: preimage.written.clone(),
                constructor: matches!(preimage.read, Read::Constructor { .. }),
            });
        };
        let literal = matches!(hash.read, Read::Value { .. });
        let (pushed, text, found) = match &hash.read {
            Read::Value { value, .. } if value.starts_with("0x") => {
                let found = bytes_of_width(Some((value.len() - 2) / 2));
                (Pushed::Literal(value.clone()), value, found)
            }
            _ => {
                let Some((path, found)) = self.fixed(hash, "hash value")? else {
                    return Err(TapscriptError::HashValueNotParameter {
                        tapscript: self.tapscript(),
                        hash: hash.written.clone(),
                    });
                };
                (Pushed::Constructor(path.key()), &hash.written, found)
            }
        };
        // A literal types as `bytes` only when it is neither 20 nor 32 bytes, so it never equals
        // a digest.
        let unsized_literal = literal && found == ArkType::Bytes;
        if unsized_literal || !digest_accepts(hash_fn, &found) {
            return Err(TapscriptError::HashValueType {
                tapscript: self.tapscript(),
                hash_fn: hash_fn.name(),
                hash: text.clone(),
                found: found.as_str(),
                expected: hash_fn.digest_type(),
            });
        }
        let hash_fn = HashFn::clone(hash_fn);
        Ok((hash_fn, self.input_ty(input).width(), pushed))
    }

    fn timelock(
        &self,
        &Lock {
            kind,
            unit,
            ref value,
        }: &Lock,
    ) -> Result<Timelock, TapscriptError> {
        let tapscript = self.tapscript();
        let call = match kind {
            TimelockKind::Csv => "older",
            TimelockKind::Cltv => "after",
        };
        if kind == TimelockKind::Csv && matches!(value.read, Read::Operator(Operator::ExitDelay)) {
            if unit.is_some() {
                return Err(TapscriptError::ExitDelayWithUnit { tapscript });
            }
            let value = LockValue::Operator(Operator::ExitDelay);
            return Ok(Timelock { kind, unit, value });
        }
        let written = value.written.clone();
        let operand = match unit {
            Some(TimeUnit::Blocks) => format!("blocks({written})"),
            Some(TimeUnit::Seconds) => format!("seconds({written})"),
            None => written.clone(),
        };
        let number = match &value.read {
            Read::Value { value, .. } => timelock_number(value),
            _ => None,
        };
        let Some(n) = number else {
            let declared = self.fixed(value, "timelock")?;
            if unit.is_some() {
                return Err(TapscriptError::TimelockNotInteger {
                    tapscript,
                    call,
                    operand,
                    raw: declared.map(|_| written),
                });
            }
            let value = written;
            return match declared {
                None => Err(TapscriptError::TimelockNotOperand { tapscript, value }),
                Some((_, ty)) if ty != ArkType::Int => Err(TapscriptError::TimelockType {
                    tapscript,
                    value,
                    found: ty.as_str(),
                }),
                Some((path, _)) => Ok(Timelock {
                    kind,
                    unit,
                    value: LockValue::Constructor(path.key()),
                }),
            };
        };
        match timelock_range(kind, unit, n) {
            Ok(n) => Ok(Timelock {
                kind,
                unit,
                value: LockValue::Number(n),
            }),
            Err(expected) => Err(TapscriptError::TimelockOutOfRange {
                tapscript,
                call,
                operand,
                expected,
            }),
        }
    }
}

/// The `0x`-prefixed hex of a key that is a pubkey constant or a literal base argument.
fn literal_key<'k>(key: &'k LeafKey) -> Option<&'k str> {
    match key {
        LeafKey::Plain(Operand {
            read:
                Read::Value {
                    value,
                    ty: Ty::Bytes | Ty::Pubkey,
                },
            ..
        }) => Some(value),
        _ => None,
    }
}

/// The value of a numeric timelock operand, or `None` for a name. Out-of-range
/// digit strings saturate so range checks reject them.
fn timelock_number(value: &str) -> Option<i128> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(if digits == value {
        i128::MAX
    } else {
        i128::MIN
    }))
}

/// `n` as a timelock of `kind` in `unit`, or the range it is out of.
fn timelock_range(
    kind: TimelockKind,
    unit: Option<TimeUnit>,
    n: i128,
) -> Result<u32, &'static str> {
    let (valid, expected) = match (kind, unit) {
        // BIP68 ignores bits 16-21 and 23-30, and bit 31 disables the lock.
        (TimelockKind::Csv, None) => (
            n & !(0xffff | 1 << 22) == 0 && n & 0xffff != 0,
            "a BIP68 sequence that sets only the 16 value bits, not all zero, and the type flag \
             (bit 22); write blocks(n) or seconds(n)",
        ),
        (TimelockKind::Csv, Some(TimeUnit::Blocks)) => {
            ((1..=0xffff).contains(&n), "1..=65535 blocks")
        }
        (TimelockKind::Csv, Some(TimeUnit::Seconds)) => (
            (1..=0xffff * 512).contains(&n) && n % 512 == 0,
            "a multiple of 512 in 512..=33553920 seconds",
        ),
        (TimelockKind::Cltv, None) => (n >= 0, "a locktime in 0..=4294967295"),
        (TimelockKind::Cltv, Some(TimeUnit::Blocks)) => (
            (1..500_000_000).contains(&n),
            "a block height in 1..=499999999",
        ),
        (TimelockKind::Cltv, Some(TimeUnit::Seconds)) => (
            n >= 500_000_000,
            "a Unix timestamp in 500000000..=4294967295",
        ),
    };
    u32::try_from(n).ok().filter(|_| valid).ok_or(expected)
}
