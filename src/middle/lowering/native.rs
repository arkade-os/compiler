//! Lowers introspection, asset and builtin expressions onto the opcodes that compute them.

use super::{leaf_types, unsupported, Lowerer, Result, Tree};
use crate::front::constants;
use crate::front::program::body::{Expr, ExprId, Res};
use crate::front::program::ty::Ty as HirTy;
use crate::front::program::{Binding, DefKind};
use crate::front::syntax::ast::{AssetLookupSource, GroupIOSource};
use crate::language::builtins::{Builtin, BuiltinId, Lowering};
use crate::language::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};
use crate::middle::ir::{Check, InstKind, RegionId, Ty, ValueId};
use crate::vm::Literal;
use crate::vm::Opcode;

impl Lowerer<'_, '_> {
    /// The value of `expr` when it is one of the expressions this module lowers.
    pub(super) fn native(&mut self, region: RegionId, expr: ExprId) -> Result<Tree<ValueId>> {
        let whole = |this: &Self| leaf_types(this.program, &this.types.exprs[&expr]);
        Ok(match &self.body.exprs[expr] {
            Expr::This(property) => Tree::Leaf(self.op(region, this(*property), &[], Ty::Int)),
            Expr::TxIntrospection(property) => {
                let (opcode, ty) = tx(*property);
                Tree::Leaf(self.op(region, opcode, &[], ty))
            }
            Expr::InputIntrospection { index, property } => {
                let index = self.scalar(region, *index)?;
                let (opcode, part) = input(*property);
                self.inspect(region, opcode, vec![index], whole(self)?, part)?
            }
            Expr::OutputIntrospection { index, property } => {
                let index = self.scalar(region, *index)?;
                let (opcode, part) = output(*property);
                self.inspect(region, opcode, vec![index], whole(self)?, part)?
            }
            Expr::AssetLookup {
                source,
                index,
                asset_id,
            } => {
                let [amount, found] = self.lookup(region, source, *index, *asset_id)?;
                self.check(region, Opcode::Verify, &[found]);
                Tree::Leaf(amount)
            }
            Expr::AssetHas {
                source,
                index,
                asset_id,
            } => Tree::Leaf(self.lookup(region, source, *index, *asset_id)?[1]),
            Expr::AssetTryLookup {
                source,
                index,
                asset_id,
            } => {
                let found = self.lookup(region, source, *index, *asset_id)?;
                whole(self)?.refill(&mut found.into_iter())
            }
            Expr::AssetCount { source, index } => {
                let index = self.scalar(region, *index)?;
                let opcode = match source {
                    AssetLookupSource::Input => Opcode::InspectInAssetCount,
                    AssetLookupSource::Output => Opcode::InspectOutAssetCount,
                };
                Tree::Leaf(self.op(region, opcode, &[index], Ty::Int))
            }
            Expr::AssetAt {
                source,
                io_index,
                asset_index,
                property,
            } => {
                let args = vec![
                    self.scalar(region, *io_index)?,
                    self.scalar(region, *asset_index)?,
                ];
                let opcode = match source {
                    AssetLookupSource::Input => Opcode::InspectInAssetAt,
                    AssetLookupSource::Output => Opcode::InspectOutAssetAt,
                };
                let types = [Ty::Bytes32, Ty::Int, Ty::Int];
                let [txid, gidx, amount] = self.op_results(region, opcode, args, types);
                match property {
                    None => whole(self)?.refill(&mut [txid, gidx, amount].into_iter()),
                    Some(AssetProperty::AssetId) => {
                        whole(self)?.refill(&mut [txid, gidx].into_iter())
                    }
                    Some(AssetProperty::Amount) => Tree::Leaf(amount),
                }
            }
            Expr::GroupLookup { asset_id } => {
                let [group, found] = self.find_group(region, *asset_id)?;
                self.check(region, Opcode::Verify, &[found]);
                Tree::Leaf(group)
            }
            Expr::GroupHas { asset_id } => Tree::Leaf(self.find_group(region, *asset_id)?[1]),
            Expr::AssetGroupAt { index } => Tree::Leaf(self.scalar(region, *index)?),
            Expr::AssetGroupsLength => {
                Tree::Leaf(self.op(region, Opcode::InspectNumAssetGroups, &[], Ty::Int))
            }
            Expr::GroupProperty { group, property } => {
                let group = self.scalar(region, *group)?;
                self.group_property(region, group, *property, whole(self)?)?
            }
            Expr::GroupControlIs { group, asset_id } => {
                let group = self.scalar(region, *group)?;
                let [ctrl_txid, ctrl_gidx, _] = self.control_asset(region, group);
                let [txid, gidx] = self.asset_id_parts(region, *asset_id)?;
                let gidx = self.op(region, Opcode::NumEqual, &[ctrl_gidx, gidx], Ty::Bool);
                let txid = self.op(region, Opcode::Equal, &[ctrl_txid, txid], Ty::Bool);
                Tree::Leaf(self.op(region, Opcode::BoolAnd, &[gidx, txid], Ty::Bool))
            }
            Expr::GroupIoAccess {
                group,
                io_index,
                source,
                property,
            } => {
                let args = vec![
                    self.scalar(region, *group)?,
                    self.scalar(region, *io_index)?,
                ];
                self.group_record(region, args, source, *property, whole(self)?)?
            }
            Expr::IntentInspect {
                path,
                presence_only,
            } => {
                let path = self.scalar(region, *path)?;
                let opcode = Opcode::InspectIntentMessage;
                let [value, found] =
                    self.op_results(region, opcode, vec![path], [Ty::Bytes, Ty::Bool]);
                if *presence_only {
                    Tree::Leaf(found)
                } else {
                    self.check(region, Opcode::Verify, &[found]);
                    Tree::Leaf(value)
                }
            }
            Expr::PacketInspect {
                packet_type,
                presence_only,
            } => {
                let args = vec![self.scalar(region, *packet_type)?];
                self.packet(region, Opcode::InspectPacket, args, *presence_only)
            }
            Expr::InputPacketInspect {
                index,
                packet_type,
                presence_only,
            } => {
                let args = vec![
                    self.scalar(region, *packet_type)?,
                    self.scalar(region, *index)?,
                ];
                self.packet(region, Opcode::InspectInputPacket, args, *presence_only)
            }
            Expr::Tunnel {
                output_index,
                policy,
                exceptions,
            } => {
                let mut args = vec![self.scalar(region, *output_index)?];
                let mut flags = 0;
                for (bit, &flag) in policy.iter().enumerate() {
                    match constants::evaluate_in(
                        self.program,
                        self.derived(),
                        &self.body.exprs,
                        flag,
                    )
                    .as_deref()
                    {
                        Ok("true" | "1") => flags |= 1 << bit,
                        Ok("false" | "0") => {}
                        _ => return unsupported("a tunnel policy flag that is not constant"),
                    }
                }
                args.push(self.int(region, flags));
                for &exception in exceptions {
                    args.extend(self.asset_id_parts(region, exception)?);
                }
                args.push(self.int(region, exceptions.len()));
                let ty = leaf_types(self.program, &self.types.exprs[&expr])?.leaves()[0];
                let tunnel = InstKind::Op(Opcode::Tunnel);
                Tree::Leaf(self.push_value(region, tunnel, args, ty))
            }
            Expr::Cast { target, data } => Tree::Leaf(self.cast(region, target, *data)?),
            Expr::Builtin { builtin, args } => self.builtin(region, expr, builtin, args)?,
            Expr::Call { name, .. } => return unsupported(format!("a call to `{name}`")),
            Expr::ContractInstance {
                contract,
                name: name_written,
                args,
            } => {
                // The artifact names a child as the entry file does, by a stand-in where it must.
                let names = &self.program.files[self.context.entry_file].names;
                let name = match contract {
                    Res::Def(def) => names.iter().find(|(_, d)| *d == def).map(|(n, _)| n),
                    _ => None,
                };
                let name = name.cloned().unwrap_or_else(|| name_written.clone());
                let args = args.iter().map(|&arg| self.child_arg(arg));
                let args = args.collect::<Result<Vec<_>>>()?.concat();
                let kind = InstKind::Contract { name, args };
                let program = self.push_value(region, kind, Vec::new(), Ty::Bytes32);
                let version = self.int(region, 1);
                whole(self)?.refill(&mut [program, version].into_iter())
            }
            _ => unreachable!("the caller lowers the other expressions"),
        })
    }

    /// Fails the spend while the operator checks a proof, as `require(!tx.proof.has("type"));` does.
    /// The opcode reports the same miss outside a proof as for a field its message lacks, so this
    /// relies on every proof message carrying `type`, which the operator's parser ensures.
    pub(super) fn reject_proof(&mut self, region: RegionId) {
        let path = InstKind::Const(Literal::Bytes(b"type".to_vec()));
        let path = self.push_value(region, path, Vec::new(), Ty::Bytes);
        let opcode = Opcode::InspectIntentMessage;
        let [_, found] = self.op_results(region, opcode, vec![path], [Ty::Bytes, Ty::Bool]);
        let missing = self.op(region, Opcode::Not, &[found], Ty::Bool);
        self.check(region, Opcode::Verify, &[missing]);
    }

    /// A child contract's argument as its placeholder spells it, a struct as its leaves.
    fn child_arg(&self, arg: ExprId) -> Result<Vec<String>> {
        match &self.body.exprs[arg] {
            Expr::Literal(text) => Ok(vec![text.clone()]),
            Expr::Path(place) => match place.res {
                Res::Def(def) if self.program.defs[def].kind == DefKind::Constant => {
                    let Some(Ok(value)) = self.program.constants.get(&def) else {
                        return unsupported("a constant without a value");
                    };
                    // The rules admit only `.length` after a constant.
                    match (place.segments.is_empty(), value.strip_prefix("0x")) {
                        (true, _) => Ok(vec![value.clone()]),
                        (false, Some(hex)) if hex.len().is_multiple_of(2) => {
                            Ok(vec![(hex.len() / 2).to_string()])
                        }
                        (false, _) => {
                            unsupported("the length of a constant that is not whole bytes")
                        }
                    }
                }
                Res::Def(def) => {
                    let mut written = place.written.clone();
                    match self.derived().and_then(|i| i.bindings.get(&def)) {
                        Some(Binding::Value(literal)) => {
                            let segments = &place.segments;
                            let (scalars, used) =
                                super::bound_scalars(self.program, def, literal, segments)?;
                            if used < segments.len() {
                                return unsupported("a member of a literal bound to a parameter");
                            }
                            let leaves = scalars.leaves().into_iter();
                            return Ok(leaves.map(|(value, _)| value.to_string()).collect());
                        }
                        Some(Binding::Parameter(own)) => {
                            written.root = self.program.defs[*own].name.clone();
                        }
                        None => {}
                    }
                    let layout = leaf_types(self.program, &self.types.exprs[&arg])?;
                    let names = super::leaf_names(&written.key(), &layout);
                    Ok(names.iter().map(|name| format!("<{name}>")).collect())
                }
                _ => unsupported("a child contract argument known only when spending"),
            },
            _ => unsupported("a computed child contract argument"),
        }
    }

    fn op_results<const N: usize>(
        &mut self,
        region: RegionId,
        opcode: Opcode,
        args: Vec<ValueId>,
        types: [Ty; N],
    ) -> [ValueId; N] {
        let inst = self.push(region, InstKind::Op(opcode), args, &types);
        let results = self.function.insts[inst].results.clone();
        results.try_into().expect("a result per type")
    }

    /// An inspection's results, or its result `part` alone, as a value of type `whole`.
    fn inspect(
        &mut self,
        region: RegionId,
        opcode: Opcode,
        args: Vec<ValueId>,
        whole: Tree<Ty>,
        part: Option<usize>,
    ) -> Result<Tree<ValueId>> {
        let (_, pushes) = opcode
            .stack_effect()
            .expect("an inspection pushes a fixed count");
        let types = match part {
            None => whole.leaves(),
            Some(_) => vec![Ty::Bytes, Ty::Int],
        };
        if types.len() != pushes {
            return unsupported("an inspection whose type does not match its opcode");
        }
        let inst = self.push(region, InstKind::Op(opcode), args, &types);
        let results = self.function.insts[inst].results.clone();
        Ok(match part {
            None => whole.refill(&mut results.into_iter()),
            Some(part) => Tree::Leaf(results[part]),
        })
    }

    /// An asset id's txid, then its gidx.
    fn asset_id_parts(&mut self, region: RegionId, asset_id: ExprId) -> Result<[ValueId; 2]> {
        match self.expr(region, asset_id)?.leaves().try_into() {
            Ok(pair) => Ok(pair),
            Err(_) => unsupported("an asset id that is not a txid and a gidx"),
        }
    }

    fn lookup(
        &mut self,
        region: RegionId,
        source: &AssetLookupSource,
        index: ExprId,
        asset_id: ExprId,
    ) -> Result<[ValueId; 2]> {
        let mut args = vec![self.scalar(region, index)?];
        args.extend(self.asset_id_parts(region, asset_id)?);
        let opcode = match source {
            AssetLookupSource::Input => Opcode::InspectInAssetLookup,
            AssetLookupSource::Output => Opcode::InspectOutAssetLookup,
        };
        Ok(self.op_results(region, opcode, args, [Ty::Int, Ty::Bool]))
    }

    fn find_group(&mut self, region: RegionId, asset_id: ExprId) -> Result<[ValueId; 2]> {
        let args = self.asset_id_parts(region, asset_id)?.to_vec();
        let opcode = Opcode::FindAssetGroupByAssetId;
        Ok(self.op_results(region, opcode, args, [Ty::Int, Ty::Bool]))
    }

    /// The group's control asset id and whether it has one.
    fn control_asset(&mut self, region: RegionId, group: ValueId) -> [ValueId; 3] {
        let types = [Ty::Bytes32, Ty::Int, Ty::Bool];
        self.op_results(region, Opcode::InspectAssetGroupCtrl, vec![group], types)
    }

    pub(super) fn group_property(
        &mut self,
        region: RegionId,
        group: ValueId,
        property: GroupProperty,
        whole: Tree<Ty>,
    ) -> Result<Tree<ValueId>> {
        let aggregate = |this: &mut Self, opcode: Opcode, outputs: bool| {
            let source = this.int(region, usize::from(outputs));
            this.op(region, opcode, &[group, source], Ty::Int)
        };
        Ok(match property {
            GroupProperty::SumInputs => {
                Tree::Leaf(aggregate(self, Opcode::InspectAssetGroupSum, false))
            }
            GroupProperty::SumOutputs => {
                Tree::Leaf(aggregate(self, Opcode::InspectAssetGroupSum, true))
            }
            GroupProperty::NumInputs => {
                Tree::Leaf(aggregate(self, Opcode::InspectAssetGroupNum, false))
            }
            GroupProperty::NumOutputs => {
                Tree::Leaf(aggregate(self, Opcode::InspectAssetGroupNum, true))
            }
            GroupProperty::Delta => {
                let outputs = aggregate(self, Opcode::InspectAssetGroupSum, true);
                let inputs = aggregate(self, Opcode::InspectAssetGroupSum, false);
                Tree::Leaf(self.op(region, Opcode::Sub, &[outputs, inputs], Ty::Int))
            }
            GroupProperty::HasControl => Tree::Leaf(self.control_asset(region, group)[2]),
            GroupProperty::ControlAssetId => {
                let [txid, gidx, found] = self.control_asset(region, group);
                self.check(region, Opcode::Verify, &[found]);
                whole.refill(&mut [txid, gidx].into_iter())
            }
            GroupProperty::MetadataHash => {
                let opcode = Opcode::InspectAssetGroupMetadataHash;
                Tree::Leaf(self.op(region, opcode, &[group], Ty::Bytes32))
            }
            GroupProperty::AssetId => {
                let opcode = Opcode::InspectAssetGroupAssetId;
                let ids = self.op_results(region, opcode, vec![group], [Ty::Bytes32, Ty::Int]);
                whole.refill(&mut ids.into_iter())
            }
            GroupProperty::IsFresh => {
                let opcode = Opcode::InspectAssetGroupAssetId;
                let [txid, _] =
                    self.op_results(region, opcode, vec![group], [Ty::Bytes32, Ty::Int]);
                let this_tx = self.op(region, Opcode::Txid, &[], Ty::Bytes32);
                Tree::Leaf(self.op(region, Opcode::Equal, &[txid, this_tx], Ty::Bool))
            }
        })
    }

    pub(super) fn group_record(
        &mut self,
        region: RegionId,
        mut args: Vec<ValueId>,
        source: &GroupIOSource,
        property: Option<GroupIoProperty>,
        whole: Tree<Ty>,
    ) -> Result<Tree<ValueId>> {
        let record = match (source, property) {
            (GroupIOSource::Inputs, Some(GroupIoProperty::Txid)) => {
                let kind = InstKind::GroupInput {
                    field: Some(GroupIoProperty::Txid),
                };
                return Ok(Tree::Leaf(self.push_value(region, kind, args, Ty::Bytes32)));
            }
            (GroupIOSource::Inputs, _) => {
                let kind = InstKind::GroupInput { field: None };
                let inst = self.push(region, kind, args, &[Ty::Int; 3]);
                self.function.insts[inst].results.clone()
            }
            (GroupIOSource::Outputs, Some(GroupIoProperty::Txid)) => {
                return unsupported("an output record's txid");
            }
            (GroupIOSource::Outputs, _) => {
                args.push(self.int(region, 1));
                let opcode = Opcode::InspectAssetGroup;
                self.op_results(region, opcode, args, [Ty::Int; 3]).to_vec()
            }
        };
        Ok(match property {
            None => whole.refill(&mut record.into_iter()),
            Some(GroupIoProperty::Type) => Tree::Leaf(record[0]),
            Some(GroupIoProperty::Index) => Tree::Leaf(record[1]),
            Some(GroupIoProperty::Amount) => Tree::Leaf(record[2]),
            Some(GroupIoProperty::Txid) => unreachable!("returned above"),
        })
    }

    /// The bytes a packet inspection finds, which must be there, or whether it found them.
    fn packet(
        &mut self,
        region: RegionId,
        opcode: Opcode,
        args: Vec<ValueId>,
        presence_only: bool,
    ) -> Tree<ValueId> {
        let [bytes, found] = self.op_results(region, opcode, args, [Ty::Bytes, Ty::Bool]);
        if presence_only {
            return Tree::Leaf(found);
        }
        let one = self.int(region, 1);
        self.check(region, Opcode::EqualVerify, &[found, one]);
        Tree::Leaf(bytes)
    }

    fn cast(&mut self, region: RegionId, target: &str, data: ExprId) -> Result<ValueId> {
        let from = self.types.exprs[&data].clone();
        let value = self.scalar(region, data)?;
        let to = HirTy::parse(target);
        if from == to {
            return Ok(value);
        }
        let ty = super::scalar_ty(&to)?;
        let value = match (target, &from) {
            ("bytes", HirTy::Int) => self.op(region, Opcode::Bin2Num, &[value], ty),
            ("bytes", HirTy::Bool) | ("int" | "bool", _) => {
                self.op(region, Opcode::NotEqual0, &[value], ty)
            }
            ("bytes20" | "bytes32", _) => {
                let width = if target == "bytes20" { 20 } else { 32 };
                let size = self.op(region, Opcode::Size, &[value], Ty::Int);
                let width = self.int(region, width);
                self.check(region, Opcode::EqualVerify, &[size, width]);
                value
            }
            _ => value,
        };
        if self.function.values[value].ty == ty {
            return Ok(value);
        }
        Ok(self.push_value(region, InstKind::Cast, vec![value], ty))
    }

    fn builtin(
        &mut self,
        region: RegionId,
        expr: ExprId,
        builtin: &Builtin,
        args: &[ExprId],
    ) -> Result<Tree<ValueId>> {
        let result = leaf_types(self.program, &self.types.exprs[&expr]);
        match builtin.lowering {
            Lowering::Multisig => return self.multisig(region, args),
            Lowering::Pairing => return self.pairing(region, args),
            Lowering::Opcodes(_) | Lowering::Check(_) => {}
        }
        let mut operands = Vec::new();
        for &arg in args {
            operands.extend(self.expr(region, arg)?.leaves());
        }
        if builtin.id == BuiltinId::Bytes2Uint {
            let zero = InstKind::Const(Literal::Bytes(vec![0]));
            operands.push(self.push_value(region, zero, Vec::new(), Ty::Bytes));
        }
        let (Lowering::Opcodes(opcodes) | Lowering::Check(opcodes)) = builtin.lowering else {
            unreachable!("multisig and pairing returned above");
        };
        if let Lowering::Check(_) = builtin.lowering {
            self.run_opcodes(region, operands, opcodes, &[])?;
            return Ok(Tree::Leaf(self.boolean(region, true)));
        }
        let result = result?;
        let results = self.run_opcodes(region, operands, opcodes, &result.leaves())?;
        Ok(result.refill(&mut results.into_iter()))
    }

    /// Runs `opcodes` over `stack`, the last one giving values of `types`, and returns what is
    /// left. Opcodes that move items reorder the values; `OP_SIZE` leaves its operand below.
    fn run_opcodes(
        &mut self,
        region: RegionId,
        mut stack: Vec<ValueId>,
        opcodes: &[Opcode],
        types: &[Ty],
    ) -> Result<Vec<ValueId>> {
        for (position, &opcode) in opcodes.iter().enumerate() {
            let depth = stack.len();
            match opcode {
                Opcode::Swap if depth >= 2 => stack.swap(depth - 1, depth - 2),
                Opcode::Nip if depth >= 2 => drop(stack.remove(depth - 2)),
                Opcode::Drop if depth >= 1 => drop(stack.pop()),
                Opcode::Size if depth >= 1 => {
                    let size = self.op(region, Opcode::Size, &stack[depth - 1..], Ty::Int);
                    stack.push(size);
                }
                opcode => {
                    let Some((pops, pushes)) = opcode.stack_effect().filter(|&(p, _)| p <= depth)
                    else {
                        return unsupported(format!("the opcode sequence {opcodes:?}"));
                    };
                    let types = match position + 1 == opcodes.len() {
                        true => types.to_vec(),
                        false => vec![Ty::Bytes; pushes],
                    };
                    if types.len() != pushes {
                        return unsupported(format!("the opcode sequence {opcodes:?}"));
                    }
                    let args = stack.split_off(depth - pops);
                    let inst = self.push(region, InstKind::Op(opcode), args, &types);
                    stack.extend(self.function.insts[inst].results.clone());
                }
            }
        }
        Ok(stack)
    }

    /// Counts the valid signatures, each against the key at its position, and compares the count
    /// with the threshold: all keys unless one is given.
    fn multisig(&mut self, region: RegionId, args: &[ExprId]) -> Result<Tree<ValueId>> {
        let (Tree::Elements(keys), Tree::Elements(signatures)) =
            (self.expr(region, args[0])?, self.expr(region, args[1])?)
        else {
            return unsupported("multisig keys or signatures that are not arrays");
        };
        let mut count = None;
        for (key, signature) in keys.iter().zip(&signatures) {
            let (Tree::Leaf(key), Tree::Leaf(signature)) = (key, signature) else {
                return unsupported("multisig keys or signatures that are not scalars");
            };
            count = Some(match count {
                None => self.op(region, Opcode::CheckSig, &[*signature, *key], Ty::Int),
                Some(n) => self.op(region, Opcode::CheckSigAdd, &[*signature, n, *key], Ty::Int),
            });
        }
        let count = count.ok_or_else(|| super::Unsupported("a multisig without keys".into()))?;
        let all = keys.len();
        let threshold = match args.get(2) {
            None => Some(all),
            Some(&threshold) => self.const_eval_index(threshold).ok(),
        };
        let (threshold, compare) = match threshold {
            Some(threshold) => {
                let compare = if threshold == all {
                    Opcode::NumEqual
                } else {
                    Opcode::GreaterThanOrEqual
                };
                (self.int(region, threshold), compare)
            }
            None => {
                let threshold = self.scalar(region, args[2])?;
                let (one, above) = (self.int(region, 1), self.int(region, all + 1));
                let within = self.op(region, Opcode::Within, &[threshold, one, above], Ty::Bool);
                self.tag_check(within, Check::Threshold);
                self.check(region, Opcode::Verify, &[within]);
                (threshold, Opcode::GreaterThanOrEqual)
            }
        };
        Ok(Tree::Leaf(self.op(
            region,
            compare,
            &[count, threshold],
            Ty::Bool,
        )))
    }

    /// Each (G1, G2) pair's coordinates, the number of pairs, then the curve.
    fn pairing(&mut self, region: RegionId, args: &[ExprId]) -> Result<Tree<ValueId>> {
        let (Tree::Elements(g1), Tree::Elements(g2)) =
            (self.expr(region, args[0])?, self.expr(region, args[1])?)
        else {
            return unsupported("pairing points that are not arrays");
        };
        let mut operands = Vec::new();
        for (g1, g2) in g1.iter().zip(&g2) {
            operands.extend(g1.leaves());
            operands.extend(g2.leaves());
        }
        operands.push(self.int(region, g1.len()));
        operands.push(self.scalar(region, args[2])?);
        let pairing = InstKind::Op(Opcode::EcPairing);
        Ok(Tree::Leaf(self.push_value(
            region,
            pairing,
            operands,
            Ty::Bool,
        )))
    }
}

fn this(property: ThisProperty) -> Opcode {
    match property {
        ThisProperty::ActiveInputIndex => Opcode::PushCurrentInputIndex,
        ThisProperty::Expiry => Opcode::PushExpiry,
    }
}

fn tx(property: TxProperty) -> (Opcode, Ty) {
    match property {
        TxProperty::Version => (Opcode::InspectVersion, Ty::Int),
        TxProperty::Locktime => (Opcode::InspectLockTime, Ty::Int),
        TxProperty::NumInputs => (Opcode::InspectNumInputs, Ty::Int),
        TxProperty::NumOutputs => (Opcode::InspectNumOutputs, Ty::Int),
        TxProperty::Weight => (Opcode::TxWeight, Ty::Int),
        TxProperty::Id => (Opcode::Txid, Ty::Bytes32),
    }
}

/// The opcode that inspects `property`, and which of its results it is when it is only one.
fn input(property: InputProperty) -> (Opcode, Option<usize>) {
    match property {
        InputProperty::Value => (Opcode::InspectInputValue, None),
        InputProperty::WitnessVersion => (Opcode::InspectInputScriptPubKey, Some(1)),
        InputProperty::Sequence => (Opcode::InspectInputSequence, None),
        InputProperty::Outpoint => (Opcode::InspectInputOutpoint, None),
        InputProperty::ArkadeScriptHash => (Opcode::InspectInputArkadeScriptHash, None),
        InputProperty::ArkadeWitnessHash => (Opcode::InspectInputArkadeWitnessHash, None),
        InputProperty::Script => (Opcode::InspectInputScriptPubKey, None),
    }
}

fn output(property: OutputProperty) -> (Opcode, Option<usize>) {
    match property {
        OutputProperty::Value => (Opcode::InspectOutputValue, None),
        OutputProperty::WitnessVersion => (Opcode::InspectOutputScriptPubKey, Some(1)),
        OutputProperty::Script => (Opcode::InspectOutputScriptPubKey, None),
    }
}
