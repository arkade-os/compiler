//! The asset groups and extension packets of a transaction, serialized and read as the VM
//! does.

use arkade_compiler::opcodes::Opcode;
use num_bigint::BigInt;

use crate::vm::{encode, pop, pop_int, push_number, sha256, Env, Halt, Item, MAX_ELEMENT_SIZE};

pub const OPCODES: [Opcode; 16] = [
    Opcode::InspectPacket,
    Opcode::InspectInputPacket,
    Opcode::InspectNumAssetGroups,
    Opcode::InspectAssetGroupAssetId,
    Opcode::InspectAssetGroupCtrl,
    Opcode::InspectAssetGroupMetadataHash,
    Opcode::InspectAssetGroupNum,
    Opcode::InspectAssetGroupSum,
    Opcode::InspectAssetGroup,
    Opcode::FindAssetGroupByAssetId,
    Opcode::InspectInAssetCount,
    Opcode::InspectOutAssetCount,
    Opcode::InspectInAssetAt,
    Opcode::InspectOutAssetAt,
    Opcode::InspectInAssetLookup,
    Opcode::InspectOutAssetLookup,
];

/// A packet type and its content.
pub type Packet = (u8, Vec<u8>);

const ASSET_PACKET: u8 = 0;

#[derive(Clone, PartialEq)]
pub struct AssetId {
    pub txid: [u8; 32],
    pub index: u16,
}

pub enum Control {
    Id(AssetId),
    /// The asset of another group of the same packet.
    Group(u16),
}

pub struct AssetInput {
    /// The intent that spends the input, when it is not an input of this transaction.
    pub intent: Option<[u8; 32]>,
    pub vin: u16,
    pub amount: u64,
}

pub struct AssetOutput {
    pub vout: u16,
    pub amount: u64,
}

#[derive(Default)]
pub struct Group {
    /// `None` for an asset this transaction issues, which is named after the transaction.
    pub id: Option<AssetId>,
    pub control: Option<Control>,
    pub metadata: Vec<(Vec<u8>, Vec<u8>)>,
    pub inputs: Vec<AssetInput>,
    pub outputs: Vec<AssetOutput>,
}

impl Group {
    fn amounts(&self, inputs: bool) -> Vec<(u16, u64)> {
        if inputs {
            let amount = |input: &AssetInput| (input.vin, input.amount);
            self.inputs.iter().map(amount).collect()
        } else {
            let amount = |output: &AssetOutput| (output.vout, output.amount);
            self.outputs.iter().map(amount).collect()
        }
    }

    fn metadata_root(&self) -> [u8; 32] {
        let leaf = |(key, value): &(Vec<u8>, Vec<u8>)| {
            let mut bytes = Vec::new();
            slice(key, &mut bytes);
            slice(value, &mut bytes);
            sha256(&bytes)
        };
        let mut level: Vec<Vec<u8>> = self.metadata.iter().map(leaf).collect();
        while level.len() > 1 {
            let join = |pair: &[Vec<u8>]| match pair {
                [left, right] => sha256(&[&left[..], right].concat()),
                _ => pair[0].clone(),
            };
            level = level.chunks(2).map(join).collect();
        }
        let root = level.pop().unwrap_or_else(|| vec![0; 32]);
        root.try_into().expect("a hash is 32 bytes")
    }
}

fn varint(mut value: u64, bytes: &mut Vec<u8>) {
    while value >= 0x80 {
        bytes.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    bytes.push(value.to_le_bytes()[0]);
}

fn count(len: usize, bytes: &mut Vec<u8>) {
    varint(u64::try_from(len).expect("a length fits in 64 bits"), bytes);
}

fn slice(data: &[u8], bytes: &mut Vec<u8>) {
    count(data.len(), bytes);
    bytes.extend(data);
}

fn txid(txid: &[u8; 32], bytes: &mut Vec<u8>) {
    bytes.extend(txid.iter().rev());
}

fn id(id: &AssetId, bytes: &mut Vec<u8>) {
    txid(&id.txid, bytes);
    bytes.extend(id.index.to_le_bytes());
}

fn group(group: &Group, bytes: &mut Vec<u8>) {
    let present = [
        group.id.is_some(),
        group.control.is_some(),
        !group.metadata.is_empty(),
    ];
    bytes.push((0..3).map(|bit| u8::from(present[bit]) << bit).sum());
    if let Some(asset) = &group.id {
        id(asset, bytes);
    }
    match &group.control {
        Some(Control::Id(asset)) => {
            bytes.push(1);
            id(asset, bytes);
        }
        Some(Control::Group(index)) => {
            bytes.push(2);
            bytes.extend(index.to_le_bytes());
        }
        None => {}
    }
    if !group.metadata.is_empty() {
        count(group.metadata.len(), bytes);
        for (key, value) in &group.metadata {
            slice(key, bytes);
            slice(value, bytes);
        }
    }
    count(group.inputs.len(), bytes);
    for input in &group.inputs {
        bytes.push(if input.intent.is_some() { 2 } else { 1 });
        if let Some(intent) = &input.intent {
            txid(intent, bytes);
        }
        bytes.extend(input.vin.to_le_bytes());
        varint(input.amount, bytes);
    }
    count(group.outputs.len(), bytes);
    for output in &group.outputs {
        bytes.push(1);
        bytes.extend(output.vout.to_le_bytes());
        varint(output.amount, bytes);
    }
}

/// The content of the packet that carries `groups`.
pub fn packet(groups: &[Group]) -> Packet {
    let mut bytes = Vec::new();
    count(groups.len(), &mut bytes);
    for each in groups {
        group(each, &mut bytes);
    }
    (ASSET_PACKET, bytes)
}

/// The script of the output that carries `packets`.
pub fn extension(packets: &[Packet]) -> Vec<u8> {
    let mut payload = b"ARK".to_vec();
    for (kind, content) in packets {
        payload.push(*kind);
        slice(content, &mut payload);
    }
    let mut script = vec![0x6a];
    match payload.len() {
        len @ ..=75 => script.push(len.to_le_bytes()[0]),
        len @ ..=255 => script.extend([0x4c, len.to_le_bytes()[0]]),
        len => {
            let len = u16::try_from(len).expect("test packets are small");
            script.push(0x4d);
            script.extend(len.to_le_bytes());
        }
    }
    script.extend(payload);
    script
}

fn resolve(env: &Env, at: usize) -> AssetId {
    env.groups[at].id.clone().unwrap_or_else(|| AssetId {
        txid: env.txid(),
        index: u16::try_from(at).expect("test packets are small"),
    })
}

/// The group, index and amount of every asset at the transaction's inputs or outputs.
fn amounts(env: &Env, inputs: bool) -> impl Iterator<Item = (usize, u16, u64)> + '_ {
    let amounts = move |(at, group): (usize, &Group)| {
        let amounts = group.amounts(inputs).into_iter();
        amounts.map(move |(index, amount)| (at, index, amount))
    };
    env.groups.iter().enumerate().flat_map(amounts)
}

fn number(stack: &mut Vec<Item>, value: impl Into<BigInt>) -> Result<(), Halt> {
    push_number(stack, &value.into())
}

fn push_id(stack: &mut Vec<Item>, id: &AssetId) -> Result<(), Halt> {
    stack.push(id.txid.into());
    number(stack, id.index)
}

fn pop_id(stack: &mut Vec<Item>) -> Result<AssetId, Halt> {
    let index = pop_int(stack)?;
    let txid = pop(stack)?;
    Ok(AssetId {
        txid: (*txid).try_into().map_err(|_| Halt::Fail)?,
        index: u16::try_from(index).map_err(|_| Halt::Fail)?,
    })
}

fn pop_position(stack: &mut Vec<Item>, len: usize) -> Result<usize, Halt> {
    let position = usize::try_from(pop_int(stack)?).map_err(|_| Halt::Fail)?;
    Some(position).filter(|&at| at < len).ok_or(Halt::Fail)
}

fn push_packet(stack: &mut Vec<Item>, packets: &[Packet], kind: i64) -> Result<(), Halt> {
    let kind = u8::try_from(kind).map_err(|_| Halt::Fail)?;
    let found = packets.iter().find(|(other, _)| *other == kind);
    let content = found.map_or(&[][..], |(_, content)| content);
    if content.len() > MAX_ELEMENT_SIZE {
        return Err(Halt::Fail);
    }
    stack.push(content.into());
    number(stack, u8::from(found.is_some()))
}

fn packets(op: Opcode, stack: &mut Vec<Item>, env: &Env) -> Result<(), Halt> {
    if op == Opcode::InspectPacket {
        let kind = pop_int(stack)?;
        return push_packet(stack, &env.packets, kind);
    }
    let index = pop_int(stack)?;
    let kind = pop_int(stack)?;
    let input = usize::try_from(index)
        .ok()
        .and_then(|at| env.inputs.get(at));
    let packets = input.and_then(|input| input.packets.as_ref());
    push_packet(stack, packets.ok_or(Halt::Fail)?, kind)
}

/// The counts or sums `OP_INSPECTASSETGROUPNUM` and `OP_INSPECTASSETGROUPSUM` push for a
/// source: the inputs', the outputs', or both.
fn sides<T>(source: i64, inputs: T, outputs: T) -> Result<Vec<T>, Halt> {
    match source {
        0 => Ok(vec![inputs]),
        1 => Ok(vec![outputs]),
        2 => Ok(vec![inputs, outputs]),
        _ => Err(Halt::Fail),
    }
}

pub fn step(op: Opcode, stack: &mut Vec<Item>, env: &Env) -> Result<(), Halt> {
    use Opcode::*;
    if matches!(op, InspectPacket | InspectInputPacket) {
        return packets(op, stack, env);
    }
    if env.groups.is_empty() {
        return Err(Halt::Fail);
    }
    let groups = env.groups.len();
    let inputs = matches!(
        op,
        InspectInAssetCount | InspectInAssetAt | InspectInAssetLookup
    );
    match op {
        InspectNumAssetGroups => number(stack, groups)?,
        InspectAssetGroupAssetId => {
            let at = pop_position(stack, groups)?;
            push_id(stack, &resolve(env, at))?;
        }
        InspectAssetGroupCtrl => {
            let at = pop_position(stack, groups)?;
            let control = match &env.groups[at].control {
                None => None,
                Some(Control::Id(id)) => Some(id.clone()),
                Some(Control::Group(index)) if usize::from(*index) >= groups => {
                    return Err(Halt::Fail);
                }
                Some(Control::Group(index)) => Some(resolve(env, usize::from(*index))),
            };
            match &control {
                Some(id) => push_id(stack, id)?,
                None => stack.extend([Item::from([]), Item::from([])]),
            }
            number(stack, u8::from(control.is_some()))?;
        }
        InspectAssetGroupMetadataHash => {
            let at = pop_position(stack, groups)?;
            stack.push(env.groups[at].metadata_root().into());
        }
        InspectAssetGroupNum | InspectAssetGroupSum => {
            let source = pop_int(stack)?;
            let group = &env.groups[pop_position(stack, groups)?];
            let total = |inputs: bool| -> BigInt {
                let amounts = group.amounts(inputs);
                if op == InspectAssetGroupNum {
                    amounts.len().into()
                } else {
                    amounts.iter().map(|&(_, amount)| amount).sum()
                }
            };
            for total in sides(source, total(true), total(false))? {
                number(stack, total)?;
            }
        }
        InspectAssetGroup => {
            let source = pop_int(stack)?;
            let index = pop_int(stack)?;
            let group = &env.groups[pop_position(stack, groups)?];
            let index = usize::try_from(index).map_err(|_| Halt::Fail)?;
            match source {
                0 => {
                    let input = group.inputs.get(index).ok_or(Halt::Fail)?;
                    number(stack, if input.intent.is_some() { 2 } else { 1 })?;
                    stack.extend(input.intent.map(Item::from));
                    number(stack, input.vin)?;
                    number(stack, input.amount)?;
                }
                1 => {
                    let output = group.outputs.get(index).ok_or(Halt::Fail)?;
                    number(stack, 1)?;
                    number(stack, output.vout)?;
                    number(stack, output.amount)?;
                }
                _ => return Err(Halt::Fail),
            }
        }
        FindAssetGroupByAssetId => {
            let id = pop_id(stack)?;
            let found = (0..groups).find(|&at| resolve(env, at) == id);
            number(stack, found.unwrap_or(0))?;
            number(stack, u8::from(found.is_some()))?;
        }
        InspectInAssetCount | InspectOutAssetCount => {
            let index = pop_int(stack)?;
            let held = amounts(env, inputs).filter(|&(_, at, _)| i64::from(at) == index);
            number(stack, held.count())?;
        }
        InspectInAssetAt | InspectOutAssetAt => {
            let nth = pop_int(stack)?;
            let index = pop_int(stack)?;
            let nth = usize::try_from(nth).map_err(|_| Halt::Fail)?;
            let mut held = amounts(env, inputs).filter(|&(_, at, _)| i64::from(at) == index);
            let (group, _, amount) = held.nth(nth).ok_or(Halt::Fail)?;
            push_id(stack, &resolve(env, group))?;
            number(stack, amount)?;
        }
        _ => {
            let id = pop_id(stack)?;
            let index = pop_int(stack)?;
            let found = amounts(env, inputs)
                .find(|&(group, at, _)| i64::from(at) == index && resolve(env, group) == id);
            number(stack, found.map_or(0, |(_, _, amount)| amount))?;
            number(stack, u8::from(found.is_some()))?;
        }
    }
    Ok(())
}

/// An index, asset txid and group index for every amount `OP_INSPECTINASSETLOOKUP` or
/// `OP_INSPECTOUTASSETLOOKUP` finds. Chance does not put the three on a stack together.
pub fn references(env: &Env) -> Vec<[Item; 3]> {
    let small = |value: u16| encode(&value.into()).expect("small");
    let reference = |(group, index, _)| {
        let id = resolve(env, group);
        [small(index), id.txid.into(), small(id.index)]
    };
    let found = amounts(env, true).chain(amounts(env, false));
    found.map(reference).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{run, script, Input};
    use Opcode::*;

    fn env() -> Env {
        let held = AssetId {
            txid: [7; 32],
            index: 2,
        };
        let groups = vec![
            Group {
                control: Some(Control::Group(1)),
                metadata: vec![(vec![1], vec![2])],
                outputs: vec![AssetOutput { vout: 1, amount: 5 }],
                ..Group::default()
            },
            Group {
                id: Some(held),
                inputs: vec![
                    AssetInput {
                        intent: None,
                        vin: 0,
                        amount: u64::MAX,
                    },
                    AssetInput {
                        intent: None,
                        vin: 3,
                        amount: 1,
                    },
                ],
                outputs: vec![AssetOutput { vout: 1, amount: 9 }],
                ..Group::default()
            },
        ];
        let input = Input {
            packets: Some(vec![(4, vec![8, 8])]),
            ..Input::default()
        };
        Env {
            inputs: vec![input, Input::default()],
            ..Env::default()
        }
        .carrying(groups, vec![(3, vec![6])])
    }

    fn read(script: &[Opcode], stack: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
        let stack: Vec<Item> = stack.iter().map(|&item| item.into()).collect();
        let result = run(&self::script(script), &stack, &env()).unwrap().0;
        result.map(|items| items.iter().map(|item| item.to_vec()).collect())
    }

    #[test]
    fn asset_reads_name_issued_assets_after_the_transaction() {
        let txid = env().txid().to_vec();
        assert_eq!(read(&[InspectNumAssetGroups], &[]), Some(vec![vec![2]]));
        assert_eq!(
            read(&[Int0, InspectAssetGroupAssetId], &[]),
            Some(vec![txid.clone(), vec![]])
        );
        assert_eq!(
            read(&[Int0, InspectAssetGroupCtrl], &[]),
            Some(vec![vec![7; 32], vec![2], vec![1]])
        );
        assert_eq!(
            read(&[Int1, InspectAssetGroupCtrl], &[]),
            Some(vec![vec![], vec![], vec![]])
        );
        assert_eq!(read(&[Int2, InspectAssetGroupAssetId], &[]), None);
        assert_eq!(
            read(&[Int2, FindAssetGroupByAssetId], &[&[7; 32]]),
            Some(vec![vec![1], vec![1]])
        );
        assert_eq!(
            read(&[Int0, FindAssetGroupByAssetId], &[&[7; 32]]),
            Some(vec![vec![], vec![]])
        );
        assert_eq!(read(&[Int0, FindAssetGroupByAssetId], &[&[7; 31]]), None);
        assert_eq!(
            read(&[Int1, Int0, InspectOutAssetAt], &[]),
            Some(vec![txid, vec![], vec![5]])
        );
    }

    #[test]
    fn asset_reads_count_sum_and_look_up_amounts() {
        let sum = encode(&(BigInt::from(u64::MAX) + 1)).unwrap().to_vec();
        assert_eq!(
            read(&[Int1, Int2, InspectAssetGroupSum], &[]),
            Some(vec![sum, vec![9]])
        );
        assert_eq!(
            read(&[Int1, Int0, InspectAssetGroupNum], &[]),
            Some(vec![vec![2]])
        );
        assert_eq!(read(&[Int1, Int3, InspectAssetGroupNum], &[]), None);
        assert_eq!(
            read(&[Int1, Int1, Int0, InspectAssetGroup], &[]),
            Some(vec![vec![1], vec![3], vec![1]])
        );
        assert_eq!(read(&[Int1, Int1, Int1, InspectAssetGroup], &[]), None);
        assert_eq!(
            read(
                &[Int1, InspectOutAssetCount, Int3, InspectInAssetCount],
                &[]
            ),
            Some(vec![vec![2], vec![1]])
        );
        assert_eq!(
            read(&[Int2, InspectOutAssetLookup], &[&[1], &[7; 32]]),
            Some(vec![vec![9], vec![1]])
        );
        assert_eq!(
            read(&[Int2, InspectInAssetLookup], &[&[1], &[7; 32]]),
            Some(vec![vec![], vec![]])
        );
        assert_eq!(
            read(&[Int1, Int1, InspectOutAssetAt], &[]).unwrap().len(),
            3
        );
        assert_eq!(read(&[Int1, Int2, InspectOutAssetAt], &[]), None);
    }

    #[test]
    fn packet_reads_find_a_type_or_push_a_miss() {
        assert_eq!(
            read(&[Int3, InspectPacket], &[]),
            Some(vec![vec![6], vec![1]])
        );
        assert_eq!(
            read(&[Int4, InspectPacket], &[]),
            Some(vec![vec![], vec![]])
        );
        assert_eq!(read(&[Negate1, InspectPacket], &[]), None);
        assert_eq!(
            read(&[Int0, InspectPacket], &[]).unwrap()[0],
            packet(&env().groups).1
        );
        assert_eq!(
            read(&[Int4, Int0, InspectInputPacket], &[]),
            Some(vec![vec![8, 8], vec![1]])
        );
        assert_eq!(read(&[Int4, Int1, InspectInputPacket], &[]), None);
        assert_eq!(read(&[Int4, Int2, InspectInputPacket], &[]), None);
    }
}
