//! The IR as text, for tests and `--emit ir`.

use std::fmt::{self, Write};

use super::{Function, InstKind, Literal, Module, RegionId, ValueId};

impl Module {
    pub(crate) fn print(&self) -> String {
        let functions = self.functions.iter();
        let printed = functions.map(|(_, function)| self.print_function(function));
        printed.collect::<Vec<_>>().join("\n")
    }

    pub(crate) fn print_function(&self, function: &Function) -> String {
        let mut out = String::new();
        Printer {
            module: self,
            function,
            out: &mut out,
        }
        .function()
        .expect("writing to a String cannot fail");
        out
    }
}

struct Printer<'a> {
    module: &'a Module,
    function: &'a Function,
    out: &'a mut String,
}

impl Printer<'_> {
    fn function(&mut self) -> fmt::Result {
        let function = self.function;
        let params: Vec<_> = function.params().iter().map(|&v| self.typed(v)).collect();
        let results: Vec<_> = function.results.iter().map(|ty| ty.name()).collect();
        let (params, results) = (params.join(", "), results.join(", "));
        writeln!(self.out, "fn {}({params}) -> ({results}) {{", function.name)?;
        self.region(function.body, 1)?;
        writeln!(self.out, "}}")
    }

    fn region(&mut self, region: RegionId, depth: usize) -> fmt::Result {
        let indent = "  ".repeat(depth);
        for &inst in &self.function.regions[region].insts {
            let inst = &self.function.insts[inst];
            write!(self.out, "{indent}")?;
            if !inst.results.is_empty() {
                let results = inst.results.iter().map(|&value| self.typed(value));
                write!(self.out, "{} = ", results.collect::<Vec<_>>().join(", "))?;
            }
            let args = self.values(&inst.args);
            match &inst.kind {
                InstKind::Const(Literal::Int(number)) => write!(self.out, "const {number}")?,
                InstKind::Const(Literal::Bytes(bytes)) => {
                    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                    write!(self.out, "const 0x{hex}")?
                }
                InstKind::Constructor(name) => write!(self.out, "constructor {name}")?,
                InstKind::Contract { name, args } => {
                    write!(self.out, "contract {name}({})", args.join(", "))?
                }
                InstKind::Op(opcode) => write!(self.out, "{opcode} {args}")?,
                InstKind::Cast => write!(self.out, "cast {args}")?,
                InstKind::Pairing => write!(self.out, "pairing {args}")?,
                InstKind::Tunnel => write!(self.out, "tunnel {args}")?,
                InstKind::GroupInput { txid: false } => write!(self.out, "group_input {args}")?,
                InstKind::GroupInput { txid: true } => write!(self.out, "group_input_txid {args}")?,
                InstKind::Select => {
                    let (index, array) = inst.args.split_first().expect("an index");
                    write!(
                        self.out,
                        "select {}, [{}]",
                        self.value(*index),
                        self.values(array)
                    )?
                }
                InstKind::Insert => {
                    let (index, rest) = inst.args.split_first().expect("an index");
                    let (element, array) = rest.split_first().expect("an element");
                    let (index, element) = (self.value(*index), self.value(*element));
                    write!(
                        self.out,
                        "insert {index}, {element}, [{}]",
                        self.values(array)
                    )?
                }
                InstKind::Call(callee) => {
                    let callee = &self.module.functions[*callee].name;
                    write!(self.out, "call {callee}({args})")?
                }
                InstKind::If { then, otherwise } => {
                    writeln!(self.out, "if {args} {{")?;
                    self.region(*then, depth + 1)?;
                    writeln!(self.out, "{indent}}} else {{")?;
                    self.region(*otherwise, depth + 1)?;
                    write!(self.out, "{indent}}}")?
                }
            }
            writeln!(self.out)?;
        }
        let yields = self.values(&self.function.regions[region].yields);
        let line = format!("{indent}yield {yields}");
        writeln!(self.out, "{}", line.trim_end())
    }

    fn value(&self, value: ValueId) -> String {
        format!("v{}", value.index())
    }

    fn values(&self, values: &[ValueId]) -> String {
        let printed = values.iter().map(|&value| self.value(value));
        printed.collect::<Vec<_>>().join(", ")
    }

    fn typed(&self, value: ValueId) -> String {
        let ty = self.function.values[value].ty.name();
        format!("{}: {ty}", self.value(value))
    }
}
