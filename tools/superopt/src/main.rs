//! Learns peephole rewrites for Arkade Script: `learn` lists every rewrite up to a length,
//! `check` compares two scripts, `optimize` searches for a shorter equivalent of one.

mod harvest;
mod prove;
mod search;
mod vm;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use arkade_compiler::opcodes::Opcode;
use clap::Parser;

use search::{Domain, Outcome, Verdict, DEPTH};
use vm::{Item, OPCODES, SMALL_INTS};

#[derive(Parser)]
#[command(name = "superopt", about = "Learn peephole rewrites for Arkade Script")]
enum Command {
    /// List the rewrites from every script of at most MAX_LEN opcodes to a shorter one.
    Learn {
        #[arg(long, default_value_t = 3)]
        max_len: usize,
        /// Constants the scripts may push, from -1 to 16.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "-1,0,1,2,3",
            allow_negative_numbers = true
        )]
        consts: Vec<i8>,
        /// Print the rewrites as entries of the compiler's rewrite table.
        #[arg(long)]
        rust: bool,
        /// Ask Z3 to prove each rewrite that moves alone do not prove.
        #[arg(long)]
        prove: bool,
    },
    /// Report the weakest domain in which RHS can replace LHS, with a stack for each
    /// domain where it cannot.
    Check { lhs: String, rhs: String },
    /// Search for the shortest script that can replace SCRIPT, in each domain.
    Optimize { script: String },
    /// Compile contracts and report which learned rewrites match the Arkade Script of their
    /// functions, and how many opcodes each domain's rewrites would remove.
    Harvest {
        #[arg(required = true)]
        contracts: Vec<PathBuf>,
        #[arg(long, default_value_t = 3)]
        max_len: usize,
    },
    /// Print scripts with their results as JSON lines, to compare against the VM.
    #[command(hide = true)]
    Vectors,
}

fn constant(value: i8) -> Result<Opcode, String> {
    match usize::try_from(value) {
        Ok(value) => SMALL_INTS.get(value).copied(),
        Err(_) => (value == -1).then_some(Opcode::Negate1),
    }
    .ok_or_else(|| format!("no opcode pushes {value}"))
}

fn supported() -> impl Iterator<Item = Opcode> {
    [Opcode::Negate1]
        .into_iter()
        .chain(SMALL_INTS)
        .chain(OPCODES)
}

fn parse(asm: &str) -> Result<Vec<Opcode>, String> {
    asm.split_whitespace()
        .map(|token| {
            supported()
                .find(|op| op.name() == token || op.name().strip_prefix("OP_") == Some(token))
                .ok_or_else(|| format!("{token} is not an opcode superopt models"))
        })
        .collect()
}

fn asm(script: &[Opcode]) -> String {
    if script.is_empty() {
        return "(nothing)".to_string();
    }
    let names: Vec<&str> = script.iter().map(|op| op.name()).collect();
    names.join(" ")
}

fn hex(item: &Item) -> String {
    item.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn show(outcome: &Outcome) -> String {
    match outcome {
        None => "fails".to_string(),
        Some(stack) => {
            let items: Vec<String> = stack
                .iter()
                .map(|item| format!("0x{}", hex(item)))
                .collect();
            format!("[{}]", items.join(" "))
        }
    }
}

/// `solver` is Z3's answer for a rewrite that is not proven by moves alone, when it was asked.
fn describe(verdict: &Verdict, solver: Option<Result<prove::Assumption, String>>) -> String {
    match verdict {
        Verdict::Equivalent {
            depth,
            raise,
            proven,
        } => {
            let status = match solver {
                _ if *proven => "proven by moves".to_string(),
                Some(Ok(assumed)) => match assumed.to_string().as_str() {
                    "" => "proven by z3".to_string(),
                    needs => format!("proven by z3 when {needs}"),
                },
                Some(Err(reason)) => format!("tested, {reason}"),
                None => "tested".to_string(),
            };
            let mut notes = vec![format!("reads {depth}"), status];
            if *raise > 0 {
                notes.push(format!("raises the stack peak by {raise}"));
            }
            notes.join(", ")
        }
        Verdict::Differs { stack, lhs, rhs } => format!(
            "differs on {}: left gives {}, right gives {}",
            show(&Some(stack.clone())),
            show(lhs),
            show(rhs)
        ),
        Verdict::Deep => "the right side reads deeper than the left".to_string(),
    }
}

fn learn(max_len: usize, consts: &[i8], rust: bool, prove: bool) -> Result<(), String> {
    let mut alphabet = consts
        .iter()
        .map(|&value| constant(value))
        .collect::<Result<Vec<_>, _>>()?;
    alphabet.extend(OPCODES);
    let started = Instant::now();
    let learned = search::learn(&alphabet, max_len);
    for domain in Domain::ALL {
        println!("// {}", domain.name());
        for rule in learned.rules.iter().filter(|rule| rule.domain == domain) {
            if rust {
                println!("(&{:?}, &{:?}),", rule.lhs, rule.rhs);
            } else {
                let solver = prove.then(|| prove::prove(&rule.lhs, &rule.rhs, domain));
                println!(
                    "{} => {}  // {}",
                    asm(&rule.lhs),
                    asm(&rule.rhs),
                    describe(&rule.verdict, solver)
                );
            }
        }
    }
    if !rust {
        println!("// always fails");
        for (domain, script) in &learned.dead {
            println!("{}  // {}", asm(script), domain.name());
        }
    }
    eprintln!(
        "{} rewrites, {} failing scripts, {} refuted candidates in {:.1?}",
        learned.rules.len(),
        learned.dead.len(),
        learned.refuted.len(),
        started.elapsed()
    );
    Ok(())
}

fn check(lhs: &str, rhs: &str) -> Result<(), String> {
    let (lhs, rhs) = (parse(lhs)?, parse(rhs)?);
    for domain in Domain::ALL {
        let verdict = search::check(&lhs, &rhs, domain);
        let solver = prove::prove(&lhs, &rhs, domain);
        println!("{}: {}", domain.name(), describe(&verdict, Some(solver)));
        if matches!(verdict, Verdict::Equivalent { .. }) {
            break;
        }
    }
    Ok(())
}

fn optimize(script: &str) -> Result<(), String> {
    let script = parse(script)?;
    let mut alphabet: Vec<Opcode> = ["-1", "0", "1", "2", "3"]
        .iter()
        .filter_map(|value| value.parse().ok().and_then(|value| constant(value).ok()))
        .collect();
    alphabet.extend(OPCODES);
    alphabet.extend(script.iter().filter(|op| SMALL_INTS.contains(op)));
    alphabet.dedup();
    let mut below = script.len();
    for domain in Domain::ALL {
        let found = search::optimize(&script, domain, &alphabet, below)
            .map_err(|_| format!("the script reads more than {DEPTH} items"))?;
        if let Some((shorter, verdict)) = found {
            let solver = prove::prove(&script, &shorter, domain);
            println!(
                "{}: {}  // {}",
                domain.name(),
                asm(&shorter),
                describe(&verdict, Some(solver))
            );
            below = shorter.len();
        }
    }
    if below == script.len() {
        println!("no shorter script found");
    }
    Ok(())
}

fn harvest(contracts: &[PathBuf], max_len: usize) -> Result<(), String> {
    let parse = |token: &str| supported().find(|op| op.name() == token);
    let mut runs: Vec<(String, Vec<Opcode>)> = Vec::new();
    for path in contracts {
        if path.extension().is_some_and(|extension| extension == "asm") {
            let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
            let tokens: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            let name = path.file_stem().unwrap_or_default().to_string_lossy();
            let found = harvest::runs(&tokens, parse);
            runs.extend(found.into_iter().map(|run| (name.to_string(), run)));
            continue;
        }
        let contract = match arkade_compiler::compile_file(path) {
            Ok(contract) => contract,
            Err(error) => {
                eprintln!("skipped {error}");
                continue;
            }
        };
        for function in &contract.functions {
            let Some(script) = &function.arkade else {
                continue;
            };
            let name = format!("{}.{}", contract.name, function.name);
            let found = harvest::runs(&script.asm, parse);
            runs.extend(found.into_iter().map(|run| (name.clone(), run)));
        }
    }
    let used = |op: &Opcode| runs.iter().any(|(_, run)| run.contains(op));
    let mut alphabet: Vec<Opcode> = supported().filter(|op| !OPCODES.contains(op)).collect();
    alphabet.retain(|op| {
        used(op)
            || ["-1", "0", "1", "2"]
                .iter()
                .any(|value| value.parse().ok().and_then(|value| constant(value).ok()) == Some(*op))
    });
    alphabet.extend(OPCODES);
    let learned = search::learn(&alphabet, max_len);

    let before: usize = runs.iter().map(|(_, run)| run.len()).sum();
    let mut table = harvest::Table::new();
    for domain in Domain::ALL {
        println!("// {}", domain.name());
        let mut matched: Vec<(usize, &search::Rule, &str)> = learned
            .rules
            .iter()
            .filter(|rule| rule.domain == domain)
            .filter_map(|rule| {
                let count = |run: &Vec<Opcode>| harvest::hits(run, &rule.lhs);
                let total: usize = runs.iter().map(|(_, run)| count(run)).sum();
                let (first, _) = runs.iter().find(|(_, run)| count(run) > 0)?;
                Some((total, rule, first.as_str()))
            })
            .collect();
        matched.sort_by_key(|&(total, rule, _)| {
            std::cmp::Reverse(total * (rule.lhs.len() - rule.rhs.len()))
        });
        for (total, rule, first) in matched {
            let solver = prove::prove(&rule.lhs, &rule.rhs, domain);
            println!(
                "{total:4}x  {} => {}  // {}, first in {first}",
                asm(&rule.lhs),
                asm(&rule.rhs),
                describe(&rule.verdict, Some(solver))
            );
        }
        let rules = learned.rules.iter().filter(|rule| rule.domain == domain);
        table.extend(rules.map(|rule| (rule.lhs.clone(), rule.rhs.clone())));
        let after: usize = runs
            .iter()
            .map(|(_, run)| harvest::rewrite(run, &table).len())
            .sum();
        println!(
            "// {before} modelled opcodes become {after} with the rewrites down to {}",
            domain.name()
        );
    }
    Ok(())
}

fn quote(items: &[Item]) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|item| format!("\"{}\"", hex(item)))
        .collect();
    format!("[{}]", items.join(","))
}

/// One JSON line for the test transactions, then one for each script, stack and result.
fn vectors() {
    let hex = |bytes: &[u8]| hex(&Item::from(bytes));
    let coin = |coin: &vm::Coin| {
        format!(
            "{{\"value\":{},\"script\":\"{}\"}}",
            coin.value,
            hex(&coin.script)
        )
    };
    let envs: Vec<String> = vm::envs()
        .iter()
        .map(|env| {
            let inputs: Vec<String> = env
                .inputs
                .iter()
                .map(|input| {
                    format!(
                        "{{\"txid\":\"{}\",\"vout\":{},\"sequence\":{},\"coin\":{}}}",
                        hex(&input.txid),
                        input.vout,
                        input.sequence,
                        coin(&input.coin)
                    )
                })
                .collect();
            let outputs: Vec<String> = env.outputs.iter().map(coin).collect();
            format!(
                "{{\"version\":{},\"locktime\":{},\"current\":{},\"inputs\":[{}],\"outputs\":[{}]}}",
                env.version,
                env.locktime,
                env.current,
                inputs.join(","),
                outputs.join(",")
            )
        })
        .collect();
    println!("{{\"envs\":[{}]}}", envs.join(","));
    let alphabet: Vec<Opcode> = supported().collect();
    search::vectors(&alphabet, |script, stack, env, outcome| {
        let names: Vec<String> = script
            .iter()
            .map(|op| format!("\"{}\"", op.name()))
            .collect();
        println!(
            "{{\"script\":[{}],\"env\":{env},\"stack\":{},\"result\":{}}}",
            names.join(","),
            quote(stack),
            outcome.as_deref().map_or("null".to_string(), quote)
        );
    });
}

fn main() -> ExitCode {
    let result = match Command::parse() {
        Command::Learn {
            max_len,
            consts,
            rust,
            prove,
        } => learn(max_len, &consts, rust, prove),
        Command::Check { lhs, rhs } => check(&lhs, &rhs),
        Command::Harvest { contracts, max_len } => harvest(&contracts, max_len),
        Command::Optimize { script } => optimize(&script),
        Command::Vectors => {
            vectors();
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
