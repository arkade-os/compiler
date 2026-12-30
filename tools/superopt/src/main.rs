//! Learns peephole rewrites for Arkade Script: `learn` lists every rewrite up to a length,
//! `check` compares two scripts, `optimize` searches for a shorter equivalent of one.
//! Bansal and Aiken, ASPLOS 2006: https://doi.org/10.1145/1168857.1168906

mod assets;
mod gap;
mod harvest;
mod jobs;
mod prove;
mod search;
mod smt;
mod vm;

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use arkade_compiler::vm::Opcode;
use clap::Parser;
use num_bigint::BigInt;
use serde_json::json;

use search::{Domain, Outcome, Verdict, MAX_DEPTH};
use vm::{Item, Token, SMALL_INTS};

type Proof = Option<Result<prove::Assumption, String>>;

#[derive(Parser)]
#[command(name = "superopt", about = "Learn peephole rewrites for Arkade Script")]
enum Command {
    /// List the rewrites from every script of at most MAX_LEN bytes to a shorter one.
    Learn {
        #[arg(long, default_value_t = 3)]
        max_len: usize,
        /// Constants the scripts may push: numbers, or bytes as 0x and hex digits.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "-1,0,1,2,3",
            allow_negative_numbers = true
        )]
        consts: Vec<String>,
        /// Print the rewrites as entries of the compiler's `rules!` tables.
        #[arg(long)]
        rust: bool,
        /// Ask Z3 to prove each rewrite that moves alone do not prove.
        #[arg(long)]
        prove: bool,
        /// Threads to search and prove on. The output does not depend on it.
        #[arg(long, default_value_t = 1)]
        jobs: usize,
        /// Append the proven rewrites to FILE, except those whose left side it holds.
        #[arg(long, value_name = "FILE")]
        record: Option<PathBuf>,
    },
    /// Report the weakest domain in which RHS can replace LHS, with a stack for each
    /// domain where it cannot.
    Check { lhs: String, rhs: String },
    /// Search for the shortest script that can replace SCRIPT, in each domain.
    Optimize { script: String },
    /// Compile contracts and report which learned rewrites match the Arkade Script of their
    /// functions, and how many bytes each domain's rewrites would remove.
    Harvest {
        #[arg(required = true)]
        contracts: Vec<PathBuf>,
        #[arg(long, default_value_t = 3)]
        max_len: usize,
        /// Threads to search and prove on. The output does not depend on it.
        #[arg(long, default_value_t = 1)]
        jobs: usize,
        /// Append the proven rewrites to FILE, except those whose left side it holds.
        #[arg(long, value_name = "FILE")]
        record: Option<PathBuf>,
    },
    /// Compile contracts and report how many bytes each straight-line block of their Arkade
    /// Script takes beyond the fewest that compute the same.
    Gap {
        #[arg(required = true)]
        contracts: Vec<PathBuf>,
        /// States to store per block before settling for bounds, which caps its memory.
        #[arg(long, default_value_t = 200_000)]
        budget: usize,
        /// Threads to search on. The output does not depend on it.
        #[arg(long, default_value_t = 1)]
        jobs: usize,
    },
    /// Print the rewrites RECORD holds as the compiler's `rules!` table, proving each again; a
    /// rewrite the peephole cannot apply anywhere is printed commented, with why.
    Emit { record: PathBuf },
    /// Print scripts with their results as JSON lines, to compare against the VM.
    #[command(hide = true)]
    Vectors,
}

/// The push an assembly token spells: a number, or bytes as `0x` and hex digits.
fn constant(text: &str) -> Option<Token> {
    let Some(digits) = text.strip_prefix("0x") else {
        let number: BigInt = text.parse().ok()?;
        return vm::encode(&number).ok().map(|item| Token::push(&item));
    };
    let byte = |at: usize| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok();
    let bytes: Option<Vec<u8>> = (0..digits.len()).step_by(2).map(byte).collect();
    bytes
        .filter(|bytes| bytes.len() <= vm::MAX_ELEMENT_SIZE)
        .map(|bytes| Token::push(&bytes))
}

fn supported() -> impl Iterator<Item = Token> {
    let ops = [Opcode::Negate1].into_iter().chain(SMALL_INTS);
    ops.chain(vm::opcodes()).map(Token::from)
}

/// An assembly token, where an opcode may leave out `OP_`. A placeholder such as `<pk>`
/// gets the number of its name in `names`.
fn token(text: &str, names: &mut Vec<String>) -> Option<Token> {
    if text.len() > 2 && text.starts_with('<') && text.ends_with('>') {
        let known = names.iter().position(|name| name == text);
        return Some(Token::Param(known.unwrap_or_else(|| {
            names.push(text.to_string());
            names.len() - 1
        })));
    }
    let named = |op: &Token| [text, &format!("OP_{text}")].contains(&op.to_string().as_str());
    supported().find(named).or_else(|| constant(text))
}

fn parse(asm: &str, names: &mut Vec<String>) -> Result<Vec<Token>, String> {
    let mut known =
        |text| token(text, names).ok_or_else(|| format!("superopt does not model {text}"));
    asm.split_whitespace().map(&mut known).collect()
}

fn asm(script: &[Token]) -> String {
    if script.is_empty() {
        return "(nothing)".to_string();
    }
    let tokens: Vec<String> = script.iter().map(Token::to_string).collect();
    tokens.join(" ")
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
/// `solver` runs only for a rewrite that moves alone do not prove.
fn describe(
    verdict: &Verdict,
    solver: impl FnOnce() -> Option<Result<prove::Assumption, String>>,
) -> String {
    match verdict {
        Verdict::Equivalent {
            depth,
            raise,
            proven,
        } => {
            let status = if *proven {
                "proven by moves".to_string()
            } else {
                match solver() {
                    Some(Ok(assumed)) => match assumed.to_string().as_str() {
                        "" => "proven by z3".to_string(),
                        needs => format!("proven by z3 when {needs}"),
                    },
                    Some(Err(reason)) => format!("tested, {reason}"),
                    None => "tested".to_string(),
                }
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

/// A file of proven rewrites, one a line, that only grows.
struct Record {
    path: PathBuf,
    known: HashSet<String>,
    added: Vec<String>,
    /// The file ends in the middle of a line.
    ragged: bool,
}

impl Record {
    fn open(path: &Path) -> Result<Record, String> {
        let text = match std::fs::read_to_string(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            text => text.map_err(|error| format!("{}: {error}", path.display()))?,
        };
        let lhs = |line: &str| Some(line.split_once(": ")?.1.split_once(" => ")?.0.to_string());
        Ok(Record {
            path: path.to_path_buf(),
            known: text.lines().filter_map(lhs).collect(),
            ragged: !text.is_empty() && !text.ends_with('\n'),
            added: Vec::new(),
        })
    }

    fn add(&mut self, rule: &search::Rule, notes: &str) {
        let (lhs, rhs) = (asm(&rule.lhs), asm(&rule.rhs));
        if self.known.insert(lhs.clone()) {
            let domain = rule.domain.name();
            self.added
                .push(format!("{domain}: {lhs} => {rhs}  // {notes}\n"));
        }
    }

    fn save(self) -> Result<(), String> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path);
        let lead = if self.ragged && !self.added.is_empty() {
            "\n"
        } else {
            ""
        };
        let text = format!("{lead}{}", self.added.concat());
        let written = file.and_then(|mut file| file.write_all(text.as_bytes()));
        written.map_err(|error| format!("{}: {error}", self.path.display()))?;
        let (added, path) = (self.added.len(), self.path.display());
        eprintln!("{added} new proven rewrites recorded in {path}");
        Ok(())
    }
}

/// The compiler's learned rules, from the rewrites `record` holds, each proven again: the rules
/// the peephole may apply anywhere first, by bytes saved, then the others commented with why.
/// A rewrite the compiler's tables already hold is left out.
fn emit(record: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(record).map_err(|e| format!("{}: {e}", record.display()))?;
    let held: HashSet<&[Opcode]> = arkade_compiler::TABLES
        .iter()
        .copied()
        .flatten()
        .map(|rule| rule.from)
        .collect();
    let (mut rules, mut candidates) = (Vec::new(), Vec::new());
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let malformed = || format!("malformed record line: {line}");
        let (domain, rest) = line.split_once(": ").ok_or_else(malformed)?;
        let rule = rest.split_once("  //").map_or(rest, |(rule, _)| rule);
        let (lhs, rhs) = rule.split_once(" => ").ok_or_else(malformed)?;
        let named = Domain::ALL.into_iter().find(|d| d.name() == domain);
        let domain = named.ok_or_else(malformed)?;
        let mut names = Vec::new();
        let mut side = |asm: &str| match asm {
            "(nothing)" => Ok(Vec::new()),
            asm => parse(asm, &mut names),
        };
        let (lhs, rhs) = (side(lhs)?, side(rhs)?);
        let Verdict::Equivalent {
            depth,
            raise,
            proven,
        } = search::check(&lhs, &rhs, domain)
        else {
            return Err(format!("no longer equivalent: {line}"));
        };
        let saved = vm::size(&lhs) - vm::size(&rhs);
        let (kinds, mut why) = match proven {
            true => (vec![prove::Kind::Bytes; depth], None),
            false => match prove::prove(&lhs, &rhs, domain) {
                Ok(assumed) if assumed.fits => (
                    assumed.kinds,
                    Some("assumes no result outgrows an item, which the IR cannot show".into()),
                ),
                Ok(assumed) => (assumed.kinds, None),
                Err(prove::Unproven::Refuted) => continue,
                Err(prove::Unproven::GaveUp) => {
                    (vec![prove::Kind::Bytes; depth], Some("Z3 gave up".into()))
                }
                Err(prove::Unproven::Failed(why)) => return Err(format!("{line}: {why}")),
            },
        };
        let (from, to) = (opcodes(&lhs), opcodes(&rhs));
        if from.as_deref().is_some_and(|from| held.contains(from)) {
            continue;
        }
        why = why
            .or_else(|| needs(&kinds))
            .or_else(|| {
                (from.is_none() || to.is_none())
                    .then(|| "pushes data or a placeholder, which a rule cannot spell".into())
            })
            .or_else(|| {
                (raise > 0).then(|| {
                    format!("raises the stack peak by {raise}, which the peephole does not check")
                })
            });
        let how = match proven {
            true => "proven by moves",
            false => "proven by z3",
        };
        let rule = format!(
            "{}: {} =>{};",
            domain_of(&kinds),
            spell(&lhs),
            match rhs.is_empty() {
                true => String::new(),
                false => format!(" {}", spell(&rhs)),
            }
        );
        match why {
            None => rules.push((
                saved,
                format!("    // saves {saved} B, {how}\n    {rule}\n"),
            )),
            Some(why) => candidates.push((
                saved,
                format!("    // saves {saved} B; {why}\n    // {rule}\n"),
            )),
        }
    }
    let by_saving = |rules: &mut Vec<(usize, String)>| {
        rules.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.cmp(y)));
    };
    by_saving(&mut rules);
    by_saving(&mut candidates);
    let mut table = String::from(
        "//! Generated by `superopt emit tools/superopt/rewrites.txt`; do not edit. A commented rule\n\
         //! is proven but needs what the peephole cannot see, as the item types it reads.\n\n\
         use crate::back::stack_machine::peephole::{rules, Rule};\n\n\
         pub(crate) const RULES: &[Rule] = rules! {\n",
    );
    rules
        .iter()
        .chain(&candidates)
        .for_each(|(_, rule)| table.push_str(rule));
    table.push_str("};\n");
    Ok(table)
}

/// What a rule needs of the items it reads beyond being items, by `kinds` bottom first.
fn needs(kinds: &[prove::Kind]) -> Option<String> {
    let needs: Vec<String> = (0..kinds.len())
        .rev()
        .filter_map(|index| {
            let top = kinds.len() - 1 - index;
            match kinds[index] {
                prove::Kind::Bytes => None,
                prove::Kind::Num => Some(format!("item {top} from the top to be a number")),
                prove::Kind::Bool => Some(format!("item {top} from the top to be 0 or 1")),
            }
        })
        .collect();
    (!needs.is_empty()).then(|| format!("needs {}", needs.join(", ")))
}

/// The weakest domain that holds every kind in `kinds`.
fn domain_of(kinds: &[prove::Kind]) -> &'static str {
    match kinds {
        kinds if kinds.contains(&prove::Kind::Bool) => "bool",
        kinds if kinds.contains(&prove::Kind::Num) => "num",
        _ => "bytes",
    }
}

/// The opcodes `script` is, a small number's push being its opcode; None if it pushes other data.
fn opcodes(script: &[Token]) -> Option<Vec<Opcode>> {
    script
        .iter()
        .map(|token| match token {
            Token::Op(op) => Some(*op),
            Token::Push(item) => {
                let number = vm::decode(item).ok()?;
                let index = usize::try_from(number).ok()?;
                SMALL_INTS.get(index).copied()
            }
            Token::Param(_) => None,
        })
        .collect()
}

/// `script` as assembly.
fn spell(script: &[Token]) -> String {
    match opcodes(script) {
        Some(ops) => ops.iter().map(|op| op.name()).collect::<Vec<_>>().join(" "),
        None => asm(script),
    }
}

struct Run<'a> {
    jobs: usize,
    record: Option<&'a Path>,
}

fn learn(
    max_len: usize,
    consts: &[String],
    rust: bool,
    prove: bool,
    Run { jobs, record }: Run,
) -> Result<(), String> {
    let mut record = record.map(Record::open).transpose()?;
    let pushed = |text: &String| constant(text).ok_or_else(|| format!("{text} is no constant"));
    let mut alphabet = consts.iter().map(pushed).collect::<Result<Vec<_>, _>>()?;
    alphabet.extend(vm::opcodes().map(Token::from));
    let started = Instant::now();
    let learned = search::learn(&alphabet, max_len, jobs);
    let asked = |rule: &search::Rule| {
        let by_moves = matches!(rule.verdict, Verdict::Equivalent { proven: true, .. });
        (prove && !rust && !by_moves)
            .then(|| prove::prove(&rule.lhs, &rule.rhs, rule.domain).map_err(String::from))
    };
    let proofs = jobs::each(jobs, &learned.rules, asked);
    for domain in Domain::ALL {
        println!("// {}", domain.name());
        let rules = learned.rules.iter().zip(&proofs);
        for (rule, proof) in rules.filter(|(rule, _)| rule.domain == domain) {
            let proof = proof.clone();
            let mut tokens = rule.lhs.iter().chain(&rule.rhs);
            if rust && tokens.all(|token| matches!(token, Token::Op(_))) {
                let rhs = match rule.rhs.is_empty() {
                    true => String::new(),
                    false => format!(" {}", asm(&rule.rhs)),
                };
                println!("{}: {} =>{rhs};", domain.name(), asm(&rule.lhs));
            } else if !rust {
                let holds = matches!(rule.verdict, Verdict::Equivalent { proven: true, .. })
                    || matches!(proof, Some(Ok(_)));
                let notes = describe(&rule.verdict, || proof);
                println!("{} => {}  // {notes}", asm(&rule.lhs), asm(&rule.rhs));
                if let Some(record) = record.as_mut().filter(|_| holds) {
                    record.add(rule, &notes);
                }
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
    record.map_or(Ok(()), Record::save)
}

fn check(lhs: &str, rhs: &str) -> Result<(), String> {
    let mut names = Vec::new();
    let (lhs, rhs) = (parse(lhs, &mut names)?, parse(rhs, &mut names)?);
    for domain in Domain::ALL {
        let verdict = search::check(&lhs, &rhs, domain);
        let solver = || Some(prove::prove(&lhs, &rhs, domain).map_err(String::from));
        println!("{}: {}", domain.name(), describe(&verdict, solver));
        if matches!(verdict, Verdict::Equivalent { .. }) {
            break;
        }
    }
    Ok(())
}

fn optimize(script: &str) -> Result<(), String> {
    let mut names = Vec::new();
    let script = parse(script, &mut names)?;
    let named = |token: &Token| match token {
        Token::Param(number) => names[*number].clone(),
        other => other.to_string(),
    };
    let mut alphabet: Vec<Token> = ["-1", "0", "1", "2", "3"]
        .iter()
        .filter_map(|text| constant(text))
        .collect();
    let pushed = |token: &&Token| token.pushed().is_some() || matches!(token, Token::Param(_));
    for push in script.iter().filter(pushed).cloned() {
        if !alphabet.contains(&push) {
            alphabet.push(push);
        }
    }
    alphabet.extend(vm::opcodes().map(Token::from));
    let size = vm::size(&script);
    let mut below = size;
    for domain in Domain::ALL {
        let found = search::optimize(&script, domain, &alphabet, below)
            .map_err(|_| format!("the script reads more than {MAX_DEPTH} items"))?;
        if let Some((shorter, verdict)) = found {
            let solver = || Some(prove::prove(&script, &shorter, domain).map_err(String::from));
            let spelled: Vec<String> = shorter.iter().map(named).collect();
            let spelled = match spelled.is_empty() {
                true => asm(&shorter),
                false => spelled.join(" "),
            };
            println!(
                "{}: {spelled}  // {}",
                domain.name(),
                describe(&verdict, solver)
            );
            below = vm::size(&shorter);
        }
    }
    if below == size {
        println!("no shorter script found");
    }
    Ok(())
}

/// The Arkade Script of each function of `contracts`, by name; a file ending in `.asm` is
/// read as one script.
fn scripts(contracts: &[PathBuf]) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut scripts = Vec::new();
    for path in contracts {
        if path.extension().is_some_and(|extension| extension == "asm") {
            let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
            let tokens: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            let name = path.file_stem().unwrap_or_default().to_string_lossy();
            scripts.push((name.to_string(), tokens));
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
            if let Some(script) = &function.arkade {
                let name = format!("{}.{}", contract.name, function.name);
                scripts.push((name, script.asm.clone()));
            }
        }
    }
    Ok(scripts)
}

fn harvest(contracts: &[PathBuf], max_len: usize, Run { jobs, record }: Run) -> Result<(), String> {
    let mut record = record.map(Record::open).transpose()?;
    let mut names = Vec::new();
    let mut parse = |text: &str| {
        let spelled = text.starts_with("OP_") || text.starts_with('<') || constant(text).is_some();
        token(text, &mut names).filter(|_| spelled)
    };
    let mut runs: Vec<(String, Vec<Token>)> = Vec::new();
    for (name, asm) in scripts(contracts)? {
        let found = harvest::runs(&asm, &mut parse);
        runs.extend(found.into_iter().map(|run| (name.clone(), run)));
    }
    let mut alphabet: Vec<Token> = ["-1", "0", "1", "2"]
        .iter()
        .filter_map(|text| constant(text))
        .collect();
    // A push a rewrite cannot contain is left out: it only slows the search.
    let pushes = runs.iter().flat_map(|(_, run)| run);
    for push in pushes.filter(|token| token.pushed().is_some() && token.size() < max_len) {
        if !alphabet.contains(push) {
            alphabet.push(push.clone());
        }
    }
    if !names.is_empty() {
        alphabet.extend([Token::Param(0), Token::Param(1)]);
    }
    alphabet.extend(vm::opcodes().map(Token::from));
    let mut learned = search::learn(&alphabet, max_len.saturating_sub(1), jobs);
    let before: usize = runs.iter().map(|(_, run)| vm::size(run)).sum();
    let mut seen: HashMap<Vec<Token>, (usize, &str)> = HashMap::new();
    let mut added: Vec<Vec<Token>> = Vec::new();
    for (name, run) in &runs {
        for window in (1..=run.len()).flat_map(|end| harvest::ends(&run[..end], max_len)) {
            let unseen = || {
                added.push(window.clone());
                (0, name.as_str())
            };
            seen.entry(window.clone()).or_insert_with(unseen).0 += 1;
        }
    }
    let mut proofs: HashMap<(Domain, Vec<Token>), Proof> = HashMap::new();
    let grow = |tables: &mut [harvest::Table; 2],
                rules: &[search::Rule],
                proofs: &HashMap<_, Proof>,
                domain| {
        for rule in rules.iter().filter(|rule| rule.domain == domain) {
            let proof = proofs.get(&(domain, rule.lhs.clone()));
            if proof.is_some_and(|proof| proof.as_ref().is_none_or(Result::is_ok)) {
                tables[1].insert(rule.lhs.clone(), rule.rhs.clone());
            }
            tables[0].insert(rule.lhs.clone(), rule.rhs.clone());
        }
    };
    // Only a window that rewriting meets can match, so the longest ones are judged alone:
    // those of the scripts, then those each round of rewriting meets for the first time.
    // A round that meets none has taken every step the rewrites of all scripts would.
    while !added.is_empty() {
        let fresh: Vec<Vec<Token>> = added
            .iter()
            .filter(|window| vm::size(window) == max_len)
            .cloned()
            .collect();
        search::widen(&mut learned, &alphabet, &fresh, jobs);
        let met: HashSet<Vec<Token>> = added.drain(..).collect();
        let unasked: Vec<&search::Rule> = learned
            .rules
            .iter()
            .filter(|rule| met.contains(&rule.lhs))
            .collect();
        let ask = |rule: &&search::Rule| {
            let by_moves = matches!(rule.verdict, Verdict::Equivalent { proven: true, .. });
            (!by_moves)
                .then(|| prove::prove(&rule.lhs, &rule.rhs, rule.domain).map_err(String::from))
        };
        let answers = jobs::each(jobs, &unasked, ask);
        let keys = unasked.iter().map(|rule| (rule.domain, rule.lhs.clone()));
        proofs.extend(keys.zip(answers));
        let mut tables = [harvest::Table::new(), harvest::Table::new()];
        for domain in Domain::ALL {
            grow(&mut tables, &learned.rules, &proofs, domain);
            for (table, (name, run)) in tables
                .iter()
                .flat_map(|table| runs.iter().map(move |run| (table, run)))
            {
                harvest::rewrite(run, table, max_len, |done| {
                    for window in harvest::ends(done, max_len) {
                        if !seen.contains_key(&window) {
                            seen.insert(window.clone(), (0, name.as_str()));
                            added.push(window);
                        }
                    }
                });
            }
        }
    }

    let mut tables = [harvest::Table::new(), harvest::Table::new()];
    for domain in Domain::ALL {
        println!("// {}", domain.name());
        let mut matched: Vec<(usize, &search::Rule, &str)> = learned
            .rules
            .iter()
            .filter(|rule| rule.domain == domain)
            .filter_map(|rule| {
                seen.get(&rule.lhs)
                    .map(|&(total, first)| (total, rule, first))
            })
            .collect();
        matched.sort_by_key(|&(total, rule, _)| {
            std::cmp::Reverse(total * (vm::size(&rule.lhs) - vm::size(&rule.rhs)))
        });
        for (total, rule, first) in matched {
            let proof = proofs.get(&(domain, rule.lhs.clone())).cloned().flatten();
            let holds = proof.as_ref().is_none_or(Result::is_ok);
            let notes = describe(&rule.verdict, || proof);
            if let Some(record) = record.as_mut().filter(|_| holds) {
                record.add(rule, &notes);
            }
            println!(
                "{total:4}x  {} => {}  // {notes}, first in {first}",
                asm(&rule.lhs),
                asm(&rule.rhs)
            );
        }
        grow(&mut tables, &learned.rules, &proofs, domain);
        let after = |table: &harvest::Table| -> usize {
            let left =
                |(_, run): &(String, Vec<Token>)| harvest::rewrite(run, table, max_len, |_| ());
            runs.iter().map(|run| vm::size(&left(run))).sum()
        };
        println!(
            "// {before} modelled bytes become {} with the rewrites down to {}, {} with the \
             proven ones listed",
            after(&tables[0]),
            domain.name(),
            after(&tables[1])
        );
    }
    record.map_or(Ok(()), Record::save)
}

/// One JSON line for the test transactions, then one for each script, stack and result.
fn vectors() {
    let items = |items: &[Item]| items.iter().map(hex).collect::<Vec<_>>();
    let bytes = |bytes: &[u8]| hex(&Item::from(bytes));
    let coin = |coin: &vm::Coin| json!({ "value": coin.value, "script": bytes(&coin.script) });
    let input = |input: &vm::Input| {
        let extension = |packets: &Vec<assets::Packet>| match packets.is_empty() {
            true => String::new(),
            false => bytes(&assets::extension(packets)),
        };
        json!({
            "txid": bytes(&input.txid),
            "vout": input.vout,
            "sequence": input.sequence,
            "coin": coin(&input.coin),
            "extension": input.packets.as_ref().map(extension),
        })
    };
    let env = |env: &vm::Env| {
        json!({
            "version": env.version,
            "locktime": env.locktime,
            "current": env.current,
            "inputs": env.inputs.iter().map(input).collect::<Vec<_>>(),
            "outputs": env.outputs.iter().map(coin).collect::<Vec<_>>(),
        })
    };
    println!(
        "{}",
        json!({ "envs": vm::envs().iter().map(env).collect::<Vec<_>>() })
    );
    let pushes = [
        "17",
        "-2",
        "128",
        "65536",
        "0x00",
        "0x80",
        "0x0100",
        "0xdeadbeef",
    ];
    let longest = Token::push(&[7; vm::MAX_ELEMENT_SIZE]);
    let pushes = pushes.iter().filter_map(|text| constant(text));
    let alphabet: Vec<Token> = supported().chain(pushes).chain([longest]).collect();
    let spell = |token: &Token| match token {
        Token::Op(op) => op.name().to_string(),
        Token::Push(item) => format!("0x{}", hex(item)),
        Token::Param(_) => unreachable!("the VM runs no placeholder"),
    };
    search::vectors(&alphabet, |script, stack, env, outcome| {
        let vector = json!({
            "script": script.iter().map(spell).collect::<Vec<_>>(),
            "env": env,
            "stack": items(stack),
            "result": outcome.as_deref().map(items),
        });
        println!("{vector}");
    });
}

fn main() -> ExitCode {
    let result = match Command::parse() {
        Command::Learn {
            max_len,
            consts,
            rust,
            prove,
            jobs,
            record,
        } => {
            let record = record.as_deref();
            learn(max_len, &consts, rust, prove, Run { jobs, record })
        }
        Command::Check { lhs, rhs } => check(&lhs, &rhs),
        Command::Harvest {
            contracts,
            max_len,
            jobs,
            record,
        } => {
            let record = record.as_deref();
            harvest(&contracts, max_len, Run { jobs, record })
        }
        Command::Optimize { script } => optimize(&script),
        Command::Gap {
            contracts,
            budget,
            jobs,
        } => scripts(&contracts).and_then(|scripts| gap::report(scripts, budget, jobs)),
        Command::Emit { record } => emit(&record).map(|table| print!("{table}")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_only_takes_left_sides_it_does_not_hold() {
        let path = std::env::temp_dir().join(format!("superopt-record-{}", std::process::id()));
        std::fs::write(
            &path,
            "bytes: OP_SWAP OP_SWAP => (nothing)  // proven by moves",
        )
        .unwrap();
        let rule = |lhs: &str, rhs: &str| search::Rule {
            domain: Domain::Num,
            lhs: parse(lhs, &mut Vec::new()).unwrap(),
            rhs: parse(rhs, &mut Vec::new()).unwrap(),
            verdict: Verdict::Deep,
        };
        let mut record = Record::open(&path).unwrap();
        record.add(&rule("SWAP SWAP", "DUP DROP"), "proven by z3");
        record.add(&rule("0 ADD", ""), "proven by z3");
        record.add(&rule("0 ADD", "NOT NOT"), "proven by z3");
        record.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let lines = [
            "bytes: OP_SWAP OP_SWAP => (nothing)  // proven by moves",
            "num: OP_0 OP_ADD => (nothing)  // proven by z3",
        ];
        assert_eq!(text.lines().collect::<Vec<_>>(), lines);
    }

    #[test]
    fn learning_records_the_proofs_of_every_domain() {
        if std::process::Command::new("z3").output().is_err() {
            return;
        }
        let path = std::env::temp_dir().join(format!("superopt-learn-{}", std::process::id()));
        let record = Some(path.as_path());
        learn(1, &[], false, true, Run { jobs: 1, record }).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let proven = "bool: OP_0NOTEQUAL => (nothing)";
        assert!(text.lines().any(|line| line.starts_with(proven)), "{text}");
    }

    #[test]
    fn emit_activates_only_rules_the_peephole_can_apply_and_skips_held_ones() {
        if std::process::Command::new("z3").output().is_err() {
            return;
        }
        let path = std::env::temp_dir().join(format!("superopt-emit-{}", std::process::id()));
        let record = "bytes: OP_6 OP_PICK OP_DROP => (nothing)  // proven by moves\n\
                      num: OP_0 OP_ADD => (nothing)  // proven by z3\n\
                      bytes: OP_SWAP OP_SWAP => (nothing)  // proven by moves\n";
        std::fs::write(&path, record).unwrap();
        let table = emit(&path);
        std::fs::remove_file(&path).unwrap();
        let table = table.unwrap();
        let lines: Vec<&str> = table.lines().map(str::trim).collect();
        let active = lines
            .iter()
            .position(|l| *l == "bytes: OP_6 OP_PICK OP_DROP =>;");
        let typed = lines.iter().position(|l| *l == "// num: OP_0 OP_ADD =>;");
        assert!(active.unwrap() < typed.unwrap(), "{table}");
        assert!(
            lines[typed.unwrap() - 1].contains("to be a number"),
            "{table}"
        );
        assert!(!table.contains("OP_SWAP OP_SWAP"), "{table}");
    }

    #[test]
    fn assembly_spells_pushes_as_numbers_or_hex() {
        let parse = |asm: &str| parse(asm, &mut Vec::new());
        let script = parse("ADD OP_ADD 0 16 17 -2 0x00 0x81 0xdead00 <b> <a> <b>").unwrap();
        let spelled = "OP_ADD OP_ADD OP_0 OP_16 17 -2 0x00 OP_1NEGATE 44510 <0> <1> <0>";
        assert_eq!(asm(&script), spelled);
        assert_eq!(parse(&asm(&script)), Ok(script));
        assert!(parse("<>").is_err() && parse("0x0").is_err() && parse("OP_IF").is_err());
    }
}
