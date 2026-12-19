//! `arkadec`, the command-line compiler: writes an `.ark` file's JSON artifact, or checks it,
//! explains lints and error codes, or lists the builtins.
use std::collections::HashMap;
use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::{env, fs, iter, process};

use arkade_compiler::artifact::ContractJson;
#[cfg(feature = "engine")]
use arkade_compiler::artifact::TestArtifact;
use arkade_compiler::diagnostics::codes::ErrorCode;
use arkade_compiler::diagnostics::Lines;
use arkade_compiler::lints::{Level, Levels, Lint};
#[cfg(feature = "engine")]
use arkade_compiler::testing;
use arkade_compiler::{
    analyze_file_with_include_paths, diagnostics, Analysis, CompileOptions, Severity,
};
use clap::{CommandFactory, FromArgMatches, Parser as ClapParser};

#[derive(ClapParser, Debug)]
#[command(name = "arkadec")]
#[command(version)]
#[command(about = "Arkade Compiler for Bitcoin Taproot scripts", long_about = None)]
struct Args {
    /// Source file path (.ark)
    #[arg(required_unless_present_any = ["explain", "builtins"])]
    file: Option<String>,

    /// Output file path (defaults to source filename with .json extension)
    #[arg(short, long)]
    output: Option<String>,

    /// Write `<ContractName>.json` for the contract and each contract it instantiates, directly or
    /// through another one, into this existing directory
    #[arg(long, value_name = "DIR", conflicts_with_all = ["output", "check"])]
    out_dir: Option<String>,

    /// Write `<ContractName>.tests.json` with the file's unoptimized tests and its spend groups,
    /// if any. With --out-dir, also write each contract the tests or spend groups instantiate
    #[arg(long, conflicts_with_all = ["check", "debug", "report"])]
    tests: bool,

    /// With --tests, run each test on the operator's VM instead of writing the artifact; exits
    /// with status 1 when a test fails
    #[cfg(feature = "engine")]
    #[arg(long, requires = "tests", conflicts_with_all = ["output", "out_dir"])]
    run: bool,

    /// With --run, also run each test that takes inputs with this many generated ones; a
    /// failing input is printed as the `@case` that repeats it
    #[cfg(feature = "engine")]
    #[arg(long, value_name = "N", requires = "run")]
    fuzz: Option<u32>,

    /// With --fuzz, the seed of the generated inputs, to repeat a run; random when omitted
    #[cfg(feature = "engine")]
    #[arg(long, value_name = "SEED", requires = "fuzz")]
    seed: Option<u64>,

    /// Disable constant folding, static branch removal, and assembly optimizations
    #[arg(long)]
    no_optimize: bool,

    /// Look up an import that does not start with `./` or `../`, when no file next to the
    /// importing file has its path, under this folder; repeat to search several in order
    #[arg(long, value_name = "DIR")]
    include_path: Vec<PathBuf>,

    /// Report every error and warning, with its location, instead of writing an artifact;
    /// exits with status 1 when there is an error
    #[arg(long)]
    check: bool,

    /// With --check, print the diagnostics as a JSON array
    #[arg(long, requires = "check")]
    json: bool,

    /// Also write the Arkade Script source maps to a debug file next to the artifact
    /// (`<name>.debug.json`)
    #[arg(long, conflicts_with = "check")]
    debug: bool,

    /// Print each Arkade Script's bytes, stack peak and opcode execution counts
    #[arg(long, conflicts_with = "check")]
    report: bool,

    /// Leave out a lint (by id, category, or `all`)
    #[arg(long, value_name = "LINT")]
    allow: Vec<String>,

    /// Report a lint as a warning (by id, category, or `all`)
    #[arg(long, value_name = "LINT")]
    warn: Vec<String>,

    /// Explain a lint or error code: what it reports, why it matters and how to fix it;
    /// without an id, list every lint and error code
    #[arg(long, value_name = "ID", exclusive = true)]
    explain: Option<Option<String>>,

    /// Report a lint as an error (by id, category, `all`, or `warnings` for every warning-level lint)
    #[arg(long, value_name = "LINT")]
    deny: Vec<String>,

    /// Print every builtin function and transaction member, with its signature and docs, as JSON
    #[arg(long, exclusive = true)]
    builtins: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let matches = Args::command().get_matches();
    let args = Args::from_arg_matches(&matches)?;
    if let Some(explain) = &args.explain {
        let kind = |lint: Lint| {
            format!("{:?}, {:?} by default", lint.category(), lint.level()).to_lowercase()
        };
        let Some(id) = explain else {
            let codes = ErrorCode::ALL
                .iter()
                .map(|code| (code.id(), "error".to_string(), code.summary()));
            let rows: Vec<_> = Lint::ALL
                .iter()
                .map(|&lint| (lint.id(), kind(lint), lint.summary()))
                .chain(codes)
                .collect();
            let id_width = rows.iter().map(|(id, ..)| id.len()).max().unwrap_or(0);
            let kind_width = rows
                .iter()
                .map(|(_, kind, _)| kind.len())
                .max()
                .unwrap_or(0);
            for (id, kind, summary) in rows {
                println!("{id:id_width$}  {kind:kind_width$}  {summary}");
            }
            return Ok(());
        };
        if let Ok(code) = id.parse::<ErrorCode>() {
            println!("{id}: error\n\n{}", code.explanation());
            return Ok(());
        }
        let lint: Lint = id.parse()?;
        println!("{id}: {}\n\n{}", kind(lint), lint.explanation());
        return Ok(());
    }

    if args.builtins {
        println!("{}", arkade_compiler::builtin_docs());
        return Ok(());
    }

    let file = args
        .file
        .as_deref()
        .expect("clap requires a file without --explain or --builtins");
    let file_path = Path::new(file);
    if file_path.extension().unwrap_or_default() != "ark" {
        return Err("Input file must have .ark extension".into());
    }
    if let Some(dir) = args
        .out_dir
        .as_deref()
        .filter(|dir| !Path::new(dir).is_dir())
    {
        return Err(format!("output directory '{dir}' is not an existing directory").into());
    }

    // Level flags apply in the order given, so a later one wins, except that a lint
    // named by its id overrides a category or `all` wherever it appears. `warnings`
    // then applies to every finding left at warn.
    let mut flags = Vec::new();
    for (name, ids, level) in [
        ("allow", &args.allow, Level::Allow),
        ("warn", &args.warn, Level::Warn),
        ("deny", &args.deny, Level::Deny),
    ] {
        let indices = matches.indices_of(name).into_iter().flatten();
        flags.extend(indices.zip(ids).map(|(index, id)| (index, id, level)));
    }
    flags.sort_by_key(|&(index, ..)| index);
    let mut levels = Levels::default();
    for one_lint in [false, true] {
        for (_, id, level) in flags
            .iter()
            .filter(|(_, id, _)| id.parse::<Lint>().is_ok() == one_lint)
        {
            levels.set_named(id, *level)?;
        }
    }

    if let Some(dir) = args.include_path.iter().find(|dir| !dir.is_dir()) {
        return Err(format!("include path '{}' is not a directory", dir.display()).into());
    }
    let mut options = CompileOptions::default();
    options.optimize = !args.no_optimize;
    let analysis = analyze_file_with_include_paths(file_path, &args.include_path);
    if args.check {
        check(analysis, args.json, options, &levels)?;
        return Ok(());
    }

    let diagnostics = analysis.diagnostics_with(&levels);
    print_diagnostics(&analysis, &diagnostics, &mut io::stderr())?;
    if diagnostics.iter().any(|d| d.severity == Severity::Error) {
        process::exit(1);
    }
    let failed = |errors: Vec<arkade_compiler::Diagnostic>| -> Result<(), Box<dyn Error>> {
        print_diagnostics(&analysis, &errors, &mut io::stderr())?;
        process::exit(1);
    };
    let mut artifacts: Vec<Written> = Vec::new();
    let default_output = match args.tests {
        true => {
            let (output, contracts) = match analysis.compile_tests_with(options, &levels) {
                Ok(output) => output,
                Err(errors) => return failed(errors),
            };
            #[cfg(feature = "engine")]
            if args.run {
                let fuzz = args.fuzz.map(|rounds| testing::Fuzz {
                    rounds,
                    seed: args
                        .seed
                        .unwrap_or_else(|| u64::from(process::id()) ^ now()),
                });
                process::exit(run_tests(&output, fuzz));
            }
            let file = format!("{}.tests.json", output.name);
            let artifact = serde_json::to_string_pretty(&output)?;
            artifacts.push((output.name.clone(), file.clone(), artifact, None));
            for json in &contracts {
                artifacts.push(written(json, args.debug)?);
            }
            file
        }
        false => {
            let (output, contracts) = match analysis.compile_with_contracts(options, &levels) {
                Ok(output) => output,
                Err(errors) => return failed(errors),
            };
            if args.report {
                print_report(&output);
            }
            for json in iter::once(&output).chain(&contracts) {
                artifacts.push(written(json, args.debug)?);
            }
            let stem = file_path.file_stem().unwrap_or_default().to_string_lossy();
            format!("{stem}.json")
        }
    };

    let outputs: Vec<(&str, &str, Option<&str>, PathBuf)> = match &args.out_dir {
        Some(dir) => {
            // Two contracts may declare one name, a filesystem that ignores case writes names
            // that differ only in case into one file, and Windows opens a device, not a file, for
            // these names whatever the extension. Each artifact has its own `codeHash`.
            let mut names = HashMap::new();
            for (name, file, ..) in &artifacts {
                if matches!(
                    name.to_ascii_uppercase().as_bytes(),
                    b"CON"
                        | b"PRN"
                        | b"AUX"
                        | b"NUL"
                        | [b'C', b'O', b'M', b'0'..=b'9']
                        | [b'L', b'P', b'T', b'0'..=b'9']
                ) {
                    return Err(format!("contract '{name}' has a name Windows reserves for a device, so its file in '{dir}' would not be written").into());
                }
                if let Some(other) = names.insert(file.to_lowercase(), name) {
                    let clash = match other == name {
                        true => format!("two different contracts are named '{name}'"),
                        false => format!("contracts '{other}' and '{name}' differ only in case"),
                    };
                    return Err(format!("{clash}, so their files in '{dir}' would collide").into());
                }
            }
            (artifacts.iter())
                .map(|(_, file, json, debug)| {
                    (
                        &**file,
                        &**json,
                        debug.as_deref(),
                        Path::new(dir).join(file),
                    )
                })
                .collect()
        }
        None => {
            let (_, file, json, debug) = &artifacts[0];
            let path = args.output.unwrap_or(default_output);
            vec![(&**file, &**json, debug.as_deref(), PathBuf::from(path))]
        }
    };

    let mut status = "Compilation successful. ";
    for (_, json, debug, path) in outputs {
        fs::write(&path, json)?;
        println!("{status}Output written to {}", path.display());
        status = "";
        if let Some(debug) = debug {
            let debug_path = path.with_extension("debug.json");
            fs::write(&debug_path, debug)?;
            println!("Debug information written to {}", debug_path.display());
        }
    }

    Ok(())
}

/// An artifact to write: its contract's name, its file's name, its JSON and its debug file's.
type Written = (String, String, String, Option<String>);

/// `json` to write, with its debug file when `debug`.
fn written(json: &ContractJson, debug: bool) -> Result<Written, Box<dyn Error>> {
    let debug = match debug {
        true => Some(serde_json::to_string_pretty(&json.debug_info())?),
        false => None,
    };
    let artifact = serde_json::to_string_pretty(json)?;
    Ok((
        json.name.clone(),
        format!("{}.json", json.name),
        artifact,
        debug,
    ))
}

/// Print every diagnostic of `analysis`, and exit with status 1 if one is an error.
fn check(
    analysis: Analysis,
    json: bool,
    options: CompileOptions,
    levels: &Levels,
) -> Result<(), Box<dyn Error>> {
    let diagnostics = analysis.check_with(options, levels);
    if json {
        let mut index = HashMap::new();
        let diagnostics: Vec<_> = diagnostics
            .iter()
            .map(|d| {
                let source = analysis.source(&d.file);
                let lines = source.map(|s| &*index.entry(&d.file).or_insert_with(|| Lines::new(s)));
                let mut json = diagnostics::to_json_in(d, lines);
                json["file"] = shown(&d.file).into();
                json
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&diagnostics)?);
    } else {
        print_diagnostics(&analysis, &diagnostics, &mut io::stdout())?;
    }
    if diagnostics.iter().any(|d| d.severity == Severity::Error) {
        process::exit(1);
    }
    Ok(())
}

fn print_report(output: &ContractJson) {
    let width = output
        .functions
        .iter()
        .filter_map(|group| group.arkade.as_ref())
        .flat_map(|script| &script.costs)
        .map(|cost| cost.name.len())
        .max()
        .unwrap_or(0);
    for group in &output.functions {
        let Some(script) = &group.arkade else {
            continue;
        };
        println!("{}", group.name);
        for cost in &script.costs {
            println!("  {:<width$} {:>6}", cost.name, cost.used);
        }
    }
}

/// `file` relative to the working directory, as diagnostics show it in text and JSON.
fn shown(file: &str) -> String {
    let cwd = env::current_dir().unwrap_or_default();
    let file = Path::new(file);
    file.strip_prefix(&cwd)
        .unwrap_or(file)
        .display()
        .to_string()
}

#[cfg(feature = "engine")]
fn now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |elapsed| {
        elapsed.as_secs() ^ u64::from(elapsed.subsec_nanos())
    })
}

/// Runs every test, each case of one that has cases, prints one line per run and returns the
/// exit status. A test left with an input or placeholder to fill is skipped.
#[cfg(feature = "engine")]
fn run_tests(artifact: &TestArtifact, fuzz: Option<testing::Fuzz>) -> i32 {
    use testing::{Outcome, Verdict};
    let (mut passed, mut failed, mut skipped) = (0, 0, 0);
    println!(
        "running {} tests of {}",
        artifact.tests.len(),
        artifact.name
    );
    let explain = |fails: &Option<String>, outcome: &Outcome| {
        if let Some(at) = &outcome.location {
            println!("  at {}:{}:{}", at.file, at.line, at.column);
        }
        let error = outcome.failure.as_ref().map(|failure| &failure.message);
        match (fails, error) {
            (_, _) if outcome.verdict == Verdict::Discarded => {
                println!("  the inputs break an assume")
            }
            (Some(message), Some(error)) => {
                println!("  expected to fail at \"{message}\", failed with: {error}")
            }
            (Some(message), None) => println!("  expected to fail at \"{message}\""),
            (None, error) => println!("  {}", error.map_or("", |error| error)),
        }
    };
    let reports = testing::run_tests(&testing::Engine, artifact, &Default::default(), fuzz);
    for (test, report) in artifact.tests.iter().zip(reports) {
        for run in report.runs {
            let name = match run.case {
                Some(case) => format!("{}[{case}] ({})", test.name, test.cases[case].join(", ")),
                None => test.name.clone(),
            };
            match run.outcome {
                Ok(outcome) if outcome.verdict == Verdict::Passed => {
                    passed += 1;
                    println!("test {name} ... ok");
                }
                Ok(outcome) => {
                    failed += 1;
                    println!("test {name} ... FAILED");
                    explain(&test.fails, &outcome);
                }
                Err(reason) => {
                    skipped += 1;
                    println!("test {name} ... skipped ({reason})");
                }
            }
        }
        let (name, seed) = (&test.name, fuzz.map_or(0, |fuzz| fuzz.seed));
        match report.fuzzed {
            None => {}
            Some(Err(reason)) => {
                skipped += 1;
                println!("test {name} (fuzz) ... skipped ({reason})");
            }
            Some(Ok(fuzzed)) => match fuzzed.failure {
                Some(failure) => {
                    failed += 1;
                    println!("test {name} (fuzz) ... FAILED");
                    println!("  {}", failure.source);
                    explain(&test.fails, &failure.outcome);
                    println!("  input {} of --seed {seed}", fuzzed.runs);
                }
                None if fuzzed.runs == 0 => {
                    failed += 1;
                    println!("test {name} (fuzz) ... FAILED");
                    println!("  all {} inputs broke an assume", fuzzed.discarded);
                }
                None => {
                    passed += 1;
                    let (runs, discarded) = (fuzzed.runs, fuzzed.discarded);
                    println!("test {name} (fuzz: {runs} inputs, {discarded} discarded) ... ok");
                }
            },
        }
    }
    let result = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {result}. {passed} passed; {failed} failed; {skipped} skipped");
    i32::from(failed > 0)
}

/// Write each diagnostic as `file:line:column: severity[code]: message`.
fn print_diagnostics(
    analysis: &arkade_compiler::Analysis,
    diagnostics: &[arkade_compiler::Diagnostic],
    out: &mut impl Write,
) -> io::Result<()> {
    let mut index = HashMap::new();
    for d in diagnostics {
        let mut location = shown(&d.file);
        let source = analysis.source(&d.file);
        let lines = source.map(|s| &*index.entry(&d.file).or_insert_with(|| Lines::new(s)));
        if let Some((line, column)) = d
            .span
            .zip(lines)
            .and_then(|(span, lines)| lines.char_position(span.start))
        {
            location.push_str(&format!(":{line}:{column}"));
        }
        let severity = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let code = d
            .code
            .as_deref()
            .map(|code| format!("[{code}]"))
            .unwrap_or_default();
        writeln!(out, "{location}: {severity}{code}: {}", d.message)?;
        for suggestion in &d.suggestions {
            writeln!(out, "  help: {}", suggestion.message)?;
        }
    }
    Ok(())
}
