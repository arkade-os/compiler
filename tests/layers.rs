//! The compiler's modules form layers, and a module imports only from layers below its own.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Each top-level module's layer, from the bottom.
const LAYERS: &[(&str, usize)] = &[
    ("support", 0),
    ("diagnostics", 0),
    ("options", 0),
    ("vm", 1),
    ("language", 2),
    ("front", 4),
    ("middle", 6),
    ("back", 7),
    ("pipeline", 9),
    ("error", 9),
    ("products", 8),
    ("lib", 10),
    ("main", 10),
    ("wasm", 10),
];

fn layer(module: &str) -> usize {
    let found = LAYERS.iter().find(|(name, _)| *name == module);
    found.expect("every module is in LAYERS").1
}

/// `source` without comments and inline test modules. A test module runs to the next line that
/// starts an item, not to the first `}` alone on a line, which a test's source string may hold.
fn code(source: &str) -> String {
    const ITEMS: &[&str] = &[
        "pub",
        "fn ",
        "use ",
        "impl",
        "struct ",
        "enum ",
        "const ",
        "static ",
        "mod ",
        "type ",
        "trait ",
        "#[",
        "macro_rules!",
    ];
    let mut kept = Vec::new();
    let mut in_tests = false;
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        let next = lines.peek().copied().unwrap_or_default();
        if ITEMS.iter().any(|item| line.starts_with(item)) {
            in_tests = false;
        }
        if line.trim() == "#[cfg(test)]" && next.starts_with("mod ") && next.ends_with('{') {
            in_tests = true;
            lines.next();
        } else if !in_tests && !line.trim_start().starts_with("//") {
            kept.push(line);
        }
    }
    without_literals(&kept.join("\n"))
}

/// `code` without comments and with each string literal emptied; a `'"'` stays a char.
fn without_literals(code: &str) -> String {
    let mut out = String::new();
    let mut rest = code;
    while let Some(c) = rest.chars().next() {
        let skip_to = |rest: &str, start: usize, end: &str| {
            rest[start..]
                .find(end)
                .map_or(rest.len(), |i| start + i + end.len())
        };
        let skipped = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            skip_to(rest, 2, "*/")
        } else if rest.starts_with("'\"'") {
            3
        } else if let Some(hashes) = rest
            .strip_prefix('r')
            .map(|r| r.len() - r.trim_start_matches('#').len())
            .filter(|&n| rest[1 + n..].starts_with('"'))
        {
            out.push_str("\"\"");
            skip_to(rest, 2 + hashes, &format!("\"{}", "#".repeat(hashes)))
        } else if c == '"' {
            let mut end = 1;
            let mut escaped = false;
            for (i, c) in rest[1..].char_indices() {
                end = 1 + i + c.len_utf8();
                match c {
                    '"' if !escaped => break,
                    '\\' => escaped = !escaped,
                    _ => escaped = false,
                }
            }
            out.push_str("\"\"");
            end
        } else {
            out.push(c);
            c.len_utf8()
        };
        rest = &rest[skipped.min(rest.len())..];
    }
    out
}

/// The top-level modules `source` names through `crate::`, outside comments and tests.
fn imported(source: &str) -> BTreeSet<String> {
    let mut modules = heads(&code(source), "crate::");
    modules.remove("self");
    modules
}

/// The first segment of each path after `prefix` in `code`, alone or in a `{…}` group.
fn heads(code: &str, prefix: &str) -> BTreeSet<String> {
    let mut modules = BTreeSet::new();
    for (at, _) in code.match_indices(prefix) {
        let rest = code[at + prefix.len()..].trim_start();
        let Some(group) = rest.strip_prefix('{') else {
            modules.insert(identifier(rest));
            continue;
        };
        let mut depth = 1;
        let mut starts = true;
        for (i, c) in group.char_indices() {
            match c {
                '{' => depth += 1,
                '}' if depth == 1 => break,
                '}' => depth -= 1,
                ',' if depth == 1 => starts = true,
                c if c.is_whitespace() => {}
                _ if starts && depth == 1 => {
                    modules.insert(identifier(&group[i..]));
                    starts = false;
                }
                _ => {}
            }
        }
    }
    modules.remove("");
    modules
}

fn identifier(text: &str) -> String {
    let end = text.find(|c: char| !(c.is_alphanumeric() || c == '_'));
    text[..end.unwrap_or(text.len())].to_string()
}

fn edges(dir: &Path, module: Option<&str>, found: &mut BTreeSet<(String, String)>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if name == "tests" {
            continue;
        }
        let owner = module.unwrap_or(name).to_string();
        if path.is_dir() {
            edges(&path, Some(&owner), found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = fs::read_to_string(&path).expect("source file");
            for target in imported(&source) {
                if target != owner {
                    found.insert((owner.clone(), target));
                }
            }
        }
    }
}

/// The module a name at the crate root comes from: one `lib.rs` re-exports, or `lib` itself.
fn owner_of(name: &str, facade: &str) -> String {
    if LAYERS.iter().any(|(module, _)| *module == name) {
        return name.to_string();
    }
    let uses = facade
        .split(';')
        .filter_map(|s| s.trim().strip_prefix("pub use "));
    let names = |items: &str| {
        items
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|n| n == name)
    };
    let found = uses.filter(|items| names(items)).map(identifier).next();
    found.unwrap_or_else(|| "lib".to_string())
}

#[test]
fn modules_import_only_from_layers_below() {
    let facade = fs::read_to_string("src/lib.rs").expect("lib.rs");
    let mut named = BTreeSet::new();
    edges(Path::new("src"), None, &mut named);
    let found: BTreeSet<(String, String)> = named
        .into_iter()
        .map(|(from, to)| (from, owner_of(&to, &facade)))
        .filter(|(from, to)| from != to)
        .collect();
    let against = |(from, to): &&(String, String)| {
        let mutual = found.contains(&(to.clone(), from.clone()));
        layer(to) > layer(from) || layer(to) == layer(from) && mutual
    };
    let violations: BTreeSet<(&str, &str)> = found
        .iter()
        .filter(against)
        .map(|(from, to)| (from.as_str(), to.as_str()))
        .collect();
    assert!(
        violations.is_empty(),
        "imports against the layers: {violations:?}"
    );
}

/// Files outside `front` that still read its syntax tree, both because the public API hands it
/// out; the list only shrinks.
const SYNTAX_READERS: &[&str] = &["src/lib.rs", "src/pipeline/analysis.rs"];

/// The syntax tree's modules and types that the crate root re-exports.
const ROOT_SYNTAX: &[&str] = &[
    "ast",
    "parser",
    "Contract",
    "Expression",
    "Function",
    "Parameter",
    "StructDefinition",
];

/// Whether `code` names `front::syntax` or the crate root's re-export of it.
fn reads_syntax(code: &str) -> bool {
    let root = |prefix| {
        heads(code, prefix)
            .into_iter()
            .any(|name| ROOT_SYNTAX.contains(&&*name))
    };
    heads(code, "front::").contains("syntax") || root("crate::") || root("arkade_compiler::")
}

fn syntax_readers(dir: &Path, found: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path == Path::new("src/front") || path.file_stem().is_some_and(|s| s == "tests") {
            continue;
        }
        if path.is_dir() {
            syntax_readers(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = fs::read_to_string(&path).expect("source file");
            if reads_syntax(&code(&source)) {
                found.insert(path.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

#[test]
fn only_front_reads_the_syntax_tree() {
    let mut found = BTreeSet::new();
    syntax_readers(Path::new("src"), &mut found);
    let listed: BTreeSet<String> = SYNTAX_READERS.iter().map(|s| s.to_string()).collect();
    let new: Vec<&String> = found.difference(&listed).collect();
    let gone: Vec<&String> = listed.difference(&found).collect();
    assert!(
        new.is_empty(),
        "only front reads front::syntax; read the HIR, or move the item to language: {new:?}"
    );
    assert!(
        gone.is_empty(),
        "no longer read the syntax tree, so remove from SYNTAX_READERS: {gone:?}"
    );
}

#[test]
fn the_syntax_scan_sees_every_import_form() {
    for reader in [
        "use crate::ast::Contract;",
        "use crate::{ast::Contract};",
        "use crate::{diagnostics::Span, parser};",
        "use crate::Contract;",
        "use crate::front::{syntax::ast, Program};",
        "use crate::{diagnostics::{Span}, ast::Contract};",
        "use arkade_compiler::ast::Contract;",
        "use arkade_compiler::{diagnostics::Span, Contract};",
        "let q = '\"'; use crate::ast::Contract;",
    ] {
        assert!(reads_syntax(&code(reader)), "{reader}");
    }
    for other in [
        "use crate::front::Program;",
        "/* use crate::ast::Contract; */",
        "let path = 1; // use crate::ast::Contract;",
        "const S: &str = \"crate::ast::Contract\";",
        "const S: &str = r#\"a \"crate::ast::Contract\" b\"#;",
    ] {
        assert!(!reads_syntax(&code(other)), "{other}");
    }
    let after_tests = "#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n\nuse crate::ast::Contract;\n";
    assert!(reads_syntax(&code(after_tests)));
    let brace_in_string = "#[cfg(test)]\nmod tests {\n    const S: &str = \"c {\n}\";\n    use crate::ast::Contract;\n}\n";
    assert!(!reads_syntax(&code(brace_in_string)));
}
