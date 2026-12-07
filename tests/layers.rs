//! The compiler's modules form layers, and a module imports only from layers below its own.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Each top-level module's layer, from the bottom.
const LAYERS: &[(&str, usize)] = &[
    ("arena", 0),
    ("diagnostics", 0),
    ("errors", 0),
    ("opcodes", 1),
    ("builtins", 2),
    ("operators", 2),
    ("properties", 2),
    ("types", 2),
    ("models", 3),
    ("parser", 3),
    ("hir", 4),
    ("lint", 5),
    ("validator", 5),
    ("ir", 6),
    ("compiler", 7),
    ("imports", 9),
    ("symbols", 9),
    ("lib", 10),
    ("main", 10),
    ("wasm", 10),
];

/// Imports against the layering that the restructuring has yet to remove.
const PENDING: &[(&str, &str)] = &[
    ("compiler", "imports"),
    ("compiler", "lib"),
    ("diagnostics", "compiler"),
    ("diagnostics", "imports"),
    ("diagnostics", "lint"),
    ("diagnostics", "models"),
    ("diagnostics", "parser"),
    ("hir", "compiler"),
    ("imports", "lib"),
    ("ir", "compiler"),
    ("ir", "lib"),
    ("lint", "compiler"),
    ("lint", "validator"),
    ("models", "compiler"),
    ("models", "lib"),
    ("parser", "compiler"),
    ("parser", "validator"),
    ("types", "compiler"),
    ("types", "models"),
    ("validator", "compiler"),
    ("validator", "lint"),
];

fn layer(module: &str) -> usize {
    let found = LAYERS.iter().find(|(name, _)| *name == module);
    found.expect("every module is in LAYERS").1
}

/// The top-level modules `source` names through `crate::`, outside comments and tests.
fn imported(source: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = source.lines().collect();
    let inline_tests = lines.windows(2).position(|pair| {
        pair[0].trim() == "#[cfg(test)]" && pair[1].starts_with("mod ") && pair[1].ends_with('{')
    });
    let code: String = lines[..inline_tests.unwrap_or(lines.len())]
        .iter()
        .filter(|line| !line.trim_start().starts_with("//"))
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let mut modules = BTreeSet::new();
    for (at, _) in code.match_indices("crate::") {
        let rest = &code[at + "crate::".len()..];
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
    modules.remove("self");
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
    let pending: BTreeSet<(&str, &str)> = PENDING.iter().copied().collect();
    let new: Vec<_> = violations.difference(&pending).collect();
    let resolved: Vec<_> = pending.difference(&violations).collect();
    assert!(new.is_empty(), "imports against the layers: {new:?}");
    assert!(
        resolved.is_empty(),
        "no longer pending, remove: {resolved:?}"
    );
}
