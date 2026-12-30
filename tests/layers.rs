//! The compiler's modules form layers, and a module imports only from layers below its own.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};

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

/// Every path `source` names, in `use` trees and in code, outside `#[cfg(test)]` items.
fn paths(source: &str) -> Vec<Vec<String>> {
    let file = syn::parse_file(source).expect("source parses");
    let mut paths = Paths(Vec::new());
    paths.visit_file(&file);
    paths.0
}

struct Paths(Vec<Vec<String>>);

fn tests_only(attrs: &[syn::Attribute]) -> bool {
    let test = |attr: &syn::Attribute| attr.parse_args::<syn::Ident>().is_ok_and(|i| i == "test");
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("cfg") && test(attr))
}

impl Visit<'_> for Paths {
    fn visit_item_mod(&mut self, item: &syn::ItemMod) {
        if !tests_only(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &syn::ItemFn) {
        if !tests_only(&item.attrs) {
            visit::visit_item_fn(self, item);
        }
    }

    fn visit_item_use(&mut self, item: &syn::ItemUse) {
        if !tests_only(&item.attrs) {
            expand(&item.tree, &mut Vec::new(), &mut self.0);
        }
    }

    fn visit_path(&mut self, path: &syn::Path) {
        let segments = path.segments.iter().map(|s| s.ident.to_string());
        self.0.push(segments.collect());
        visit::visit_path(self, path);
    }

    /// Macro arguments are opaque tokens; those of `format!`, `assert!` and the like parse as
    /// expressions.
    fn visit_macro(&mut self, mac: &syn::Macro) {
        let parser = Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(args) = mac.parse_body_with(parser) {
            args.iter().for_each(|arg| self.visit_expr(arg));
        }
    }
}

/// Each path a `use` tree names, ending in the imported item.
fn expand(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    let with = |prefix: &[String], last: &syn::Ident| [prefix, &[last.to_string()]].concat();
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            expand(&path.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(name) => out.push(with(prefix, &name.ident)),
        syn::UseTree::Rename(rename) => out.push(with(prefix, &rename.ident)),
        syn::UseTree::Glob(_) => out.push(prefix.clone()),
        syn::UseTree::Group(group) => {
            (group.items.iter()).for_each(|tree| expand(tree, prefix, out))
        }
    }
}

/// The top-level modules `source` names through `crate::`, outside tests.
fn imported(source: &str) -> BTreeSet<String> {
    let after_crate =
        |path: Vec<String>| (path.len() > 1 && path[0] == "crate").then(|| path[1].clone());
    let modules = paths(source).into_iter().filter_map(after_crate);
    modules.filter(|module| module != "self").collect()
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
    let file = syn::parse_file(facade).expect("lib.rs parses");
    let mut exported = Vec::new();
    for item in file.items {
        if let syn::Item::Use(item) = item {
            if matches!(item.vis, syn::Visibility::Public(_)) {
                expand(&item.tree, &mut Vec::new(), &mut exported);
            }
        }
    }
    let found = exported
        .into_iter()
        .find(|path| path.last().is_some_and(|last| last == name));
    found.map_or_else(|| "lib".to_string(), |path| path[0].clone())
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

/// Whether `source` names `front::syntax` or the crate root's re-export of it.
fn reads_syntax(source: &str) -> bool {
    paths(source).iter().any(|path| {
        let root = path.len() > 1 && ["crate", "arkade_compiler"].contains(&path[0].as_str());
        root && ROOT_SYNTAX.contains(&path[1].as_str())
            || path.windows(2).any(|pair| pair == ["front", "syntax"])
    })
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
            if reads_syntax(&source) {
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
        "use crate::{{ast::Contract}};",
        "use arkade_compiler::ast::Contract;",
        "use arkade_compiler::{diagnostics::Span, Contract};",
        "const Q: char = '\"'; use crate::ast::Contract;",
        "use crate::ast as syntax_tree;",
        "const _: Option<crate::Contract> = None;",
        "fn f() { let _ = vec![None::<crate::Contract>; 1]; }",
        "macro_rules! m { () => { crate::ast::Contract }; }",
        "use crate as c; use c::ast::Contract;",
        "extern crate arkade_compiler as ac; fn f(_: ac::ast::Contract) {}",
    ] {
        assert!(reads_syntax(reader), "{reader}");
    }
    for other in [
        "use crate::front::Program;",
        "/* use crate::ast::Contract; */",
        "const P: u8 = 1; // use crate::ast::Contract;",
        "const S: &str = \"crate::ast::Contract\";",
        "const S: &str = r#\"a \"crate::ast::Contract\" b\"#;",
        "#[cfg(test)] const _: Option<crate::Contract> = None;",
        "impl S { #[cfg(test)] fn f(_: crate::Contract) {} }",
    ] {
        assert!(!reads_syntax(other), "{other}");
    }
    let after_tests = "#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n\nuse crate::ast::Contract;\n";
    assert!(reads_syntax(after_tests));
    let brace_in_string = "#[cfg(test)]\nmod tests {\n    const S: &str = \"c {\n}\";\n    use crate::ast::Contract;\n}\n";
    assert!(!reads_syntax(brace_in_string));
}

/// The paths `source`, the file of `module`, names within the crate, from its root.
fn resolved(source: &str, module: &[String]) -> Vec<Vec<String>> {
    let resolve = |path: Vec<String>| {
        let mut base = match path.first().map(String::as_str) {
            Some("crate") => Vec::new(),
            Some("self" | "super") => module.to_vec(),
            _ => return None,
        };
        let mut rest = path
            .iter()
            .skip_while(|s| *s == "crate" || *s == "self")
            .peekable();
        while rest.next_if(|s| *s == "super").is_some() {
            base.pop();
        }
        Some([base, rest.cloned().collect()].concat())
    };
    paths(source).into_iter().filter_map(resolve).collect()
}

/// The module a file under `src` defines.
fn module_of(file: &Path) -> Vec<String> {
    let relative = file
        .strip_prefix("src")
        .expect("under src")
        .with_extension("");
    let mut module: Vec<String> = relative
        .iter()
        .map(|s| s.to_string_lossy().into())
        .collect();
    if module.last().is_some_and(|last| last == "mod") {
        module.pop();
    }
    module
}

/// The files under `dir`, outside tests, that name a path under `target` and under none of `own`.
fn reaching(dir: &Path, target: &[&str], own: &[&[&str]]) -> BTreeSet<String> {
    let under = |path: &[String], prefix: &[&str]| {
        path.len() >= prefix.len() && path.iter().zip(prefix).all(|(a, b)| a == b)
    };
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.file_stem().is_some_and(|s| s == "tests") {
            continue;
        }
        if path.is_dir() {
            found.extend(reaching(&path, target, own));
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = fs::read_to_string(&path).expect("source file");
            let named = resolved(&source, &module_of(&path));
            if named
                .iter()
                .any(|p| under(p, target) && !own.iter().any(|o| under(p, o)))
            {
                found.insert(path.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    found
}

#[test]
fn the_parser_reads_nothing_else_of_the_front_end() {
    // `front::Error` is the error of reading sources, parsing among them.
    let own: &[&[&str]] = &[
        &["front", "syntax"],
        &["front", "Error"],
        &["front", "ErrorKind"],
    ];
    let found = reaching(Path::new("src/front/syntax"), &["front"], own);
    assert!(
        found.is_empty(),
        "front::syntax reads the rest of front: {found:?}"
    );
}

#[test]
fn arkade_script_and_tapscript_share_no_emission_code() {
    let script = reaching(
        Path::new("src/back/arkade_script"),
        &["back", "tapscript"],
        &[],
    );
    let leaves = reaching(
        Path::new("src/back/tapscript"),
        &["back", "arkade_script"],
        &[],
    );
    assert!(
        script.is_empty() && leaves.is_empty(),
        "{script:?} {leaves:?}"
    );
}

#[test]
fn paths_resolve_from_the_crate_root() {
    let module = ["front", "syntax", "parser"].map(String::from);
    let found = resolved("use super::super::types::Ty; use self::expr::E;", &module);
    let expected = [
        vec!["front", "types", "Ty"],
        vec!["front", "syntax", "parser", "expr", "E"],
    ];
    assert_eq!(
        found,
        expected.map(|p| p.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    );
    let nested = "mod nested { use super::super::super::types::typeck; }";
    let typeck = ["front", "types", "typeck"].map(String::from).to_vec();
    assert!(resolved(nested, &module).contains(&typeck));
    let script = ["back", "arkade_script"].map(String::from);
    let probe = "use crate::back; fn probe() { let _ = back::tapscript::leaf(); }";
    let leaf = ["back", "tapscript", "leaf"].map(String::from).to_vec();
    assert!(resolved(probe, &script).contains(&leaf));
}

#[test]
fn a_facade_export_is_owned_by_the_module_it_renames() {
    let facade = "pub use front::Program as CheckedProgram;";
    assert_eq!(owner_of("CheckedProgram", facade), "front");
}
