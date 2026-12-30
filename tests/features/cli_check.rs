use std::fs;
use std::process::Command;

fn check(args: &[&str], files: &[(&str, &str)]) -> (i32, String) {
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    (output.status.code().unwrap(), stdout)
}

const TWO_ERRORS: &str =
    "contract C() {\n  function f(int x) {\n    require(x > y);\n    require(sha256(x) == x);\n  }\n}\n";

#[test]
fn check_reports_every_error_with_its_location_and_fails() {
    let (status, stdout) = check(&["main.ark", "--check"], &[("main.ark", TWO_ERRORS)]);
    assert_eq!(status, 1);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(
        lines[0].starts_with("main.ark:3:17: error[unknown-name]: "),
        "{stdout}"
    );
    assert!(lines[0].contains("binding 'y' is undefined"), "{stdout}");
    assert!(lines[1].starts_with("main.ark:4:20: error"), "{stdout}");

    let (status, stdout) = check(
        &["main.ark", "--check"],
        &[
            (
                "main.ark",
                "import \"lib/l.ark\"; contract C() { function f() { require(true); } }",
            ),
            (
                "lib/l.ark",
                "library L { function g(Missing m) { require(true); } }",
            ),
        ],
    );
    assert_eq!(status, 1);
    assert!(stdout.starts_with("lib/l.ark:1:32: error"), "{stdout}");
}

#[test]
fn check_counts_columns_in_characters_as_compile_errors_do() {
    let source = "contract C() {\n  function f(int x) {\n    /* 😀 */ require(x > y);\n  }\n}\n";
    let (_, stdout) = check(&["main.ark", "--check"], &[("main.ark", source)]);
    assert!(stdout.starts_with("main.ark:3:25: error"), "{stdout}");
    let error = arkade_compiler::compile(source).unwrap_err().to_string();
    assert!(error.contains("line 3, column 25"), "{error}");
}

#[test]
fn check_gives_file_and_import_errors_no_code() {
    let (status, stdout) = check(&["nothere.ark", "--check"], &[]);
    assert_eq!(status, 1);
    assert!(
        stdout.starts_with("nothere.ark: error: cannot read "),
        "{stdout}"
    );
    let main = "import \"gone.ark\"; contract C() { function f() { require(true); } }";
    let (status, stdout) = check(&["main.ark", "--check"], &[("main.ark", main)]);
    assert_eq!(status, 1);
    assert!(stdout.starts_with("main.ark:1:1: error: "), "{stdout}");
}

#[test]
fn check_json_lists_diagnostics_and_only_errors_fail() {
    let (status, stdout) = check(
        &["main.ark", "--check", "--json"],
        &[("main.ark", TWO_ERRORS)],
    );
    assert_eq!(status, 1);
    let diagnostics: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let first = &diagnostics[0];
    assert_eq!(first["severity"], "error");
    assert_eq!(
        first["start"],
        serde_json::json!({ "line": 3, "column": 17 })
    );
    assert_eq!(first["end"], serde_json::json!({ "line": 3, "column": 18 }));
    assert_eq!(first["file"], "main.ark");

    let clean = "contract C(pubkey k) { function f(signature s) { require(checkSig(s, k)); } }";
    let (status, stdout) = check(&["main.ark", "--check", "--json"], &[("main.ark", clean)]);
    assert_eq!((status, stdout.trim()), (0, "[]"));

    let warned = "contract C(int unused) { function f() { require(true); } }";
    let (status, stdout) = check(&["main.ark", "--check", "--json"], &[("main.ark", warned)]);
    let diagnostics: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (status, &diagnostics[0]["severity"]),
        (0, &"warning".into())
    );
}

#[test]
fn debug_writes_the_source_maps_next_to_the_artifact() {
    let dir = tempfile::tempdir().unwrap();
    let clean = "contract C(pubkey k) { function f(signature s) { require(checkSig(s, k)); } }";
    fs::write(dir.path().join("main.ark"), clean).unwrap();
    let run = |args: &[&str]| {
        let status = Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    };
    let read = |path: &str| -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(dir.path().join(path)).unwrap()).unwrap()
    };

    run(&["main.ark"]);
    assert!(!dir.path().join("main.debug.json").exists());

    fs::create_dir(dir.path().join("out")).unwrap();
    run(&["main.ark", "-o", "out/c.json", "--debug"]);
    let debug = read("out/c.debug.json");
    assert_eq!(
        debug["artifactFingerprint"],
        read("out/c.json")["fingerprint"]
    );
    assert!(!debug["functions"]["f"]["sourceMap"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn out_dir_writes_each_instantiated_contract() {
    let dir = tempfile::tempdir().unwrap();
    let grand =
        "contract Grand(pubkey k) { function go(signature s) { require(checkSig(s, k)); } }";
    let child = "import \"grand.ark\";\ncontract Child(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new Grand(k)); require(checkSig(s, k)); } }";
    let main = "import \"../lib/child.ark\";\ncontract Main(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new Child(k)); require(checkSig(s, k)); } }";
    // `GRAND` and `Grand` name one file where case is ignored.
    let upper = "import \"lib/grand.ark\";\ncontract GRAND(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new Grand(k)); require(checkSig(s, k)); } }";
    // Windows opens the `COM1` device for `Com1.json`.
    let device =
        "contract Com1(pubkey k) { function go(signature s) { require(checkSig(s, k)); } }";
    for (path, source) in [
        ("lib/grand.ark", grand),
        ("lib/child.ark", child),
        ("contracts/main.ark", main),
        ("upper.ark", upper),
        ("device.ark", device),
    ] {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    fs::create_dir(dir.path().join("out")).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code().unwrap(), stderr)
    };
    let read = |path: &str| -> serde_json::Value {
        let mut json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join(path)).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("updatedAt");
        json
    };

    assert_eq!(
        run(&["contracts/main.ark", "--out-dir", "out", "--debug"]).0,
        0
    );
    let written = || {
        let mut files: Vec<_> = fs::read_dir(dir.path().join("out"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        files
    };
    assert_eq!(
        written(),
        [
            "Child.debug.json",
            "Child.json",
            "Grand.debug.json",
            "Grand.json",
            "Main.debug.json",
            "Main.json"
        ]
    );
    // The entry is what `-o` writes, and each contract what compiling its file writes, with the
    // files it reaches as its source.
    for (name, file) in [
        ("Main", "contracts/main.ark"),
        ("Child", "lib/child.ark"),
        ("Grand", "lib/grand.ark"),
    ] {
        assert_eq!(run(&[file, "-o", "alone.json"]).0, 0);
        assert_eq!(read(&format!("out/{name}.json")), read("alone.json"));
        let debug = read(&format!("out/{name}.debug.json"));
        assert_eq!(
            debug["artifactFingerprint"],
            read("alone.json")["fingerprint"]
        );
    }
    assert_eq!(read("out/Child.json")["source"]["entry"], "child.ark");
    assert_eq!(
        read("out/Main.json")["contracts"]["Child"],
        read("out/Child.json")["codeHash"]
    );
    assert_eq!(
        read("out/Child.json")["contracts"]["Grand"],
        read("out/Grand.json")["codeHash"]
    );

    let (status, stderr) = run(&["contracts/main.ark", "--out-dir", "missing"]);
    assert_eq!(status, 1);
    assert!(
        stderr.contains("output directory 'missing' is not an existing directory"),
        "{stderr}"
    );
    assert_eq!(
        run(&["contracts/main.ark", "--out-dir", "out", "-o", "main.json"]).0,
        2
    );
    let (status, stderr) = run(&["upper.ark", "--out-dir", "out"]);
    assert_eq!(status, 1);
    assert!(
        stderr.contains("contracts 'GRAND' and 'Grand' differ only in case"),
        "{stderr}"
    );
    let (status, stderr) = run(&["device.ark", "--out-dir", "out"]);
    assert_eq!(status, 1);
    assert!(
        stderr.contains("contract 'Com1' has a name Windows reserves for a device"),
        "{stderr}"
    );
    assert!(!dir.path().join("missing").exists() && !dir.path().join("main.json").exists());
    assert_eq!(written().len(), 6);
    assert_eq!(read("out/Grand.json")["contractName"], "Grand");
}

#[test]
fn out_dir_with_include_paths_writes_each_child_as_its_own_compile_does() {
    let dir = tempfile::tempdir().unwrap();
    // `Child` sits in a subfolder and imports a package through an include path, the `Vault`
    // of package `@a` imports a file next to it, package `@b` declares another `Vault`, and
    // `Twin` reaches a `pkg/x.ark` next to it and, through its helper, one under an include path.
    for (path, source) in [
        (
            "contracts/main.ark",
            r#"import "./sub/child.ark";
import { Vault as AVault } from "@a/vault.ark";
contract Main(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new Child(k)); require(tx.outputs[1].script == new AVault(k)); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/sub/child.ark",
            r#"import "@scope/pkg/x.ark";
contract Child(pubkey k) { function go(signature s) { require(X.value() == 2); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/both.ark",
            r#"import { Vault as AVault } from "@a/vault.ark";
import { Vault as BVault } from "@b/vault.ark";
contract Both(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new AVault(k)); require(tx.outputs[1].script == new BVault(k)); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/own.ark",
            r#"import { Vault as AVault } from "@a/vault.ark";
contract Vault(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new AVault(k)); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/split.ark",
            r#"import "./sub/twin.ark";
contract Split(pubkey k) { function go(signature s) { require(tx.outputs[0].script == new Twin(k)); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/sub/twin.ark",
            r#"import "./pkg/x.ark"; import "./bridge/helper.ark";
contract Twin(pubkey k) { function go(signature s) { require(Near.ONE + Helper.value() == 3); require(checkSig(s, k)); } }"#,
        ),
        (
            "contracts/sub/pkg/x.ark",
            "library Near { const int ONE = 1; }",
        ),
        (
            "contracts/sub/bridge/helper.ark",
            r#"import "pkg/x.ark"; library Helper { function value() int { return Far.TWO; } }"#,
        ),
        ("inc/pkg/x.ark", "library Far { const int TWO = 2; }"),
        (
            "node_modules/@scope/pkg/x.ark",
            r#"import "./y.ark"; library X { function value() int { return Y.VALUE + 1; } }"#,
        ),
        (
            "node_modules/@scope/pkg/y.ark",
            "library Y { const int VALUE = 1; }",
        ),
        (
            "inc/@a/vault.ark",
            r#"import "./terms.ark";
contract Vault(pubkey k) { function go(signature s) { require(tx.outputs[0].value >= Terms.MIN); require(checkSig(s, k)); } }"#,
        ),
        ("inc/@a/terms.ark", "library Terms { const int MIN = 2; }"),
        (
            "node_modules/@b/vault.ark",
            "contract Vault(pubkey k) { function go(signature s) { require(checkSig(s, k)); } }",
        ),
    ] {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    for out in ["out", "both", "split"] {
        fs::create_dir(dir.path().join(out)).unwrap();
    }
    let run = |args: &[&str]| {
        let flags = ["--include-path", "inc", "--include-path", "node_modules"];
        let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(flags.iter().chain(args))
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code().unwrap(), stderr)
    };
    let read = |path: &str| -> arkade_compiler::ContractJson {
        let mut json: arkade_compiler::ContractJson =
            serde_json::from_str(&fs::read_to_string(dir.path().join(path)).unwrap()).unwrap();
        json.updated_at = None;
        json
    };
    let value = |json| serde_json::to_value(json).unwrap();
    let written = |out: &str| {
        let mut files: Vec<_> = fs::read_dir(dir.path().join(out))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        files
    };

    let (status, stderr) = run(&["contracts/main.ark", "--out-dir", "out", "--debug"]);
    assert_eq!(status, 0, "{stderr}");
    assert_eq!(
        written("out"),
        [
            "Child.debug.json",
            "Child.json",
            "Main.debug.json",
            "Main.json",
            "Vault.debug.json",
            "Vault.json"
        ]
    );
    // Each is what compiling its file with the same include paths writes.
    for (name, file) in [
        ("Main", "contracts/main.ark"),
        ("Child", "contracts/sub/child.ark"),
        ("Vault", "inc/@a/vault.ark"),
    ] {
        assert_eq!(run(&[file, "-o", "alone.json"]).0, 0);
        assert_eq!(
            value(read(&format!("out/{name}.json"))),
            value(read("alone.json"))
        );
        let debug: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(format!("out/{name}.debug.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            debug["artifactFingerprint"].as_str(),
            read("alone.json").fingerprint.as_deref()
        );
    }
    // Keyed as its own compile would key them, `Twin`'s two `pkg/x.ark` would share a path, so
    // that compile fails and `Twin` keeps the paths its parent's bundle gives them.
    assert_eq!(run(&["contracts/sub/twin.ark", "-o", "alone.json"]).0, 1);
    assert_eq!(run(&["contracts/split.ark", "--out-dir", "split"]).0, 0);
    let include_paths = [dir.path().join("inc"), dir.path().join("node_modules")];
    let (_, mut returned) = arkade_compiler::analyze_file_with_include_paths(
        dir.path().join("contracts/split.ark"),
        &include_paths,
    )
    .compile_with_contracts(Default::default(), &Default::default())
    .unwrap();
    // A child's bundle keys a package file by its path under the include path and the others
    // below their common folder, and recompiles to the `codeHash` its parent pins.
    let (main, split) = (read("out/Main.json"), read("split/Split.json"));
    let twin = &[
        "pkg/x.ark",
        "sub/bridge/helper.ark",
        "sub/pkg/x.ark",
        "sub/twin.ark",
    ][..];
    for (parent, pin, child, keys) in [
        (
            &main,
            "Child",
            read("out/Child.json"),
            &["@scope/pkg/x.ark", "@scope/pkg/y.ark", "child.ark"][..],
        ),
        (
            &main,
            "AVault",
            read("out/Vault.json"),
            &["terms.ark", "vault.ark"],
        ),
        (&split, "Twin", read("split/Twin.json"), twin),
        (&split, "Twin", returned.remove(0), twin),
    ] {
        let bundle = child.source.as_ref().unwrap();
        assert_eq!(bundle.files.keys().collect::<Vec<_>>(), keys);
        let options = child.compiler.as_ref().unwrap().options.unwrap();
        let mut rebuilt =
            arkade_compiler::compile_sources_with_options(&bundle.entry, &bundle.files, options)
                .unwrap();
        assert_eq!(rebuilt.code_hash.as_ref(), Some(&parent.contracts[pin]));
        rebuilt.updated_at = child.updated_at.clone();
        assert_eq!(value(rebuilt), value(child));
    }

    // Two packages' `Vault`s, or a `Vault` and the one it instantiates, would share a file.
    for file in ["contracts/both.ark", "contracts/own.ark"] {
        let (status, stderr) = run(&[file, "--out-dir", "both"]);
        assert_eq!(status, 1);
        assert!(
            stderr.contains(
                "two different contracts are named 'Vault', so their files in 'both' would collide"
            ),
            "{stderr}"
        );
    }
    assert!(written("both").is_empty());
}

#[test]
fn check_suggests_a_close_name_and_explains_its_code() {
    let typo = "contract C(pubkey owner) {\n  function f(signature sig) {\n    require(chekSig(sig, ownr));\n  }\n}\n";
    let (_, stdout) = check(&["main.ark", "--check"], &[("main.ark", typo)]);
    assert!(stdout.contains("error[unknown-function]: unknown function 'chekSig'; did you mean 'checkSig'?\n  help: replace with 'checkSig'"), "{stdout}");
    assert!(
        stdout.contains("error[unknown-name]: binding 'ownr' is undefined; did you mean 'owner'?"),
        "{stdout}"
    );

    let (_, json) = check(&["main.ark", "--check", "--json"], &[("main.ark", typo)]);
    let diagnostics: serde_json::Value = serde_json::from_str(&json).unwrap();
    let suggestion = &diagnostics[0]["suggestions"][0];
    assert_eq!(suggestion["replacement"], "checkSig");
    assert_eq!(
        suggestion["start"],
        serde_json::json!({ "line": 3, "column": 13 })
    );
    assert_eq!(
        suggestion["end"],
        serde_json::json!({ "line": 3, "column": 20 })
    );

    let (status, explained) = check(&["--explain", "unknown-name"], &[]);
    assert_eq!(status, 0);
    assert!(
        explained.starts_with("unknown-name: error\n\n"),
        "{explained}"
    );
}

#[test]
fn include_paths_resolve_package_imports_and_the_artifact_recompiles() {
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in [
        (
            "contracts/a.ark",
            r#"import "@scope/pkg/lib/x.ark"; contract A(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(X.value() == 2); } }"#,
        ),
        (
            "node_modules/@scope/pkg/lib/x.ark",
            r#"import "./y.ark"; library X { function value() int { return Y.VALUE + 1; } }"#,
        ),
        (
            "node_modules/@scope/pkg/lib/y.ark",
            "library Y { const int VALUE = 1; }",
        ),
    ] {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["--include-path", "node_modules", "contracts/a.ark"]);
    assert!(output.status.success(), "{output:?}");
    let artifact: arkade_compiler::ContractJson =
        serde_json::from_str(&fs::read_to_string(dir.path().join("a.json")).unwrap()).unwrap();
    let source = artifact.source.as_ref().unwrap();
    assert_eq!(
        source.files.keys().collect::<Vec<_>>(),
        ["@scope/pkg/lib/x.ark", "@scope/pkg/lib/y.ark", "a.ark"]
    );
    let rebuilt = arkade_compiler::compile_sources(&source.entry, &source.files).unwrap();
    assert_eq!(rebuilt.code_hash, artifact.code_hash);

    let checked = run(&[
        "contracts/a.ark",
        "--check",
        "--include-path",
        "node_modules",
    ]);
    assert!(checked.status.success(), "{checked:?}");
    let unresolved = run(&["contracts/a.ark", "--check"]);
    assert_eq!(unresolved.status.code(), Some(1));
    let missing = run(&["--include-path", "missing", "contracts/a.ark"]);
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(
        stderr.contains("include path 'missing' is not a directory"),
        "{stderr}"
    );
}

#[test]
fn builtins_prints_the_builtin_docs_without_a_file() {
    let (status, stdout) = check(&["--builtins"], &[]);
    assert_eq!(status, 0);
    let docs: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(docs["functions"]["sha256"]["result"], "bytes32");
    assert_eq!(docs["members"]["this.tunnel"]["result"], "bool");
}

#[test]
fn tests_flag_writes_the_test_artifact_and_with_out_dir_each_instantiated_contract() {
    let dir = tempfile::tempdir().unwrap();
    let grand =
        "contract Grand(pubkey k) { function go(signature s) { require(checkSig(s, k)); } }";
    let tests = "import \"grand.ark\";\ntest contract GrandTest(pubkey k) {\n  test function pins() { require(tx.outputs[0].script == new Grand(k)); }\n}";
    for (path, source) in [("grand.ark", grand), ("grand.t.ark", tests)] {
        fs::write(dir.path().join(path), source).unwrap();
    }
    fs::create_dir(dir.path().join("out")).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code().unwrap(), stderr)
    };
    let read = |path: &str| -> serde_json::Value {
        let mut json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join(path)).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("updatedAt");
        json
    };

    assert_eq!(run(&["grand.t.ark", "--tests"]).0, 0);
    let artifact = read("GrandTest.tests.json");
    assert_eq!(artifact["tests"][0]["name"], "pins");
    assert!(artifact.get("functions").is_none() && artifact.get("codeHash").is_none());
    assert_eq!(run(&["grand.t.ark", "--tests", "-o", "t.json"]).0, 0);
    assert_eq!(read("t.json"), artifact);

    assert_eq!(run(&["grand.t.ark", "--tests", "--out-dir", "out"]).0, 0);
    let mut written: Vec<_> = fs::read_dir(dir.path().join("out"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    written.sort();
    assert_eq!(written, ["Grand.json", "GrandTest.tests.json"]);
    assert_eq!(run(&["grand.ark", "-o", "alone.json"]).0, 0);
    assert_eq!(read("out/Grand.json"), read("alone.json"));
    assert_eq!(
        artifact["contracts"]["Grand"],
        read("alone.json")["codeHash"]
    );

    let (status, stderr) = run(&["grand.t.ark"]);
    assert_eq!(status, 1);
    assert!(
        stderr.contains("compiles only into a test artifact"),
        "{stderr}"
    );
    for conflicting in ["--check", "--debug", "--report"] {
        assert_eq!(run(&["grand.t.ark", "--tests", conflicting]).0, 2);
    }
}

#[cfg(not(feature = "engine"))]
#[test]
fn run_without_the_engine_says_how_to_get_it() {
    let dir = tempfile::tempdir().unwrap();
    let source = "contract C() {\n  function f() { require(true); }\n  test function t() { require(true); }\n}";
    fs::write(dir.path().join("main.ark"), source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_arkadec"))
        .current_dir(dir.path())
        .args(["main.ark", "--tests", "--run"])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--features engine"), "{stderr}");
    assert!(!dir.path().join("C.tests.json").exists());
}
