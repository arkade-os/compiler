use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=go");
    if env::var_os("CARGO_FEATURE_LINK").is_none() {
        return;
    }

    let target = env::var("TARGET").unwrap();
    let goos = match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "macos" => "darwin",
        os => os,
    }
    .to_string();
    let goarch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        arch => panic!("no Go architecture for {arch}"),
    };

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut go = Command::new(env::var("GO").unwrap_or_else(|_| "go".into()));
    go.args([
        "build",
        "-buildmode=c-archive",
        "-trimpath",
        "-ldflags=-s -w",
        "-o",
    ])
    .arg(out.join("libarkade.a"))
    .arg("./cabi")
    .current_dir("go")
    .env("CGO_ENABLED", "1")
    .env("GOOS", &goos)
    .env("GOARCH", goarch);
    if let Some(cc) = env::var_os(format!("CC_{}", target.replace('-', "_"))).or(env::var_os("CC"))
    {
        go.env("CC", cc);
    } else if goos == "darwin" {
        let arch = if goarch == "amd64" { "x86_64" } else { "arm64" };
        go.env("CC", format!("clang -arch {arch}"));
    }
    let status = go
        .status()
        .expect("the `link` feature needs the Go toolchain; install Go or set GO");
    assert!(status.success(), "go build of the Arkade engine failed");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=arkade");
    if goos == "darwin" {
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=resolv");
    }
}
