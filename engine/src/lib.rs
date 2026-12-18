//! The Arkade VM, linked statically from the emulator's Go engine. Without the `link` feature
//! the crate is empty, so the workspace builds without Go.
#![cfg(feature = "link")]

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr};

use serde::{Deserialize, Serialize};

extern "C" {
    fn arkade_execute(input: *const c_char, length: usize) -> *mut c_char;
    fn arkade_run_test(input: *const c_char, length: usize) -> *mut c_char;
    fn arkade_free(pointer: *mut c_char);
}

unsafe fn call<T: serde::de::DeserializeOwned>(
    function: unsafe extern "C" fn(*const c_char, usize) -> *mut c_char,
    input: &[u8],
) -> T {
    let pointer = function(input.as_ptr().cast(), input.len());
    let decoded = serde_json::from_slice(CStr::from_ptr(pointer).to_bytes());
    arkade_free(pointer);
    decoded.expect("the engine returns JSON")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// Index of the failing instruction, each push counting once.
    pub instruction: Option<usize>,
}

#[derive(Serialize)]
struct Request {
    script: String,
    stack: Vec<String>,
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    stack: Vec<String>,
    error: Option<String>,
    instruction: Option<usize>,
}

/// Runs `script` on the VM from `stack` (bottom first) in a one-input transaction and returns
/// the final stack.
pub fn execute(script: &[u8], stack: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Failure> {
    let request = Request {
        script: hex(script),
        stack: stack.iter().map(|item| hex(item)).collect(),
    };
    let input = serde_json::to_vec(&request).expect("request serializes");
    let response: Response = unsafe { call(arkade_execute, &input) };
    match response.error {
        Some(message) => Err(Failure {
            message,
            instruction: response.instruction,
        }),
        None => Ok(response.stack.iter().map(|item| unhex(item)).collect()),
    }
}

/// How a test of a test artifact ran.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Outcome {
    pub passed: bool,
    /// The VM's error, if it failed.
    pub error: Option<String>,
    /// Index in the test's `asm` of the instruction the VM failed at.
    pub instruction: Option<usize>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TestResponse {
    Ran(Outcome),
    Refused { error: String },
}

/// Runs the test named `test` of `artifact`, a test artifact as `arkadec --tests` writes it, with
/// `values` filling its placeholders and inputs. Fails when the test cannot run, for example
/// when a value is missing.
pub fn run_test(
    artifact: &serde_json::Value,
    test: &str,
    values: &BTreeMap<String, Vec<u8>>,
) -> Result<Outcome, String> {
    let values: BTreeMap<_, _> = values
        .iter()
        .map(|(name, value)| (name, hex(value)))
        .collect();
    let input = serde_json::to_vec(&serde_json::json!({
        "artifact": artifact,
        "test": test,
        "values": values,
    }))
    .expect("request serializes");
    match unsafe { call(arkade_run_test, &input) } {
        TestResponse::Ran(outcome) => Ok(outcome),
        TestResponse::Refused { error } => Err(error),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("the engine returns hex"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_on_the_vm() {
        // 2 3 OP_ADD
        assert_eq!(execute(&[0x52, 0x53, 0x93], &[]), Ok(vec![vec![5]]));
    }

    #[test]
    fn reports_where_verify_failed() {
        // OP_0 OP_VERIFY
        let failure = execute(&[0x00, 0x69], &[]).unwrap_err();
        assert_eq!(failure.instruction, Some(1), "{}", failure.message);
    }

    #[test]
    fn reads_the_initial_stack() {
        assert_eq!(execute(&[0x93], &[vec![2], vec![3]]), Ok(vec![vec![5]]));
    }
}
