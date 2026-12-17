//! The Arkade VM, linked statically from the emulator's Go engine. Without the `link` feature
//! the crate is empty, so the workspace builds without Go.
#![cfg(feature = "link")]

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr};

use serde::{Deserialize, Serialize};

extern "C" {
    fn arkade_execute(input: *const c_char, length: usize) -> *mut c_char;
    fn arkade_load(input: *const c_char, length: usize) -> *mut c_char;
    fn arkade_run(handle: u64, input: *const c_char, length: usize) -> *mut c_char;
    fn arkade_unload(handle: u64);
    fn arkade_free(pointer: *mut c_char);
}

unsafe fn decode<T: serde::de::DeserializeOwned>(pointer: *mut c_char) -> T {
    let decoded = serde_json::from_slice(CStr::from_ptr(pointer).to_bytes());
    arkade_free(pointer);
    decoded.expect("the engine returns JSON")
}

unsafe fn call<T: serde::de::DeserializeOwned>(
    function: unsafe extern "C" fn(*const c_char, usize) -> *mut c_char,
    input: &[u8],
) -> T {
    decode(function(input.as_ptr().cast(), input.len()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// Index of the failing instruction, each push counting once.
    pub instruction: Option<usize>,
    /// The VM failed an `OP_VERIFY`.
    pub verify: bool,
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
    #[serde(default)]
    verify: bool,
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
            verify: response.verify,
        }),
        None => Ok(response.stack.iter().map(|item| unhex(item)).collect()),
    }
}

/// An Arkade Script instantiated on the VM, ready to run with any witness.
#[derive(Debug)]
pub struct Script(u64);

#[derive(Deserialize)]
#[serde(untagged)]
enum Loaded {
    Script { handle: u64 },
    Refused { error: String },
}

impl Script {
    /// Assembles `asm` with `values` filling its placeholders, each named as its token names
    /// it. Fails when it cannot, for example when a placeholder has no value.
    pub fn load(asm: &[String], values: &BTreeMap<String, Vec<u8>>) -> Result<Script, String> {
        let values: BTreeMap<_, _> = values
            .iter()
            .map(|(name, value)| (name, hex(value)))
            .collect();
        let input = serde_json::to_vec(&serde_json::json!({ "asm": asm, "values": values }))
            .expect("request serializes");
        match unsafe { call(arkade_load, &input) } {
            Loaded::Script { handle } => Ok(Script(handle)),
            Loaded::Refused { error } => Err(error),
        }
    }

    /// Runs the script as the operator runs an input's, with `witness` as its stack, bottom
    /// first. A failure's `instruction` is an index into the `asm` it was loaded from.
    pub fn run(&self, witness: &[Vec<u8>]) -> Result<(), Failure> {
        let witness: Vec<_> = witness.iter().map(|item| hex(item)).collect();
        let input = serde_json::to_vec(&witness).expect("witness serializes");
        let pointer = unsafe { arkade_run(self.0, input.as_ptr().cast(), input.len()) };
        let response: Response = unsafe { decode(pointer) };
        match response.error {
            Some(message) => Err(Failure {
                message,
                instruction: response.instruction,
                verify: response.verify,
            }),
            None => Ok(()),
        }
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        unsafe { arkade_unload(self.0) }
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
        assert!(failure.verify);
    }

    #[test]
    fn a_loaded_script_runs_with_each_witness() {
        let asm = ["<limit>", "OP_LESSTHAN", "OP_VERIFY", "OP_1"].map(String::from);
        let script = Script::load(&asm, &BTreeMap::from([("limit".into(), vec![5])])).unwrap();
        assert_eq!(script.run(&[vec![4]]), Ok(()));
        let failure = script.run(&[vec![6]]).unwrap_err();
        assert_eq!((failure.verify, failure.instruction), (true, Some(2)));
        assert!(!script.run(&[]).unwrap_err().verify);
        assert!(Script::load(&asm, &BTreeMap::new()).is_err());
    }

    #[test]
    fn reads_the_initial_stack() {
        assert_eq!(execute(&[0x93], &[vec![2], vec![3]]), Ok(vec![vec![5]]));
    }
}
