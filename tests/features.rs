//! Feature/language tests exercising compiler behavior via inline snippets.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a failing test should panic"
)]
#[path = "common/mod.rs"]
mod common;

#[path = "features/abstract_contracts.rs"]
mod abstract_contracts;
#[path = "features/asset_id_explicit.rs"]
mod asset_id_explicit;
#[path = "features/asset_introspection.rs"]
mod asset_introspection;
#[path = "features/bare_vtxo.rs"]
mod bare_vtxo;
#[path = "features/beacon.rs"]
mod beacon;
#[path = "features/bytes_literals.rs"]
mod bytes_literals;
#[path = "features/concat_op.rs"]
mod concat_op;
#[path = "features/constant_folding.rs"]
mod constant_folding;
#[path = "features/constants.rs"]
mod constants;
#[path = "features/contract_import_instantiation.rs"]
mod contract_import_instantiation;
#[path = "features/deferred_initialization.rs"]
mod deferred_initialization;
#[path = "features/epoch_limiter.rs"]
mod epoch_limiter;
#[path = "features/general_comparisons.rs"]
mod general_comparisons;
#[path = "features/group_properties.rs"]
mod group_properties;
#[path = "features/io_introspection.rs"]
mod io_introspection;
#[path = "features/multi_result.rs"]
mod multi_result;
#[path = "features/nested_arrays.rs"]
mod nested_arrays;
#[path = "features/new_opcodes.rs"]
mod new_opcodes;
#[path = "features/no_shadowing.rs"]
mod no_shadowing;
#[path = "features/opcode_functions.rs"]
mod opcode_functions;
#[path = "features/packet_primitives.rs"]
mod packet_primitives;
#[path = "features/private_functions.rs"]
mod private_functions;
#[path = "features/static_arrays.rs"]
mod static_arrays;
#[path = "features/static_functions.rs"]
mod static_functions;
#[path = "features/structs.rs"]
mod structs;
#[path = "features/symbolic_stack.rs"]
mod symbolic_stack;
#[path = "features/syntax_ergonomics.rs"]
mod syntax_ergonomics;
#[path = "features/tapscript_abi.rs"]
mod tapscript_abi;
#[path = "features/tapscript_golden.rs"]
mod tapscript_golden;
#[path = "features/tapscript_validation.rs"]
mod tapscript_validation;
#[path = "features/test_runner.rs"]
mod test_runner;
#[path = "features/threshold_multisig.rs"]
mod threshold_multisig;
#[path = "features/tx_introspection.rs"]
mod tx_introspection;
#[path = "features/type_system.rs"]
mod type_system;
#[path = "features/unit_tests.rs"]
mod unit_tests;
#[path = "features/validation_error.rs"]
mod validation_error;

#[path = "features/imports.rs"]
mod imports;

#[path = "features/cost_report.rs"]
mod cost_report;
#[path = "features/struct_arrays.rs"]
mod struct_arrays;

#[path = "features/cli_check.rs"]
mod cli_check;
#[path = "features/lints.rs"]
mod lints;
#[path = "features/located_errors.rs"]
mod located_errors;
#[path = "features/source_map.rs"]
mod source_map;
#[path = "features/staged_api.rs"]
mod staged_api;
#[path = "features/symbols.rs"]
mod symbols;
#[path = "features/vm_limits.rs"]
mod vm_limits;
