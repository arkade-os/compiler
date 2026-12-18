// Package vm runs Arkade Script on the emulator's engine behind a JSON interface that the C and
// WASM wrappers share.
package vm

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/arkade-os/compiler/engine/go/runner"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/wire/v2"
)

type request struct {
	Script string   `json:"script"`
	Stack  []string `json:"stack"`
}

type response struct {
	Stack []string `json:"stack,omitempty"`
	Error string   `json:"error,omitempty"`
	// Instruction is the index of the failing instruction, each push counting once.
	Instruction *int `json:"instruction,omitempty"`
}

func execute(input []byte) (out response) {
	var req request
	if err := json.Unmarshal(input, &req); err != nil {
		return response{Error: "request: " + err.Error()}
	}
	script, err := hex.DecodeString(req.Script)
	if err != nil {
		return response{Error: "script: " + err.Error()}
	}
	stack := make([][]byte, len(req.Stack))
	for i, item := range req.Stack {
		if stack[i], err = hex.DecodeString(item); err != nil {
			return response{Error: fmt.Sprintf("stack[%d]: %v", i, err)}
		}
	}

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	engine, err := arkade.NewEngine(script, tx, 0, nil, nil, 0, nil)
	if err != nil {
		return response{Error: err.Error()}
	}
	engine.SetStack(stack)
	for instruction, done := 0, false; !done; instruction++ {
		if done, err = engine.Step(); err != nil {
			return response{Error: err.Error(), Instruction: &instruction}
		}
	}
	for _, item := range engine.GetStack() {
		out.Stack = append(out.Stack, hex.EncodeToString(item))
	}
	return out
}

type testRequest struct {
	Artifact runner.Artifact   `json:"artifact"`
	Test     string            `json:"test"`
	Values   map[string]string `json:"values"`
}

func runTest(input []byte) (runner.Outcome, error) {
	var req testRequest
	if err := json.Unmarshal(input, &req); err != nil {
		return runner.Outcome{}, fmt.Errorf("request: %w", err)
	}
	values := make(map[string][]byte, len(req.Values))
	for name, value := range req.Values {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			return runner.Outcome{}, fmt.Errorf("value %s: %w", name, err)
		}
		values[name] = decoded
	}
	for _, test := range req.Artifact.Tests {
		if test.Name == req.Test {
			return runner.Run(req.Artifact, test, values)
		}
	}
	return runner.Outcome{}, fmt.Errorf("%s has no test %s", req.Artifact.Name, req.Test)
}

// RunTest runs one test of a test artifact from a JSON request and returns the JSON outcome, or
// {"error": ...} with no "passed" when the test could not run.
func RunTest(input []byte) []byte {
	return guarded(func() any {
		outcome, err := runTest(input)
		if err != nil {
			return response{Error: err.Error()}
		}
		return outcome
	})
}

func guarded(run func() any) []byte {
	var out any
	func() {
		defer func() {
			if r := recover(); r != nil {
				out = response{Error: fmt.Sprintf("panic: %v", r)}
			}
		}()
		out = run()
	}()
	encoded, _ := json.Marshal(out)
	return encoded
}

// Execute runs a JSON request and returns the JSON response. A panic in the VM becomes an error
// response instead of aborting the host.
func Execute(input []byte) []byte {
	return guarded(func() any { return execute(input) })
}
