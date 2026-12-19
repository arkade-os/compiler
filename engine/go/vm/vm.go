// Package vm runs Arkade Script on the emulator's engine behind a JSON interface that the C and
// WASM wrappers share.
package vm

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/arkade-os/compiler/engine/go/runner"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/txscript/v2"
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
	// Verify: the VM failed an OP_VERIFY.
	Verify bool `json:"verify,omitempty"`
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
			var scriptErr txscript.Error
			verify := errors.As(err, &scriptErr) && scriptErr.ErrorCode == txscript.ErrVerify
			return response{Error: err.Error(), Instruction: &instruction, Verify: verify}
		}
	}
	for _, item := range engine.GetStack() {
		out.Stack = append(out.Stack, hex.EncodeToString(item))
	}
	return out
}

type loadRequest struct {
	ASM    []string          `json:"asm"`
	Values map[string]string `json:"values"`
}

var (
	lock    sync.Mutex
	scripts = map[uint64]*runner.Script{}
	last    uint64
)

func load(input []byte) (uint64, error) {
	var req loadRequest
	if err := json.Unmarshal(input, &req); err != nil {
		return 0, fmt.Errorf("request: %w", err)
	}
	values := make(map[string][]byte, len(req.Values))
	for name, value := range req.Values {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			return 0, fmt.Errorf("value %s: %w", name, err)
		}
		values[name] = decoded
	}
	script, err := runner.Load(req.ASM, values)
	if err != nil {
		return 0, err
	}
	lock.Lock()
	defer lock.Unlock()
	last++
	scripts[last] = script
	return last, nil
}

// Load instantiates a script from a JSON request of its `asm` and placeholder values and
// returns {"handle": ...} for Run, or {"error": ...}.
func Load(input []byte) []byte {
	return guarded(func() any {
		handle, err := load(input)
		if err != nil {
			return response{Error: err.Error()}
		}
		return map[string]uint64{"handle": handle}
	})
}

// Run runs a loaded script with a JSON array of hex stack items, bottom first, as its witness
// and returns {} when it succeeds, or the failure.
func Run(handle uint64, input []byte) []byte {
	return guarded(func() any {
		lock.Lock()
		script := scripts[handle]
		lock.Unlock()
		if script == nil {
			return response{Error: fmt.Sprintf("no script %d", handle)}
		}
		var items []string
		if err := json.Unmarshal(input, &items); err != nil {
			return response{Error: "witness: " + err.Error()}
		}
		witness := make([][]byte, len(items))
		for i, item := range items {
			var err error
			if witness[i], err = hex.DecodeString(item); err != nil {
				return response{Error: fmt.Sprintf("witness[%d]: %v", i, err)}
			}
		}
		if failure := script.Run(witness); failure != nil {
			return failure
		}
		return struct{}{}
	})
}

// Unload forgets a loaded script.
func Unload(handle uint64) {
	lock.Lock()
	defer lock.Unlock()
	delete(scripts, handle)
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
