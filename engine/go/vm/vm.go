// Package vm runs Arkade Script on the emulator's engine behind the JSON interface of the C ABI.
package vm

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/arkade-os/compiler/engine/go/runner"
)

type response struct {
	Error string `json:"error,omitempty"`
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
