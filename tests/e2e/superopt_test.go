package e2e

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/wire/v2"
)

// TestSuperoptInterpreterMatchesVM replays the scripts `superopt vectors` printed and requires
// the VM to fail or leave the same stack as the superoptimizer's interpreter did.
func TestSuperoptInterpreterMatchesVM(t *testing.T) {
	path := os.Getenv("SUPEROPT_VECTORS")
	if path == "" {
		t.Skip("SUPEROPT_VECTORS is not set")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	unhex := func(items []string) [][]byte {
		decoded := make([][]byte, len(items))
		for index, item := range items {
			if decoded[index], err = hex.DecodeString(item); err != nil {
				t.Fatal(err)
			}
		}
		return decoded
	}

	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	count := 0
	for ; lines.Scan(); count++ {
		var vector struct {
			Script []string
			Stack  []string
			Result *[]string
		}
		if err := json.Unmarshal(lines.Bytes(), &vector); err != nil {
			t.Fatal(err)
		}
		script := make([]byte, len(vector.Script))
		for index, name := range vector.Script {
			opcode, ok := arkade.OpcodeByName[name]
			if !ok {
				t.Fatalf("the VM has no opcode %s", name)
			}
			script[index] = opcode
		}
		engine, err := arkade.NewEngine(script, tx, 0, nil, nil, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		engine.SetStack(unhex(vector.Stack))
		var failure error
		for done := false; !done && failure == nil; {
			done, failure = engine.Step()
		}

		name := strings.Join(vector.Script, " ") + " on " + strings.Join(vector.Stack, " ")
		if vector.Result == nil {
			if failure == nil {
				t.Errorf("%s: the VM succeeded, the interpreter failed", name)
			}
			continue
		}
		if failure != nil {
			t.Errorf("%s: the VM failed, the interpreter succeeded: %v", name, failure)
			continue
		}
		want, got := unhex(*vector.Result), engine.GetStack()
		equal := len(want) == len(got)
		for index := 0; equal && index < len(want); index++ {
			equal = bytes.Equal(want[index], got[index])
		}
		if !equal {
			t.Errorf("%s: the VM left %x, the interpreter %x", name, got, want)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no vectors")
	}
}
