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
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type superoptCoin struct {
	Value  int64
	Script string
}

type superoptEnv struct {
	Version  int32
	Locktime uint32
	Current  int
	Inputs   []struct {
		Txid     string
		Vout     uint32
		Sequence uint32
		Coin     superoptCoin
	}
	Outputs []superoptCoin
}

type superoptPrevOuts map[wire.OutPoint]*wire.TxOut

func (f superoptPrevOuts) FetchPrevOutput(outpoint wire.OutPoint) *wire.TxOut {
	return f[outpoint]
}

func (f superoptPrevOuts) FetchPrevOutArkTx(wire.OutPoint) *wire.MsgTx {
	return nil
}

func (f superoptPrevOuts) FetchVtxoPrevOutPkScript(outpoint wire.OutPoint) []byte {
	if out := f[outpoint]; out != nil {
		return out.PkScript
	}
	return nil
}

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
	var header struct{ Envs []superoptEnv }
	if !lines.Scan() {
		t.Fatal("no vectors")
	}
	if err := json.Unmarshal(lines.Bytes(), &header); err != nil {
		t.Fatal(err)
	}
	txs := make([]*wire.MsgTx, len(header.Envs))
	prevOuts := make([]superoptPrevOuts, len(header.Envs))
	for index, env := range header.Envs {
		txs[index] = wire.NewMsgTx(env.Version)
		txs[index].LockTime = env.Locktime
		prevOuts[index] = superoptPrevOuts{}
		for _, input := range env.Inputs {
			var hash chainhash.Hash
			copy(hash[:], unhex([]string{input.Txid})[0])
			outpoint := wire.OutPoint{Hash: hash, Index: input.Vout}
			txs[index].AddTxIn(&wire.TxIn{PreviousOutPoint: outpoint, Sequence: input.Sequence})
			prevOuts[index][outpoint] = &wire.TxOut{
				Value:    input.Coin.Value,
				PkScript: unhex([]string{input.Coin.Script})[0],
			}
		}
		for _, output := range env.Outputs {
			txs[index].AddTxOut(&wire.TxOut{
				Value:    output.Value,
				PkScript: unhex([]string{output.Script})[0],
			})
		}
	}
	count := 0
	for ; lines.Scan(); count++ {
		var vector struct {
			Script []string
			Env    int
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
		engine, err := arkade.NewEngine(
			script, txs[vector.Env], header.Envs[vector.Env].Current, nil, nil, 0, prevOuts[vector.Env],
		)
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
