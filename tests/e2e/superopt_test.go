package e2e

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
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
		// The script of the extension output of the Arkade transaction that made the coin:
		// nil when the operator does not have the transaction, empty when it has no extension.
		Extension *string
	}
	Outputs []superoptCoin
}

type superoptPrevOuts struct {
	outs map[wire.OutPoint]*wire.TxOut
	txs  map[wire.OutPoint]*wire.MsgTx
}

func (f superoptPrevOuts) FetchPrevOutput(outpoint wire.OutPoint) *wire.TxOut {
	return f.outs[outpoint]
}

func (f superoptPrevOuts) FetchPrevOutArkTx(outpoint wire.OutPoint) *wire.MsgTx {
	return f.txs[outpoint]
}

func (f superoptPrevOuts) FetchVtxoPrevOutPkScript(outpoint wire.OutPoint) []byte {
	if out := f.outs[outpoint]; out != nil {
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
	assets := make([]asset.Packet, len(header.Envs))
	for index, env := range header.Envs {
		txs[index] = wire.NewMsgTx(env.Version)
		txs[index].LockTime = env.Locktime
		prevOuts[index] = superoptPrevOuts{
			outs: map[wire.OutPoint]*wire.TxOut{}, txs: map[wire.OutPoint]*wire.MsgTx{},
		}
		for _, input := range env.Inputs {
			var hash chainhash.Hash
			copy(hash[:], unhex([]string{input.Txid})[0])
			outpoint := wire.OutPoint{Hash: hash, Index: input.Vout}
			txs[index].AddTxIn(&wire.TxIn{PreviousOutPoint: outpoint, Sequence: input.Sequence})
			prevOuts[index].outs[outpoint] = &wire.TxOut{
				Value:    input.Coin.Value,
				PkScript: unhex([]string{input.Coin.Script})[0],
			}
			if input.Extension != nil {
				prevTx := wire.NewMsgTx(env.Version)
				if *input.Extension != "" {
					prevTx.AddTxOut(&wire.TxOut{PkScript: unhex([]string{*input.Extension})[0]})
				}
				prevOuts[index].txs[outpoint] = prevTx
			}
		}
		for _, output := range env.Outputs {
			txs[index].AddTxOut(&wire.TxOut{
				Value:    output.Value,
				PkScript: unhex([]string{output.Script})[0],
			})
		}
		// The interpreter serialized the asset groups into the extension output, so parsing
		// them back here also checks that serialization.
		ext, err := extension.NewExtensionFromTx(txs[index])
		if err == nil {
			assets[index] = ext.GetAssetPacket()
		} else if !errors.Is(err, extension.ErrExtensionNotFound) {
			t.Fatalf("transaction %d: %v", index, err)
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
		var script []byte
		for _, name := range vector.Script {
			if data, pushed := strings.CutPrefix(name, "0x"); pushed {
				// txscript.ScriptBuilder would turn a push of the byte 0x00 into OP_0.
				item := unhex([]string{data})[0]
				switch size := len(item); {
				case size <= 75:
					script = append(script, byte(size))
				case size <= 255:
					script = append(script, txscript.OP_PUSHDATA1, byte(size))
				default:
					script = append(script, txscript.OP_PUSHDATA2, byte(size), byte(size>>8))
				}
				script = append(script, item...)
				continue
			}
			opcode, ok := arkade.OpcodeByName[name]
			if !ok {
				t.Fatalf("the VM has no opcode %s", name)
			}
			script = append(script, opcode)
		}
		engine, err := arkade.NewEngine(
			script, txs[vector.Env], header.Envs[vector.Env].Current, nil, nil, 0, prevOuts[vector.Env],
		)
		if err != nil {
			t.Fatal(err)
		}
		if assets[vector.Env] != nil {
			engine.SetAssetPacket(assets[vector.Env])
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
