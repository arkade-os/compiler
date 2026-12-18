// Package runner runs the tests of a test artifact (`arkadec --tests`) as the operator runs an
// input's Arkade Script: in a PSBT that spends a virtual output whose leaf commits to the script.
package runner

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type Artifact struct {
	Name    string   `json:"contractName"`
	Structs []Struct `json:"structs"`
	Tests   []Test   `json:"tests"`
}

type Struct struct {
	Name   string  `json:"name"`
	Fields []Input `json:"fields"`
}

type Input struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Test struct {
	Name   string  `json:"name"`
	Fails  *string `json:"fails"`
	Arkade struct {
		Inputs []Input  `json:"inputs"`
		ASM    []string `json:"asm"`
	} `json:"arkade"`
	Checks []Check `json:"checks"`
}

type Check struct {
	At      int    `json:"at"`
	Message string `json:"message"`
}

type Outcome struct {
	Passed bool `json:"passed"`
	// Error is the VM's error, or why the test could not run.
	Error string `json:"error,omitempty"`
	// Instruction is the index in `asm` of the instruction the VM failed at.
	Instruction *int `json:"instruction,omitempty"`
}

// Run runs test with values filling its placeholders and inputs, each named as the artifact
// names it (`a`, `point.x`, `items.0`), encoded as stack items.
func Run(artifact Artifact, test Test, values map[string][]byte) (Outcome, error) {
	operatorKey, emulatorKey := fixedKey(1), fixedKey(2)
	script, err := assemble(test.Arkade.ASM, values)
	if err != nil {
		return Outcome{}, err
	}
	witness, err := witness(artifact, test, values)
	if err != nil {
		return Outcome{}, err
	}
	leaf, err := assemble([]string{"<OPERATOR_KEY>", "OP_CHECKSIGVERIFY", "<EMULATOR_KEY>", "OP_CHECKSIG"}, map[string][]byte{
		"OPERATOR_KEY": schnorr.SerializePubKey(operatorKey.PubKey()),
		"EMULATOR_KEY": schnorr.SerializePubKey(
			arkade.ComputeArkadeScriptPublicKey(emulatorKey.PubKey(), arkade.ArkadeScriptHash(script)),
		),
	})
	if err != nil {
		return Outcome{}, err
	}
	ptx, err := spendingPSBT(script, leaf, witness)
	if err != nil {
		return Outcome{}, err
	}

	runErr := execute(ptx, emulatorKey.PubKey())
	outcome := Outcome{Passed: passed(test, script, runErr)}
	if runErr != nil {
		outcome.Error = runErr.Error()
		var execErr *arkade.ExecutionError
		if errors.As(runErr, &execErr) {
			at := instructionIndex(script, execErr.Position)
			outcome.Instruction = &at
		}
	}
	return outcome, nil
}

// passed: with no `fails`, the script succeeds; with `fails`, the VM fails with ErrVerify at the
// OP_VERIFY of a check whose message is `fails`.
func passed(test Test, script []byte, err error) bool {
	if test.Fails == nil {
		return err == nil
	}
	var execErr *arkade.ExecutionError
	var scriptErr txscript.Error
	if !errors.As(err, &execErr) || !errors.As(execErr.Err, &scriptErr) || scriptErr.ErrorCode != txscript.ErrVerify {
		return false
	}
	at := instructionIndex(script, execErr.Position)
	return slices.ContainsFunc(test.Checks, func(check Check) bool {
		return check.At == at && check.Message == *test.Fails
	})
}

func instructionIndex(script []byte, position int) int {
	index := 0
	for tokenizer := arkade.MakeScriptTokenizer(0, script); int(tokenizer.ByteIndex()) < position && tokenizer.Next(); {
		index++
	}
	return index
}

// witness lays the test's inputs out in reverse declaration order, each composite input expanded
// so its first scalar ends up closest to the top.
func witness(artifact Artifact, test Test, values map[string][]byte) (wire.TxWitness, error) {
	inputs := test.Arkade.Inputs
	var stack wire.TxWitness
	for i := len(inputs) - 1; i >= 0; i-- {
		names := flatten(inputs[i].Name, inputs[i].Type, artifact.Structs)
		slices.Reverse(names)
		for _, name := range names {
			value, ok := values[name]
			if !ok {
				return nil, fmt.Errorf("no value for input %s", name)
			}
			stack = append(stack, value)
		}
	}
	return stack, nil
}

// flatten follows the native field order of builtin_struct_fields in the compiler.
func flatten(name, typeName string, structs []Struct) []string {
	switch typeName {
	case "AssetId":
		return []string{name + ".txid", name + ".gidx"}
	case "ScriptPubKey":
		return []string{name + ".program", name + ".version"}
	case "Outpoint":
		return []string{name + ".txid", name + ".vout"}
	case "ECPoint":
		return []string{name + ".x", name + ".y"}
	case "G2Point":
		return []string{name + ".xC1", name + ".xC0", name + ".yC1", name + ".yC0"}
	}
	for _, definition := range structs {
		if definition.Name == typeName {
			var names []string
			for _, field := range definition.Fields {
				names = append(names, flatten(name+"."+field.Name, field.Type, structs)...)
			}
			return names
		}
	}
	element, length := arrayParts(typeName)
	if length == 0 {
		return []string{name}
	}
	var names []string
	for index := range length {
		names = append(names, flatten(fmt.Sprintf("%s.%d", name, index), element, structs)...)
	}
	return names
}

func arrayParts(typeName string) (string, int) {
	open, end := strings.IndexByte(typeName, '['), strings.IndexByte(typeName, ']')
	if open < 0 || end < open || !strings.HasSuffix(typeName, "]") {
		return typeName, 0
	}
	length, err := strconv.Atoi(typeName[open+1 : end])
	if err != nil || length <= 0 {
		return typeName, 0
	}
	return typeName[:open] + typeName[end+1:], length
}

func assemble(tokens []string, values map[string][]byte) ([]byte, error) {
	builder := txscript.NewScriptBuilder()
	for index, token := range tokens {
		if opcode, ok := arkade.OpcodeByName[token]; ok {
			builder.AddOp(opcode)
			continue
		}
		var data []byte
		switch {
		case strings.HasPrefix(token, "<") && strings.HasSuffix(token, ">"):
			var ok bool
			if data, ok = values[token[1:len(token)-1]]; !ok {
				return nil, fmt.Errorf("asm token %d: no value for %s", index, token)
			}
		case strings.HasPrefix(token, "0x"):
			var err error
			if data, err = hex.DecodeString(token[2:]); err != nil {
				return nil, fmt.Errorf("asm token %d: %w", index, err)
			}
		default:
			number, ok := new(big.Int).SetString(token, 10)
			if !ok {
				return nil, fmt.Errorf("asm token %d: unsupported token %q", index, token)
			}
			if number.IsInt64() {
				builder.AddInt64(number.Int64())
				continue
			}
			var err error
			if data, err = bigInt(number); err != nil {
				return nil, err
			}
		}
		// AddData would turn a single zero byte into the empty ScriptNum zero.
		if len(data) == 1 && data[0] == 0 {
			builder.AddOps([]byte{txscript.OP_DATA_1, 0})
		} else {
			builder.AddData(data)
		}
	}
	return builder.Script()
}

func bigInt(value *big.Int) ([]byte, error) { // little-endian sign-magnitude
	encoded := slices.Clone(bytes.TrimLeft(new(big.Int).Abs(value).Bytes(), "\x00"))
	slices.Reverse(encoded)
	if len(encoded) > 0 && encoded[len(encoded)-1]&0x80 != 0 {
		encoded = append(encoded, 0)
	}
	if value.Sign() < 0 {
		encoded[len(encoded)-1] |= 0x80
	}
	return encoded, nil
}

func spendingPSBT(script, leaf []byte, witness wire.TxWitness) (*psbt.Packet, error) {
	pkScript, tapLeaf, err := taprootLeaf(leaf)
	if err != nil {
		return nil, err
	}
	prev := wire.NewMsgTx(2)
	prev.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	prev.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: pkScript})

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: prev.TxHash()}})
	tx.AddTxOut(&wire.TxOut{Value: 10_000, PkScript: pkScript})
	packet, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: 0, Script: script, Witness: witness})
	if err != nil {
		return nil, err
	}
	output, err := extension.Extension{packet}.TxOut()
	if err != nil {
		return nil, err
	}
	tx.AddTxOut(output)

	ptx, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		return nil, err
	}
	ptx.Inputs[0].WitnessUtxo = prev.TxOut[0]
	ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeaf}
	if err := txutils.SetArkPsbtField(ptx, 0, arkade.PrevArkTxField, *prev); err != nil {
		return nil, err
	}
	return ptx, nil
}

func taprootLeaf(script []byte) ([]byte, *psbt.TaprootTapLeafScript, error) {
	internalKey := fixedKey(3).PubKey()
	tree := txscript.AssembleTaprootScriptTree(txscript.NewBaseTapLeaf(script))
	block := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	controlBlock, err := block.ToBytes()
	if err != nil {
		return nil, nil, err
	}
	root := tree.RootNode.TapHash()
	pkScript, err := txscript.PayToTaprootScript(txscript.ComputeTaprootOutputKey(internalKey, root[:]))
	if err != nil {
		return nil, nil, err
	}
	return pkScript, &psbt.TaprootTapLeafScript{
		ControlBlock: controlBlock, Script: script, LeafVersion: txscript.BaseLeafVersion,
	}, nil
}

type prevOuts struct {
	txscript.PrevOutputFetcher
	arkTxs map[wire.OutPoint]*wire.MsgTx
}

func (f *prevOuts) FetchPrevOutArkTx(outpoint wire.OutPoint) *wire.MsgTx {
	return f.arkTxs[outpoint]
}

func (f *prevOuts) FetchVtxoPrevOutPkScript(outpoint wire.OutPoint) []byte {
	tx := f.arkTxs[outpoint]
	if tx == nil || int(outpoint.Index) >= len(tx.TxOut) {
		return nil
	}
	return tx.TxOut[outpoint.Index].PkScript
}

func execute(ptx *psbt.Packet, emulatorKey *btcec.PublicKey) error {
	fetcher := &prevOuts{arkTxs: map[wire.OutPoint]*wire.MsgTx{}}
	outs := map[wire.OutPoint]*wire.TxOut{}
	for index, input := range ptx.Inputs {
		outpoint := ptx.UnsignedTx.TxIn[index].PreviousOutPoint
		outs[outpoint] = input.WitnessUtxo
		fields, err := txutils.GetArkPsbtFields(ptx, index, arkade.PrevArkTxField)
		if err != nil || len(fields) != 1 {
			return fmt.Errorf("input %d: previous Ark transaction: %v", index, err)
		}
		fetcher.arkTxs[outpoint] = &fields[0]
	}
	fetcher.PrevOutputFetcher = txscript.NewMultiPrevOutFetcher(outs)

	packet, err := arkade.FindEmulatorPacket(ptx.UnsignedTx)
	if err != nil {
		return err
	}
	for _, entry := range packet {
		script, err := arkade.ReadArkadeScript(ptx, emulatorKey, entry)
		if err != nil {
			return err
		}
		if err := script.Execute(ptx.UnsignedTx, fetcher, int(entry.Vin)); err != nil {
			return err
		}
	}
	return nil
}

func fixedKey(value byte) *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{value}, 32))
	return key
}
