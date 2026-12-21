// Package runner runs an Arkade Script as the operator runs an input's: in a PSBT that spends a
// virtual output whose leaf commits to the script.
package runner

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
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

// Script is an Arkade Script instantiated and committed to by a leaf, ready to run with any
// witness.
type Script struct {
	script   []byte
	pkScript []byte
	tapLeaf  *psbt.TaprootTapLeafScript
	emulator *btcec.PublicKey
}

// Failure is why a run did not succeed.
type Failure struct {
	Error string `json:"error"`
	// Verify: the VM failed an OP_VERIFY.
	Verify bool `json:"verify,omitempty"`
	// Instruction is the index in the script's `asm` of the instruction the VM failed at.
	Instruction *int `json:"instruction,omitempty"`
}

// Load assembles asm with values filling its placeholders, each named as its token names it.
func Load(asm []string, values map[string][]byte) (*Script, error) {
	operatorKey, emulatorKey := fixedKey(1), fixedKey(2)
	script, err := assemble(asm, values)
	if err != nil {
		return nil, err
	}
	leaf, err := assemble([]string{"<OPERATOR_KEY>", "OP_CHECKSIGVERIFY", "<EMULATOR_KEY>", "OP_CHECKSIG"}, map[string][]byte{
		"OPERATOR_KEY": schnorr.SerializePubKey(operatorKey.PubKey()),
		"EMULATOR_KEY": schnorr.SerializePubKey(
			arkade.ComputeArkadeScriptPublicKey(emulatorKey.PubKey(), arkade.ArkadeScriptHash(script)),
		),
	})
	if err != nil {
		return nil, err
	}
	pkScript, tapLeaf, err := taprootLeaf(leaf)
	if err != nil {
		return nil, err
	}
	return &Script{script, pkScript, tapLeaf, emulatorKey.PubKey()}, nil
}

// Run runs the script as the operator runs an input's, with witness as its stack, bottom first.
func (s *Script) Run(witness [][]byte) *Failure {
	ptx, err := s.spendingPSBT(witness)
	if err == nil {
		err = execute(ptx, s.emulator)
	}
	if err == nil {
		return nil
	}
	failure := &Failure{Error: err.Error()}
	var execErr *arkade.ExecutionError
	if errors.As(err, &execErr) {
		at := instructionIndex(s.script, execErr.Position)
		failure.Instruction = &at
		var scriptErr txscript.Error
		failure.Verify = errors.As(execErr.Err, &scriptErr) && scriptErr.ErrorCode == txscript.ErrVerify
	}
	return failure
}

func instructionIndex(script []byte, position int) int {
	index := 0
	for tokenizer := arkade.MakeScriptTokenizer(0, script); int(tokenizer.ByteIndex()) < position && tokenizer.Next(); {
		index++
	}
	return index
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
			data = bigInt(number)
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

func bigInt(value *big.Int) []byte { // little-endian sign-magnitude
	encoded := slices.Clone(bytes.TrimLeft(new(big.Int).Abs(value).Bytes(), "\x00"))
	slices.Reverse(encoded)
	if len(encoded) > 0 && encoded[len(encoded)-1]&0x80 != 0 {
		encoded = append(encoded, 0)
	}
	if value.Sign() < 0 {
		encoded[len(encoded)-1] |= 0x80
	}
	return encoded
}

func (s *Script) spendingPSBT(witness wire.TxWitness) (*psbt.Packet, error) {
	script, pkScript, tapLeaf := s.script, s.pkScript, s.tapLeaf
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

// fixedKey is a known key, so a test's spend is the same on every run; never sign anything real with it.
func fixedKey(value byte) *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{value}, 32))
	return key
}
