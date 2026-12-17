package e2e

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type artifact struct {
	Name              string             `json:"contractName"`
	Structs           []structDefinition `json:"structs"`
	ConstructorInputs []abiInput         `json:"constructorInputs"`
	Functions         []functionGroup    `json:"functions"`
	Warnings          []string           `json:"warnings"`
}

type structDefinition struct {
	Name   string     `json:"name"`
	Fields []abiInput `json:"fields"`
}

type abiInput struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type functionGroup struct {
	Name   string         `json:"name"`
	Arkade *assembly      `json:"arkade"`
	Leaves []leafArtifact `json:"leaves"`
}

type assembly struct {
	Inputs []abiInput `json:"inputs"`
	ASM    []string   `json:"asm"`
}

type leafArtifact struct {
	Name string   `json:"name"`
	ASM  []string `json:"asm"`
}

type instantiatedGroup struct {
	arkadeScript  []byte
	pkScript      []byte
	tapLeafScript *psbt.TaprootTapLeafScript
}

type testPrevOutFetcher struct {
	txscript.PrevOutputFetcher
	arkTxs map[wire.OutPoint]*wire.MsgTx
}

func (f *testPrevOutFetcher) FetchPrevOutArkTx(outpoint wire.OutPoint) *wire.MsgTx {
	return f.arkTxs[outpoint]
}

func (f *testPrevOutFetcher) FetchVtxoPrevOutPkScript(outpoint wire.OutPoint) []byte {
	tx := f.arkTxs[outpoint]
	if tx == nil || int(outpoint.Index) >= len(tx.TxOut) {
		return nil
	}
	return tx.TxOut[outpoint.Index].PkScript
}

// compile writes the artifact for source to output, compiled with flags, and returns the
// compiler's messages.
func compile(t *testing.T, source, output string, flags ...string) ([]byte, error) {
	t.Helper()

	compiler := os.Getenv("ARKADEC")
	if compiler == "" {
		compiler = filepath.Join("..", "..", "target", "debug", "arkadec")
		if _, err := os.Stat(compiler); err != nil {
			t.Fatalf("compiler unavailable; run scripts/e2e.sh or set ARKADEC: %v", err)
		}
	}
	args := append([]string{source, "-o", output}, flags...)
	if os.Getenv("ARKADEC_NO_OPTIMIZE") != "" {
		args = append(args, "--no-optimize")
	}
	return exec.Command(compiler, args...).CombinedOutput()
}

func compileArtifact(t *testing.T, source string) artifact {
	t.Helper()

	output := filepath.Join(t.TempDir(), "artifact.json")
	if combined, err := compile(t, source, output); err != nil {
		t.Fatalf("compile %s: %v\n%s", source, err, combined)
	}

	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}

	var contract artifact
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode artifact: %v", err)
	}
	if len(contract.Warnings) > 0 {
		t.Logf("compile %s returned warnings: %v", source, contract.Warnings)
	}
	return contract
}

func instantiateGroup(
	t *testing.T,
	contract artifact,
	name string,
	values map[string][]byte,
	serverKey, emulatorKey *btcec.PublicKey,
) instantiatedGroup {
	t.Helper()

	group := arkadeScriptGroup(t, contract, name)

	var leaf *leafArtifact
	for i := range group.Leaves {
		if group.Leaves[i].Name == name {
			leaf = &group.Leaves[i]
			break
		}
	}
	if leaf == nil {
		t.Fatalf("%s.%s leaf not found", contract.Name, name)
	}

	arkadeScript := assemble(t, group.Arkade.ASM, values)
	leafValues := make(map[string][]byte, len(values)+2)
	for key, value := range values {
		leafValues[key] = value
	}
	leafValues["OPERATOR_KEY"] = schnorr.SerializePubKey(serverKey)
	leafValues["EMULATOR_KEY:"+name] = schnorr.SerializePubKey(
		arkade.ComputeArkadeScriptPublicKey(emulatorKey, arkade.ArkadeScriptHash(arkadeScript)),
	)
	leafScript := assemble(t, legacyOperatorLeaf(leaf.ASM), leafValues)
	// Today's arkd accepts the expanded leaf.
	vtxoScript := &script.TapscriptsVtxoScript{}
	if err := vtxoScript.Decode([]string{hex.EncodeToString(leafScript)}); err != nil {
		t.Fatalf("decode %s.%s leaf: %v", contract.Name, name, err)
	}
	if err := vtxoScript.Validate(serverKey, arklib.RelativeLocktime{}, true); err != nil {
		t.Fatalf("arkd rejects %s.%s leaf: %v", contract.Name, name, err)
	}
	pkScript, tapLeafScript := taprootLeaf(t, leafScript)

	return instantiatedGroup{
		arkadeScript:  arkadeScript,
		pkScript:      pkScript,
		tapLeafScript: tapLeafScript,
	}
}

// legacyOperatorLeaf expands each <OPERATOR_KEY:f> into <OPERATOR_KEY> OP_CHECKSIGVERIFY
// <EMULATOR_KEY:f>: the untweaked server key and the emulator key tweaked by f's Arkade Script.
// ponytail: emulates today's separate arkd and emulator stack, whose arkd requires the untweaked
// server key in every non-CSV leaf; delete it once they merge into one operator.
func legacyOperatorLeaf(tokens []string) []string {
	expanded := make([]string, 0, len(tokens)+2)
	for _, token := range tokens {
		if function, ok := strings.CutPrefix(token, "<OPERATOR_KEY:"); ok {
			expanded = append(expanded, "<OPERATOR_KEY>", "OP_CHECKSIGVERIFY", "<EMULATOR_KEY:"+function)
			continue
		}
		expanded = append(expanded, token)
	}
	return expanded
}

// instantiateLeaf builds a spend group that is only an L1 leaf, with no
// Arkade Script to tweak the operator key against — the shape unilateral exits use.
func instantiateLeaf(
	t *testing.T,
	contract artifact,
	name string,
	values map[string][]byte,
	serverKey *btcec.PublicKey,
) instantiatedGroup {
	t.Helper()

	var leaf *leafArtifact
	for i := range contract.Functions {
		if contract.Functions[i].Name != name {
			continue
		}
		if contract.Functions[i].Arkade != nil {
			t.Fatalf("%s.%s has an Arkade Script; use instantiateGroup", contract.Name, name)
		}
		for j := range contract.Functions[i].Leaves {
			if contract.Functions[i].Leaves[j].Name == name {
				leaf = &contract.Functions[i].Leaves[j]
				break
			}
		}
		break
	}
	if leaf == nil {
		t.Fatalf("%s.%s standalone leaf not found", contract.Name, name)
	}

	leafValues := make(map[string][]byte, len(values)+1)
	for key, value := range values {
		leafValues[key] = value
	}
	leafValues["OPERATOR_KEY"] = schnorr.SerializePubKey(serverKey)
	pkScript, tapLeafScript := taprootLeaf(t, assemble(t, leaf.ASM, leafValues))

	return instantiatedGroup{pkScript: pkScript, tapLeafScript: tapLeafScript}
}

func arkadeScriptGroup(t *testing.T, contract artifact, name string) *functionGroup {
	t.Helper()

	for i := range contract.Functions {
		if contract.Functions[i].Name == name && contract.Functions[i].Arkade != nil {
			return &contract.Functions[i]
		}
	}
	t.Fatalf("%s.%s Arkade Script not found", contract.Name, name)
	return nil
}

// arrayTypeParts splits an ABI array type into its element type and length: the
// first size is the outermost, so "int[2][3]" is 2 elements of "int[3]". Length 0
// means the type is not an array.
func arrayTypeParts(typeStr string) (string, int) {
	open := strings.IndexByte(typeStr, '[')
	end := strings.IndexByte(typeStr, ']')
	if open < 0 || end < open || !strings.HasSuffix(typeStr, "]") {
		return typeStr, 0
	}
	length, err := strconv.Atoi(typeStr[open+1 : end])
	if err != nil || length <= 0 {
		return typeStr, 0
	}
	return typeStr[:open] + typeStr[end+1:], length
}

func flattenInput(name, typeName string, structs []structDefinition) []string {
	// Native field order follows src/models/mod.rs::builtin_struct_fields.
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
		if definition.Name != typeName {
			continue
		}
		var names []string
		for _, field := range definition.Fields {
			names = append(names, flattenInput(name+"."+field.Name, field.Type, structs)...)
		}
		return names
	}

	element, length := arrayTypeParts(typeName)
	if length == 0 {
		return []string{name}
	}
	names := make([]string, 0, length)
	for index := range length {
		names = append(names, flattenInput(fmt.Sprintf("%s.%d", name, index), element, structs)...)
	}
	return names
}

// expandInput maps one ABI entry to the physical stack items it contributes,
// deepest first, so the first logical scalar leaf ends up closest to the top.
func expandInput(input abiInput, structs []structDefinition) []string {
	names := flattenInput(input.Name, input.Type, structs)
	slices.Reverse(names)
	return names
}

// arkadeScriptWitness builds the Arkade Script witness from the ABI alone: inputs in
// reverse declaration order, with composite entries expanded per expandInput.
// This is the client-side convention the artifact documents.
func arkadeScriptWitness(
	t *testing.T,
	contract artifact,
	group *functionGroup,
	values map[string][]byte,
) wire.TxWitness {
	t.Helper()

	inputs := group.Arkade.Inputs
	witness := make(wire.TxWitness, 0, len(inputs))
	for i := len(inputs) - 1; i >= 0; i-- {
		for _, name := range expandInput(inputs[i], contract.Structs) {
			value, ok := values[name]
			if !ok {
				t.Fatalf("missing witness value for Arkade Script input %q", name)
			}
			witness = append(witness, value)
		}
	}
	return witness
}

func assemble(t *testing.T, tokens []string, values map[string][]byte) []byte {
	t.Helper()

	builder := txscript.NewScriptBuilder()
	for index, token := range tokens {
		if opcode, ok := arkade.OpcodeByName[token]; ok {
			builder.AddOp(opcode)
			continue
		}
		var data []byte
		if strings.HasPrefix(token, "<") && strings.HasSuffix(token, ">") {
			name := token[1 : len(token)-1]
			var ok bool
			data, ok = values[name]
			if !ok {
				t.Fatalf("ASM token %d: unresolved placeholder %s", index, token)
			}
		} else if strings.HasPrefix(token, "0x") {
			var err error
			data, err = hex.DecodeString(token[2:])
			if err != nil {
				t.Fatalf("ASM token %d: invalid byte literal %q: %v", index, token, err)
			}
		} else {
			number, ok := new(big.Int).SetString(token, 10)
			if !ok {
				t.Fatalf("ASM token %d: unsupported token %q", index, token)
			}
			if number.IsInt64() {
				builder.AddInt64(number.Int64())
				continue
			}
			data = scriptBigInt(t, number)
		}
		// AddData normalizes a single zero byte to empty ScriptNum zero.
		if len(data) == 1 && data[0] == 0 {
			builder.AddOps([]byte{txscript.OP_DATA_1, 0})
		} else {
			builder.AddData(data)
		}
	}

	script, err := builder.Script()
	if err != nil {
		t.Fatalf("assemble %v: %v", tokens, err)
	}
	return script
}

func taprootLeaf(t *testing.T, script []byte) ([]byte, *psbt.TaprootTapLeafScript) {
	t.Helper()

	internalKey := fixedPublicKey(3)
	leaf := txscript.NewBaseTapLeaf(script)
	tree := txscript.AssembleTaprootScriptTree(leaf)
	controlBlock := tree.LeafMerkleProofs[0].ToControlBlock(internalKey)
	controlBlockBytes, err := controlBlock.ToBytes()
	if err != nil {
		t.Fatalf("control block: %v", err)
	}
	rootHash := tree.RootNode.TapHash()
	outputKey := txscript.ComputeTaprootOutputKey(internalKey, rootHash[:])
	pkScript, err := txscript.PayToTaprootScript(outputKey)
	if err != nil {
		t.Fatalf("taproot output: %v", err)
	}

	return pkScript, &psbt.TaprootTapLeafScript{
		ControlBlock: controlBlockBytes,
		Script:       script,
		LeafVersion:  txscript.BaseLeafVersion,
	}
}

func p2trScript(t *testing.T, script []byte) []byte {
	t.Helper()
	pkScript, _ := taprootLeaf(t, script)
	return pkScript
}

func fundingTx(pkScript []byte, amount int64) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx.AddTxOut(&wire.TxOut{Value: amount, PkScript: pkScript})
	return tx
}

func spendingPSBT(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	amount int64,
	outputScript []byte,
	packets ...extension.Packet,
) *psbt.Packet {
	t.Helper()

	return spendingPSBTWithWitness(
		t, prevTx, group, amount, outputScript, nil, packets...,
	)
}

func spendingPSBTWithWitness(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	amount int64,
	outputScript []byte,
	witness wire.TxWitness,
	packets ...extension.Packet,
) *psbt.Packet {
	t.Helper()

	return spendingPSBTOutputs(
		t, prevTx, group, 0,
		[]*wire.TxOut{{Value: amount, PkScript: outputScript}},
		witness, packets...,
	)
}

// spendingPSBTOutputs is the general form: an explicit output list and
// locktime, for Arkade Scripts that pin several payouts or read tx.locktime.
func spendingPSBTOutputs(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	lockTime uint32,
	outputs []*wire.TxOut,
	witness wire.TxWitness,
	packets ...extension.Packet,
) *psbt.Packet {
	t.Helper()

	return spendingPSBTAt(t, prevTx, group, 0, lockTime, outputs, witness, packets...)
}

// spendingPSBTAt spends the contract at input vin, after inputs that spend other outputs.
func spendingPSBTAt(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	vin int,
	lockTime uint32,
	outputs []*wire.TxOut,
	witness wire.TxWitness,
	packets ...extension.Packet,
) *psbt.Packet {
	t.Helper()

	prevTxs := make([]*wire.MsgTx, vin, vin+1)
	for i := range prevTxs {
		prevTxs[i] = fundingTx(p2trScript(t, []byte{0x51}), int64(1000+i))
	}
	prevTxs = append(prevTxs, prevTx)
	tx := wire.NewMsgTx(2)
	tx.LockTime = lockTime
	for _, prev := range prevTxs {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: prev.TxHash(), Index: 0}})
	}
	for _, output := range outputs {
		tx.AddTxOut(output)
	}

	emulatorPacket, err := arkade.NewPacket(arkade.EmulatorEntry{
		Vin:     uint16(vin),
		Script:  group.arkadeScript,
		Witness: witness,
	})
	if err != nil {
		t.Fatalf("emulator packet: %v", err)
	}
	packets = append(packets, emulatorPacket)
	ext := extension.Extension(packets)
	extensionOutput, err := ext.TxOut()
	if err != nil {
		t.Fatalf("extension output: %v", err)
	}
	tx.AddTxOut(extensionOutput)

	ptx, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		t.Fatalf("PSBT: %v", err)
	}
	for i, prev := range prevTxs {
		ptx.Inputs[i].WitnessUtxo = prev.TxOut[0]
		if err := txutils.SetArkPsbtField(ptx, i, arkade.PrevArkTxField, *prev); err != nil {
			t.Fatalf("previous Ark transaction: %v", err)
		}
	}
	ptx.Inputs[vin].TaprootLeafScript = []*psbt.TaprootTapLeafScript{group.tapLeafScript}
	return ptx
}

// withExtraInput appends a second prevout so the Arkade Script sees tx.numInputs == 2.
func withExtraInput(t *testing.T, ptx *psbt.Packet, extra *wire.MsgTx) *psbt.Packet {
	t.Helper()

	outpoint := wire.OutPoint{Hash: extra.TxHash(), Index: 0}
	ptx.UnsignedTx.AddTxIn(&wire.TxIn{PreviousOutPoint: outpoint})
	ptx.Inputs = append(ptx.Inputs, psbt.PInput{WitnessUtxo: extra.TxOut[0]})
	if err := txutils.SetArkPsbtField(ptx, len(ptx.Inputs)-1, arkade.PrevArkTxField, *extra); err != nil {
		t.Fatalf("previous Ark transaction: %v", err)
	}
	return ptx
}

func requireVMResult(
	t *testing.T,
	ptx *psbt.Packet,
	emulatorKey *btcec.PublicKey,
	wantErr string,
	options ...arkade.ExecuteOption,
) {
	t.Helper()

	script, err := executeArkadeScripts(ptx, emulatorKey, options...)
	if wantErr == "" {
		if err != nil {
			t.Fatalf("VM rejected compiled script: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("VM accepted invalid transaction")
	}
	if strings.Contains(err.Error(), wantErr) || comparisonFailed(script, err, wantErr) {
		return
	}
	// An unoptimized build checks a comparison with an unfused OP_VERIFY, often after moving its
	// result with OP_ROLL, so the failure does not name the comparison.
	var execErr *arkade.ExecutionError
	unfused := os.Getenv("ARKADEC_NO_OPTIMIZE") != "" &&
		(strings.HasSuffix(wantErr, "VERIFY failed") || wantErr == "false stack entry") &&
		errors.As(err, &execErr) && execErr.Opcode == "OP_VERIFY"
	if !unfused {
		t.Fatalf("VM error %q does not contain %q", err, wantErr)
	}
}

// comparisonFailed reports whether err is the false result of the comparison wantErr names: OP_X
// as "OP_XVERIFY failed" when OP_X has a fused form, else as "OP_X OP_VERIFY failed". Whether
// the script verifies OP_X or leaves it as the final stack entry is the scheduler's choice.
func comparisonFailed(script []byte, err error, wantErr string) bool {
	var execErr *arkade.ExecutionError
	if !errors.As(err, &execErr) {
		return false
	}
	name, unfused := strings.CutSuffix(wantErr, " OP_VERIFY failed")
	if !unfused {
		name, _ = strings.CutSuffix(wantErr, "VERIFY failed")
	}
	comparison, ok := arkade.OpcodeByName[name]
	if !ok {
		return false
	}
	// The comparison is the last opcode before the failing OP_VERIFY, or the script's last, past
	// any OP_NIP, which keeps the top entry.
	ran := script
	if !strings.Contains(err.Error(), "false stack entry") {
		if !unfused || execErr.Opcode != "OP_VERIFY" {
			return false
		}
		ran = script[:execErr.Position]
	}
	var last byte
	for tokenizer := arkade.MakeScriptTokenizer(0, ran); tokenizer.Next(); {
		if tokenizer.Opcode() != arkade.OP_NIP {
			last = tokenizer.Opcode()
		}
	}
	return last == comparison
}

func TestComparisonFailedNamesOnlyThatComparison(t *testing.T) {
	for _, tc := range []struct {
		asm     string
		verify  int // offset of the failing OP_VERIFY, or -1 when the final stack entry is false
		wantErr string
		want    bool
	}{
		{"OP_2 OP_3 OP_NUMEQUAL OP_NIP", -1, "OP_NUMEQUALVERIFY failed", true},
		{"OP_2 OP_3 OP_NUMEQUAL OP_NIP", -1, "OP_EQUALVERIFY failed", false},
		{"OP_2 OP_3 OP_GREATERTHAN", -1, "OP_GREATERTHAN OP_VERIFY failed", true},
		{"OP_2 OP_3 OP_GREATERTHAN", -1, "OP_VERIFY failed", false},
		{"OP_2 OP_3 OP_GREATERTHAN OP_VERIFY OP_1", 3, "OP_GREATERTHAN OP_VERIFY failed", true},
		{"OP_2 OP_3 OP_EQUAL OP_VERIFY OP_1", 3, "OP_EQUALVERIFY failed", false},
		{"OP_0 OP_IF OP_1 OP_ELSE OP_2 OP_3 OP_EQUAL OP_ENDIF", -1, "OP_EQUALVERIFY failed", false},
	} {
		var err error = &arkade.ExecutionError{Err: errors.New("false stack entry at end of script execution")}
		if tc.verify >= 0 {
			err = &arkade.ExecutionError{Opcode: "OP_VERIFY", Position: tc.verify, Err: errors.New("OP_VERIFY failed")}
		}
		if got := comparisonFailed(assemble(t, strings.Fields(tc.asm), nil), err, tc.wantErr); got != tc.want {
			t.Errorf("%s failing, as %q: got %t, want %t", tc.asm, tc.wantErr, got, tc.want)
		}
	}
}

func requireTapscriptResult(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	lockTime uint32,
	sequence uint32,
	keys []*btcec.PrivateKey,
	arguments wire.TxWitness,
	wantErr string,
) {
	t.Helper()

	err := executeTapscript(prevTx, group, lockTime, sequence, keys, arguments)
	if wantErr == "" {
		if err != nil {
			t.Fatalf("tapscript rejected compiled leaf: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("tapscript accepted invalid witness")
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("tapscript error %q does not contain %q", err, wantErr)
	}
}

func executeTapscript(
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	lockTime uint32,
	sequence uint32,
	keys []*btcec.PrivateKey,
	arguments wire.TxWitness,
) error {
	prevOut := prevTx.TxOut[0]
	tx := wire.NewMsgTx(2)
	tx.LockTime = lockTime
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: prevTx.TxHash(), Index: 0},
		Sequence:         sequence,
	})
	tx.AddTxOut(&wire.TxOut{Value: prevOut.Value, PkScript: group.pkScript})

	prevOutFetcher := txscript.NewCannedPrevOutputFetcher(prevOut.PkScript, prevOut.Value)
	sigHashes := txscript.NewTxSigHashes(tx, prevOutFetcher)
	tapLeaf := txscript.NewTapLeaf(
		group.tapLeafScript.LeafVersion,
		group.tapLeafScript.Script,
	)

	witness := make(wire.TxWitness, 0, len(keys)+len(arguments)+2)
	for index := len(keys) - 1; index >= 0; index-- {
		signature, err := txscript.RawTxInTapscriptSignature(
			tx,
			sigHashes,
			0,
			prevOut.Value,
			prevOut.PkScript,
			tapLeaf,
			txscript.SigHashDefault,
			keys[index],
		)
		if err != nil {
			return fmt.Errorf("sign tapscript: %w", err)
		}
		witness = append(witness, signature)
	}
	witness = append(witness, arguments...)
	witness = append(
		witness,
		group.tapLeafScript.Script,
		group.tapLeafScript.ControlBlock,
	)
	tx.TxIn[0].Witness = witness

	engine, err := txscript.NewEngine(
		prevOut.PkScript,
		tx,
		0,
		txscript.StandardVerifyFlags,
		nil,
		sigHashes,
		prevOut.Value,
		prevOutFetcher,
	)
	if err != nil {
		return fmt.Errorf("create tapscript engine: %w", err)
	}
	if err := engine.Execute(); err != nil {
		return fmt.Errorf("execute tapscript: %w", err)
	}
	return nil
}

// executeArkadeScripts runs each Arkade Script in ptx and returns the first failure, with the
// script that failed.
func executeArkadeScripts(
	ptx *psbt.Packet, emulatorKey *btcec.PublicKey, options ...arkade.ExecuteOption,
) ([]byte, error) {
	fetcher, err := arkPrevOutFetcher(ptx)
	if err != nil {
		return nil, err
	}
	packet, err := arkade.FindEmulatorPacket(ptx.UnsignedTx)
	if err != nil {
		return nil, fmt.Errorf("find emulator packet: %w", err)
	}
	if len(packet) == 0 {
		return nil, fmt.Errorf("emulator packet not found")
	}

	for _, entry := range packet {
		script, err := arkade.ReadArkadeScript(ptx, emulatorKey, entry)
		if err != nil {
			return entry.Script, fmt.Errorf("read input %d script: %w", entry.Vin, err)
		}
		if err := script.Execute(ptx.UnsignedTx, fetcher, int(entry.Vin), options...); err != nil {
			return entry.Script, fmt.Errorf("execute input %d script: %w", entry.Vin, err)
		}
	}
	return nil, nil
}

func arkPrevOutFetcher(ptx *psbt.Packet) (arkade.ArkPrevOutFetcher, error) {
	prevouts := make(map[wire.OutPoint]*wire.TxOut, len(ptx.Inputs))
	arkTxs := make(map[wire.OutPoint]*wire.MsgTx, len(ptx.Inputs))
	for index, input := range ptx.Inputs {
		outpoint := ptx.UnsignedTx.TxIn[index].PreviousOutPoint
		prevouts[outpoint] = input.WitnessUtxo

		fields, err := txutils.GetArkPsbtFields(ptx, index, arkade.PrevArkTxField)
		if err != nil {
			return nil, fmt.Errorf("read previous Ark transaction: %w", err)
		}
		if len(fields) != 1 {
			return nil, fmt.Errorf(
				"input %d has %d previous Ark transactions", index, len(fields),
			)
		}
		prevTx := fields[0]
		arkTxs[outpoint] = &prevTx
	}

	return &testPrevOutFetcher{
		PrevOutputFetcher: txscript.NewMultiPrevOutFetcher(prevouts),
		arkTxs:            arkTxs,
	}, nil
}

func signArkadeSighash(
	t *testing.T,
	ptx *psbt.Packet,
	inputIndex int,
	privateKey *btcec.PrivateKey,
) []byte {
	t.Helper()

	if inputIndex < 0 || inputIndex >= len(ptx.Inputs) {
		t.Fatalf("input index %d out of range", inputIndex)
	}
	input := ptx.Inputs[inputIndex]
	if len(input.TaprootLeafScript) != 1 {
		t.Fatalf("input %d has %d taproot leaves", inputIndex, len(input.TaprootLeafScript))
	}
	fetcher, err := arkPrevOutFetcher(ptx)
	if err != nil {
		t.Fatal(err)
	}
	leafScript := input.TaprootLeafScript[0]
	tapLeaf := txscript.NewTapLeaf(leafScript.LeafVersion, leafScript.Script)
	digest, err := arkade.CalcArkadeScriptSignatureHash(
		txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher),
		txscript.SigHashDefault,
		ptx.UnsignedTx,
		inputIndex,
		fetcher,
		tapLeaf,
	)
	if err != nil {
		t.Fatalf("Arkade sighash: %v", err)
	}
	return signBIP340(t, privateKey, digest)
}

func signBIP340(t *testing.T, privateKey *btcec.PrivateKey, digest []byte) []byte {
	t.Helper()

	signature, err := schnorr.Sign(privateKey, digest)
	if err != nil {
		t.Fatalf("sign BIP340 digest: %v", err)
	}
	return signature.Serialize()
}

func scriptInt(t *testing.T, value int64) []byte {
	t.Helper()

	encoded, err := arkade.BigNumFromInt64(value).Bytes()
	if err != nil {
		t.Fatalf("encode script integer %d: %v", value, err)
	}
	return encoded
}

func scriptBigInt(t *testing.T, value *big.Int) []byte {
	t.Helper()

	encoded := scriptPositiveBigInt(t, new(big.Int).Abs(value).Bytes())
	if value.Sign() < 0 {
		encoded[len(encoded)-1] |= 0x80
	}
	return encoded
}

func fixedPrivateKey(value byte) *btcec.PrivateKey {
	privateKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{value}, 32))
	return privateKey
}

func fixedPublicKey(value byte) *btcec.PublicKey {
	return fixedPrivateKey(value).PubKey()
}
