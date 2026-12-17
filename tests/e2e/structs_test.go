package e2e

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func TestStructs(t *testing.T) {
	contract := compileArtifact(t, "contracts/structs.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	ownerKey := fixedPrivateKey(4)

	if got := contract.ConstructorInputs; len(got) != 1 || got[0].Name != "account" || got[0].Type != "Account" {
		t.Fatalf("constructor inputs = %+v, want account Account", got)
	}
	if got, want := structNames(contract.Structs), []string{"Inner", "Rules", "Account"}; !slices.Equal(got, want) {
		t.Fatalf("struct definitions = %v, want %v", got, want)
	}

	accountLeaves := flattenInput("account", "Account", contract.Structs)
	wantAccountLeaves := []string{
		"account.owner",
		"account.rules.a_b",
		"account.rules.a.b",
		"account.rules.weights.0",
		"account.rules.weights.1",
		"account.rules.weights.2",
	}
	if !slices.Equal(accountLeaves, wantAccountLeaves) {
		t.Fatalf("account leaves = %v, want %v", accountLeaves, wantAccountLeaves)
	}

	group := arkadeScriptGroup(t, contract, "spend")
	constructorInputs := expandInput(contract.ConstructorInputs[0], contract.Structs)
	for _, token := range group.Arkade.ASM {
		name, ok := strings.CutPrefix(token, "<")
		if !ok || strings.HasPrefix(name, "CONTRACT:") {
			continue
		}
		if name = strings.TrimSuffix(name, ">"); !slices.Contains(constructorInputs, name) {
			t.Fatalf("Arkade Script placeholder %q is not a constructor leaf", token)
		}
	}
	if got, want := inputTypes(group.Arkade.Inputs), []string{"Rules", "ECPoint", "int", "int", "signature"}; !slices.Equal(got, want) {
		t.Fatalf("Arkade Script input types = %v, want %v", got, want)
	}

	constructorValues := map[string][]byte{
		"account.owner":           schnorr.SerializePubKey(ownerKey.PubKey()),
		"account.rules.a_b":       scriptInt(t, 11),
		"account.rules.a.b":       scriptInt(t, 17),
		"account.rules.weights.0": scriptInt(t, 19),
		"account.rules.weights.1": scriptInt(t, 21),
		"account.rules.weights.2": scriptInt(t, 23),
	}
	instance := instantiateGroup(
		t, contract, "spend", constructorValues, serverKey.PubKey(), emulatorKey.PubKey(),
	)

	generator := fixedPrivateKey(9).PubKey().SerializeUncompressed()
	baseValues := map[string][]byte{
		"supplied.a_b":       scriptInt(t, 29),
		"supplied.a.b":       scriptInt(t, 37),
		"supplied.weights.0": scriptInt(t, 41),
		"supplied.weights.1": scriptInt(t, 43),
		"supplied.weights.2": scriptInt(t, 47),
		"generator.x":        scriptPositiveBigInt(t, generator[1:33]),
		"generator.y":        scriptPositiveBigInt(t, generator[33:]),
		"index":              scriptInt(t, 1),
		"expected":           scriptInt(t, 393),
		"ownerSig":           nil,
	}

	assetOutput, err := asset.NewAssetOutput(0, 7)
	if err != nil {
		t.Fatal(err)
	}
	assetGroup, err := asset.NewAssetGroup(nil, nil, nil, []asset.AssetOutput{*assetOutput}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assetPacket, err := asset.NewPacket([]asset.AssetGroup{*assetGroup})
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name    string
		key     string
		value   int64
		wantErr string
	}{
		{name: "valid"},
		{name: "underscore field is distinct from nested path", key: "supplied.a_b", value: 37, wantErr: "OP_NUMEQUALVERIFY failed"},
		{name: "nested field is distinct from underscore path", key: "supplied.a.b", value: 29, wantErr: "OP_NUMEQUALVERIFY failed"},
		{name: "nested array field", key: "supplied.weights.1", value: 44, wantErr: "OP_NUMEQUALVERIFY failed"},
		{name: "runtime array bound", key: "index", value: 3, wantErr: "OP_VERIFY failed"},
		{name: "local struct mutation result", key: "expected", value: 394, wantErr: "OP_NUMEQUALVERIFY failed"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			values := maps.Clone(baseValues)
			if testCase.key != "" {
				values[testCase.key] = scriptInt(t, testCase.value)
			}

			deployment := fundingTx(instance.pkScript, 10_000)
			unsigned := spendingPSBTWithWitness(
				t,
				deployment,
				instance,
				10_000,
				instance.pkScript,
				arkadeScriptWitness(t, contract, group, values),
				assetPacket,
			)
			values["ownerSig"] = signArkadeSighash(t, unsigned, 0, ownerKey)
			signed := spendingPSBTWithWitness(
				t,
				deployment,
				instance,
				10_000,
				instance.pkScript,
				arkadeScriptWitness(t, contract, group, values),
				assetPacket,
			)

			requireVMResult(t, signed, emulatorKey.PubKey(), testCase.wantErr)
		})
	}
}

func structNames(definitions []structDefinition) []string {
	names := make([]string, len(definitions))
	for index, definition := range definitions {
		names[index] = definition.Name
	}
	return names
}

func inputTypes(inputs []abiInput) []string {
	types := make([]string, len(inputs))
	for index, input := range inputs {
		types[index] = input.Type
	}
	return types
}

func scriptPositiveBigInt(t *testing.T, bigEndian []byte) []byte {
	t.Helper()

	encoded := bytes.TrimLeft(bigEndian, "\x00")
	encoded = slices.Clone(encoded)
	slices.Reverse(encoded)
	if len(encoded) > 0 && encoded[len(encoded)-1]&0x80 != 0 {
		encoded = append(encoded, 0)
	}
	number, err := arkade.BigNumFromBytes(encoded)
	if err != nil {
		t.Fatalf("encode positive big integer: %v", err)
	}
	encoded, err = number.Bytes()
	if err != nil {
		t.Fatalf("encode positive big integer: %v", err)
	}
	return encoded
}

func TestStructArrays(t *testing.T) {
	contract := compileArtifact(t, "contracts/structs.ark")
	group := arkadeScriptGroup(t, contract, "arraySpend")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	instance := instantiateGroup(t, contract, "arraySpend", nil, serverKey.PubKey(), emulatorKey.PubKey())

	cases := []struct {
		name                  string
		row, column, expected int64
		wantErr               string
	}{
		{name: "row 0 column 0", row: 0, column: 0, expected: 12},
		{name: "row 0 column 1", row: 0, column: 1, expected: 12},
		{name: "row 0 column 2", row: 0, column: 2, expected: 12},
		{name: "row 1 column 0", row: 1, column: 0, expected: 22},
		{name: "row 1 column 1", row: 1, column: 1, expected: 22},
		{name: "row 1 column 2", row: 1, column: 2, expected: 22},
		{name: "negative row", row: -1, wantErr: "OP_VERIFY failed"},
		{name: "row past array", row: 2, wantErr: "OP_VERIFY failed"},
		{name: "negative column", column: -1, wantErr: "OP_VERIFY failed"},
		{name: "column past array", column: 3, wantErr: "OP_VERIFY failed"},
		{name: "wrong selected field", expected: 13, wantErr: "OP_NUMEQUALVERIFY failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{
				"row": scriptInt(t, tc.row), "column": scriptInt(t, tc.column),
				"next": scriptInt(t, 99), "expected": scriptInt(t, tc.expected),
			}
			for row := range 2 {
				values[fmt.Sprintf("provided.%d.a_b", row)] = scriptInt(t, 11+int64(row)*10)
				values[fmt.Sprintf("provided.%d.a.b", row)] = scriptInt(t, 12+int64(row)*10)
				for column := range 3 {
					values[fmt.Sprintf("provided.%d.weights.%d", row, column)] = scriptInt(t, 13+int64(row)*10+int64(column))
				}
			}
			deployment := fundingTx(instance.pkScript, 10_000)
			spending := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spending, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}

func TestStructArrayLiteralComparisons(t *testing.T) {
	items := "[{a: 1, inner: {b: 2}}, {a: 3, inner: {b: 4}}]"
	outpoints := fmt.Sprintf("[{txid: 0x%s, vout: 2}, {txid: 0x%s, vout: 4}]", strings.Repeat("11", 32), strings.Repeat("33", 32))
	source := filepath.Join(t.TempDir(), "literal_comparisons.ark")
	err := os.WriteFile(source, []byte(fmt.Sprintf(`
struct Inner { int b; }
struct Item { int a; Inner inner; }
contract LiteralComparisons() {
    function equalRight(Item[2] items) { require(items == %[1]s); }
    function equalLeft(Item[2] items) { require(%[1]s == items); }
    function differRight(Item[2] items) { require(items != %[1]s); }
    function differLeft(Item[2] items) { require(%[1]s != items); }
    function nativeLeft(Outpoint[2] items) { require(%[2]s == items); }
}`, items, outpoints)), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	structItems := map[string][]byte{
		"items.0.a": scriptInt(t, 1), "items.0.inner.b": scriptInt(t, 2),
		"items.1.a": scriptInt(t, 3), "items.1.inner.b": scriptInt(t, 4),
	}
	nativeItems := map[string][]byte{
		"items.0.txid": bytes.Repeat([]byte{0x11}, 32), "items.0.vout": scriptInt(t, 2),
		"items.1.txid": bytes.Repeat([]byte{0x33}, 32), "items.1.vout": scriptInt(t, 4),
	}
	for _, tc := range []struct {
		function             string
		values               map[string][]byte
		equalErr, unequalErr string
	}{
		{"equalRight", structItems, "", "OP_NUMEQUALVERIFY failed"},
		{"equalLeft", structItems, "", "OP_NUMEQUALVERIFY failed"},
		{"differRight", structItems, "false stack entry", ""},
		{"differLeft", structItems, "false stack entry", ""},
		{"nativeLeft", nativeItems, "", "OP_NUMEQUALVERIFY failed"},
	} {
		group := arkadeScriptGroup(t, contract, tc.function)
		instance := instantiateGroup(t, contract, tc.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
		run := func(name string, values map[string][]byte, wantErr string) {
			t.Run(tc.function+"/"+name, func(t *testing.T) {
				deployment := fundingTx(instance.pkScript, 10_000)
				witness := arkadeScriptWitness(t, contract, group, values)
				spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, witness)
				requireVMResult(t, spend, emulatorKey.PubKey(), wantErr)
			})
		}
		run("equal", tc.values, tc.equalErr)
		for leaf, value := range tc.values {
			values := maps.Clone(tc.values)
			values[leaf] = append(slices.Clone(value[:len(value)-1]), value[len(value)-1]+0x10)
			wantErr := tc.unequalErr
			// Every leaf is a number but a txid, which compares as bytes.
			if wantErr != "" && strings.HasSuffix(leaf, ".txid") {
				wantErr = "OP_EQUALVERIFY failed"
			}
			run(leaf+" differs", values, wantErr)
		}
	}
}

func TestComputedValueAccess(t *testing.T) {
	source := filepath.Join(t.TempDir(), "access.ark")
	if err := os.WriteFile(source, []byte(`
        struct Point { int x; int y; }
        struct Shape { Point[2] points; int tag; }
        contract Access() {
            private function shape(int seed) Shape {
                require(seed > 0);
                return { points: [{ x: seed, y: seed + 1 }, { x: seed + 2, y: seed + 3 }], tag: seed * 10 };
            }
            private function pair(int seed) int[2] { return [seed, seed + 1]; }
            function spend(int seed, int index, int expected) {
                Point corner = shape(seed).points[index];
                require(corner.y == expected);
                require(pair(seed)[1] == seed + 1);
                require(index == 0 || shape(seed).tag == seed * 10);
                require(tx.outputs[0].script.version == 1);
                require(tx.outputs[0].script.program == tx.input.current.script.program);
            }
        }`), 0600); err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	for _, tc := range []struct {
		name                  string
		seed, index, expected int64
		wantErr               string
	}{
		{name: "first element", seed: 5, index: 0, expected: 6},
		{name: "second element", seed: 5, index: 1, expected: 8},
		{name: "wrong field", seed: 5, index: 1, expected: 7, wantErr: "OP_NUMEQUALVERIFY failed"},
		{name: "index past array", seed: 5, index: 2, expected: 8, wantErr: "OP_VERIFY failed"},
		{name: "negative index", seed: 5, index: -1, expected: 8, wantErr: "OP_VERIFY failed"},
		{name: "helper requirement", seed: 0, index: 0, expected: 1, wantErr: "OP_VERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{
				"seed": scriptInt(t, tc.seed), "index": scriptInt(t, tc.index), "expected": scriptInt(t, tc.expected),
			}
			spending := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spending, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}
