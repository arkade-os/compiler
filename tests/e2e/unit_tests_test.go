package e2e

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/txscript/v2"
)

type testArtifact struct {
	artifact
	Tests       []testCase `json:"tests"`
	CodeHash    *string    `json:"codeHash"`
	Fingerprint *string    `json:"fingerprint"`
}

type testCase struct {
	Name      string            `json:"name"`
	Fails     *string           `json:"fails"`
	Cases     [][]string        `json:"cases"`
	Arkade    assembly          `json:"arkade"`
	Checks    []testCheck       `json:"checks"`
	SourceMap []testSourceRange `json:"sourceMap"`
}

type testCheck struct {
	At      int    `json:"at"`
	Message string `json:"message"`
}

type testSourceRange struct {
	ASM     [2]int `json:"asm"`
	File    string `json:"file"`
	Message string `json:"message"`
}

func compileTests(t *testing.T, source string) testArtifact {
	t.Helper()

	output := filepath.Join(t.TempDir(), "tests.json")
	if combined, err := compile(t, source, output, "--tests"); err != nil {
		t.Fatalf("compile %s --tests: %v\n%s", source, err, combined)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read test artifact: %v", err)
	}
	var tests testArtifact
	if err := json.Unmarshal(data, &tests); err != nil {
		t.Fatalf("decode test artifact: %v", err)
	}
	if tests.Tests == nil || tests.CodeHash != nil || tests.Fingerprint != nil {
		t.Fatalf("invalid test artifact for %s", source)
	}
	return tests
}

func testNamed(t *testing.T, tests testArtifact, name string) testCase {
	t.Helper()

	for _, test := range tests.Tests {
		if test.Name == name {
			return test
		}
	}
	t.Fatalf("%s has no test %s", tests.Name, name)
	return testCase{}
}

// runTest runs a test's Arkade Script as a runner does, with values filling the constructor
// placeholders and the test's inputs: on a minimal default transaction that spends a virtual
// output its default leaf locks back to the same script. It returns the script and the VM's error.
func runTest(t *testing.T, tests testArtifact, test testCase, values map[string][]byte) ([]byte, error) {
	t.Helper()

	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	contract := artifact{
		Name:    tests.Name,
		Structs: tests.Structs,
		Functions: []functionGroup{{
			Name:   test.Name,
			Arkade: &test.Arkade,
			Leaves: []leafArtifact{{Name: test.Name, ASM: []string{"<OPERATOR_KEY:" + test.Name + ">", "OP_CHECKSIG"}}},
		}},
	}
	group := instantiateGroup(t, contract, test.Name, values, serverKey.PubKey(), emulatorKey.PubKey())
	witness := arkadeScriptWitness(t, contract, &contract.Functions[0], values)
	ptx := spendingPSBTWithWitness(t, fundingTx(group.pkScript, 10_000), group, 10_000, group.pkScript, witness)
	_, err := executeArkadeScripts(ptx, emulatorKey.PubKey())
	return group.arkadeScript, err
}

// passed reports whether a test passed, as the test artifact tells a runner to decide: with no
// `fails`, when its script succeeds; with `fails`, when the VM fails with ErrVerify at the
// OP_VERIFY of a check whose message is `fails`.
func passed(test testCase, script []byte, err error) bool {
	if test.Fails == nil {
		return err == nil
	}
	var execErr *arkade.ExecutionError
	var scriptErr txscript.Error
	if !errors.As(err, &execErr) || !errors.As(execErr.Err, &scriptErr) || scriptErr.ErrorCode != txscript.ErrVerify {
		return false
	}
	at := instructionIndex(script, execErr.Position)
	return slices.ContainsFunc(test.Checks, func(check testCheck) bool {
		return check.At == at && check.Message == *test.Fails
	})
}

// caseValues is a case's push tokens as the witness values of the test's expanded inputs.
func caseValues(t *testing.T, tests testArtifact, test testCase, tokens []string) map[string][]byte {
	t.Helper()

	var names []string
	for _, input := range test.Arkade.Inputs {
		names = append(names, flattenInput(input.Name, input.Type, tests.Structs)...)
	}
	if len(names) != len(tokens) {
		t.Fatalf("case has %d values for %d inputs", len(tokens), len(names))
	}
	values := map[string][]byte{}
	for i, name := range names {
		if hexDigits, ok := strings.CutPrefix(tokens[i], "0x"); ok {
			data, err := hex.DecodeString(hexDigits)
			if err != nil {
				t.Fatalf("case value %q: %v", tokens[i], err)
			}
			values[name] = data
			continue
		}
		number, ok := new(big.Int).SetString(tokens[i], 10)
		if !ok {
			t.Fatalf("case value %q is no push token", tokens[i])
		}
		values[name] = scriptBigInt(t, number)
	}
	return values
}

// instructionIndex is the index in `asm` of the instruction at byte offset position of script:
// each push counts once, whatever its length.
func instructionIndex(script []byte, position int) int {
	index := 0
	for tokenizer := arkade.MakeScriptTokenizer(0, script); int(tokenizer.ByteIndex()) < position && tokenizer.Next(); {
		index++
	}
	return index
}

func TestUnitTests(t *testing.T) {
	fees := compileTests(t, "contracts/unit_fees.ark")
	vault := compileTests(t, "contracts/unit_vault.ark")
	vaultTest := compileTests(t, "contracts/unit_vault.t.ark")

	ints := func(pairs ...any) map[string][]byte {
		values := map[string][]byte{}
		for i := 0; i < len(pairs); i += 2 {
			values[pairs[i].(string)] = scriptInt(t, int64(pairs[i+1].(int)))
		}
		return values
	}
	// Execute the public spend path and the inline test from the same artifact.
	if err := runArkadeScript(t, vault.artifact, ints("minimum", 5, "offset", 3, "amount", 2)); err != nil {
		t.Fatalf("Vault.spend at the minimum: %v", err)
	}
	if err := runArkadeScript(t, vault.artifact, ints("minimum", 5, "offset", 3, "amount", 1)); err == nil {
		t.Fatal("Vault.spend accepted an amount below the minimum")
	}
	for _, tc := range []struct {
		tests  testArtifact
		name   string
		values map[string][]byte
		pass   bool
	}{
		{fees, "calculates_half", nil, true},
		{fees, "rejects_rate_above_basis", nil, true},
		{vault, "bump_reads_offset", ints("minimum", 5, "offset", 3), true},
		{vaultTest, "bump_adds_offset", nil, true},
		// A helper in another file fails its own assertion.
		{vaultTest, "vault_rejects_negative_rate", nil, true},
		{vaultTest, "bump_is_monotonic", ints("a", 1, "b", 2), true},
		{vaultTest, "bump_is_monotonic", ints("a", 2, "b", 1), true},
		{vaultTest, "ordered", ints("a", 1, "b", 2), true},
		{vaultTest, "ordered", ints("a", 2, "b", 1), false},
		{vaultTest, "wrong_message", nil, false},
		{vaultTest, "second_fails", ints("a", 1), true},
		{vaultTest, "second_fails", ints("a", 0), false},
		{vaultTest, "bounded", ints("i", 0), true},
		{vaultTest, "bounded", ints("i", 5), false},
	} {
		t.Run(tc.tests.Name+"/"+tc.name, func(t *testing.T) {
			test := testNamed(t, tc.tests, tc.name)
			script, err := runTest(t, tc.tests, test, tc.values)
			if passed(test, script, err) != tc.pass {
				t.Fatalf("passed = %v, want %v; VM error: %v", !tc.pass, tc.pass, err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		pass []bool
	}{
		{"ordered_cases", []bool{true, true}},
		{"mixed_cases", []bool{true, false}},
		{"second_fails_case", []bool{true}},
		{"nested_cases", []bool{true, false}},
	} {
		test := testNamed(t, vaultTest, tc.name)
		if len(test.Cases) != len(tc.pass) {
			t.Fatalf("%s has %d cases, want %d", tc.name, len(test.Cases), len(tc.pass))
		}
		for i, tokens := range test.Cases {
			script, err := runTest(t, vaultTest, test, caseValues(t, vaultTest, test, tokens))
			if passed(test, script, err) != tc.pass[i] {
				t.Fatalf("%s case %d: passed = %v; VM error: %v", tc.name, i, !tc.pass[i], err)
			}
		}
	}

	// The expected failure is located in the file of the helper that holds it.
	rejects := testNamed(t, vaultTest, "vault_rejects_negative_rate")
	located := slices.ContainsFunc(rejects.SourceMap, func(r testSourceRange) bool {
		return r.File == "unit_fees.ark" && r.Message == "negative rate"
	})
	if !located {
		t.Fatalf("source map does not locate the helper's require: %+v", rejects.SourceMap)
	}

	// Another error at the expected OP_VERIFY is not the expected failure.
	script, err := runTest(t, vaultTest, rejects, nil)
	var execErr *arkade.ExecutionError
	if !errors.As(err, &execErr) || !passed(rejects, script, err) {
		t.Fatalf("expected failure not recognized: %v", err)
	}
	other := &arkade.ExecutionError{
		Position: execErr.Position,
		Opcode:   execErr.Opcode,
		Err:      txscript.Error{ErrorCode: txscript.ErrInvalidStackOperation},
	}
	if passed(rejects, script, other) {
		t.Fatal("a different error code at the expected OP_VERIFY passed")
	}
}
