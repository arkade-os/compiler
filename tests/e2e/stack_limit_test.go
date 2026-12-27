package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Sixty valid signatures spend: the default compute limits run OP_CHECKSIG and OP_CHECKSIGVERIFY
// at most 50 times each, and the compiler spreads the checks across both.
func TestSignatureChecksFitTheDefaultComputeLimits(t *testing.T) {
	if os.Getenv("ARKADEC_NO_OPTIMIZE") != "" {
		t.Skip("unoptimized scripts check every signature with OP_CHECKSIG")
	}
	source := filepath.Join(t.TempDir(), "sigs.ark")
	falses := strings.TrimSuffix(strings.Repeat("false, ", 30), ", ")
	contract := fmt.Sprintf(`contract Sigs() {
    function spend(signature[30] s, signature[30] t, pubkey[30] k) {
        bool[30] oks = [%s];
        for (i) in 0..30 { oks[i] = checkSig(s[i], k[i]); }
        for (i) in 0..30 { require(checkSig(t[i], k[i])); }
        for (i) in 0..30 { require(oks[i]); }
    }
}`, falses)
	if err := os.WriteFile(source, []byte(contract), 0600); err != nil {
		t.Fatal(err)
	}
	artifact := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, artifact, "spend")
	instance := instantiateGroup(t, artifact, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	values := map[string][]byte{}
	for i := 0; i < 30; i++ {
		values[fmt.Sprintf("k.%d", i)] = schnorr.SerializePubKey(fixedPrivateKey(byte(10 + i)).PubKey())
		values[fmt.Sprintf("s.%d", i)], values[fmt.Sprintf("t.%d", i)] = nil, nil
	}
	unsigned := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, artifact, group, values))
	for i := 0; i < 30; i++ {
		signature := signArkadeSighash(t, unsigned, 0, fixedPrivateKey(byte(10+i)))
		values[fmt.Sprintf("s.%d", i)], values[fmt.Sprintf("t.%d", i)] = signature, signature
	}
	spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, artifact, group, values))
	requireVMResult(t, spend, emulatorKey.PubKey(), "")
}

// The compiler's stack bound matches the VM's: 999 witness items peak at exactly
// 1000 stack items and run, 1000 would exceed it and do not compile. An unoptimized script checks
// for a proof before it drops an item, so 998 peak at 1000.
func TestStackLimitMatchesTheVM(t *testing.T) {
	most := 999
	if os.Getenv("ARKADEC_NO_OPTIMIZE") != "" {
		most = 998
	}
	write := func(items int) string {
		source := filepath.Join(t.TempDir(), "stack.ark")
		contract := fmt.Sprintf("contract Stack() { function spend(int[%d] xs) { require(xs[0] == 1); } }", items)
		if err := os.WriteFile(source, []byte(contract), 0600); err != nil {
			t.Fatal(err)
		}
		return source
	}

	contract := compileArtifact(t, write(most))
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	values := map[string][]byte{}
	for i := 0; i < most; i++ {
		values[fmt.Sprintf("xs.%d", i)] = scriptInt(t, 1)
	}
	spend := spendingPSBTWithWitness(t, fundingTx(instance.pkScript, 10_000), instance, 10_000,
		instance.pkScript, arkadeScriptWitness(t, contract, group, values))
	requireVMResult(t, spend, emulatorKey.PubKey(), "")

	output, err := compile(t, write(most+1), filepath.Join(t.TempDir(), "a.json"))
	if err == nil || !strings.Contains(string(output), "the VM limit") {
		t.Fatalf("one more item compiled or failed differently: %v\n%s", err, output)
	}
}

// A fixed-width witness is length-checked on a copy: 997 inputs peak at 1000 items and run.
func TestWitnessLengthChecksFitTheStackLimit(t *testing.T) {
	source := filepath.Join(t.TempDir(), "stack.ark")
	contract := "contract Stack() { function spend(bytes32[997] xs) { require(xs[0] == xs[1]); } }"
	if err := os.WriteFile(source, []byte(contract), 0600); err != nil {
		t.Fatal(err)
	}
	artifact := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, artifact, "spend")
	instance := instantiateGroup(t, artifact, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	values := map[string][]byte{}
	for i := 0; i < 997; i++ {
		values[fmt.Sprintf("xs.%d", i)] = make([]byte, 32)
	}
	spend := spendingPSBTWithWitness(t, fundingTx(instance.pkScript, 10_000), instance, 10_000,
		instance.pkScript, arkadeScriptWitness(t, artifact, group, values))
	requireVMResult(t, spend, emulatorKey.PubKey(), "")
}
