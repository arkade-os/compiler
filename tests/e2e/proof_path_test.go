package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/arkade-os/emulator/pkg/arkade"
)

func TestRuntimeProofPaths(t *testing.T) {
	source := filepath.Join(t.TempDir(), "proof.ark")
	err := os.WriteFile(source, []byte(`
contract ProofPath() {
    batchable function spend(bytes path, bytes expected, int present) {
        require(tx.proof.has(path) == (present == 1));
        if (present == 1) {
            require(tx.proof.field(path) == expected);
        }
    }
    batchable function read(bytes path, bytes expected) {
        require(tx.proof.field(path) == expected);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	message := arkade.WithIntentMessage(`{"type":"register","owner":{"name":"alice"}}`)
	for _, tc := range []struct {
		name, function, path, expected string
		present                        int64
		wantErr                        string
	}{
		{"top-level field", "spend", "type", "register", 1, ""},
		{"nested field", "spend", "owner.name", "alice", 1, ""},
		{"missing field", "spend", "fee", "", 0, ""},
		{"wrong value", "spend", "type", "redeem", 1, "OP_EQUALVERIFY failed"},
		{"invalid path", "spend", "Type", "", 0, "invalid intent message path"},
		{"invalid field path", "read", "Type", "", 0, "invalid intent message path"},
		{"missing field read", "read", "fee", "", 0, "OP_VERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := arkadeScriptGroup(t, contract, tc.function)
			instance := instantiateGroup(t, contract, tc.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10_000)
			values := map[string][]byte{"path": []byte(tc.path), "expected": []byte(tc.expected), "present": scriptInt(t, tc.present)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr, message)
		})
	}
}

func TestOnlyBatchableFunctionsAcceptProofs(t *testing.T) {
	source := filepath.Join(t.TempDir(), "batchable.ark")
	err := os.WriteFile(source, []byte(`
contract Batchable() {
    private function between(int n) { require(n > 1); require(n < 9); }
    function direct(int n) { between(n); }
    batchable function either(int n) { between(n); }
    private function tweaked(int n) { between(n); }
    function tweaked(signature operatorSig) tapscript {
        require(checkSig(operatorSig, tweak(operator, tweaked)));
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	for function, inProof := range map[string]string{
		"direct":  "OP_VERIFY failed",
		"either":  "",
		"tweaked": "OP_VERIFY failed",
	} {
		run := func(name string, n int64, wantErr string, options ...arkade.ExecuteOption) {
			t.Run(function+"/"+name, func(t *testing.T) {
				group := arkadeScriptGroup(t, contract, function)
				instance := instantiateGroup(t, contract, function, nil, serverKey.PubKey(), emulatorKey.PubKey())
				deployment := fundingTx(instance.pkScript, 10_000)
				witness := arkadeScriptWitness(t, contract, group, map[string][]byte{"n": scriptInt(t, n)})
				spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, witness)
				requireVMResult(t, spend, emulatorKey.PubKey(), wantErr, options...)
			})
		}
		run("transaction", 5, "")
		run("failing transaction", 9, "false stack entry")
		run("register proof", 5, inProof, arkade.WithIntentMessage(`{"type":"register"}`))
		run("delete proof", 5, inProof, arkade.WithIntentMessage(`{"type":"delete","expire_at":0}`))
	}
}
