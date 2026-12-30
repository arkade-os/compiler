package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/emulator/pkg/arkade"
)

func TestRuntimeProofPaths(t *testing.T) {
	source := filepath.Join(t.TempDir(), "proof.ark")
	err := os.WriteFile(source, []byte(`
contract ProofPath() {
    function spend(bytes path, bytes expected, int present) {
        require(tx.proof.has(path) == (present == 1));
        if (present == 1) {
            require(tx.proof.field(path) == expected);
        }
    }
    function read(bytes path, bytes expected) {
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

func TestNamedProofMembers(t *testing.T) {
	source := filepath.Join(t.TempDir(), "named_proof.ark")
	err := os.WriteFile(source, []byte(`
contract NamedProof() {
    function check(int kind, int expectedExpireAt, int expectOnchain) {
        require(tx.proof.present);
        if (kind == 0) {
            require(tx.proof.type == tx.proof.REGISTER);
        } else if (kind == 1) {
            require(tx.proof.type == tx.proof.ESTIMATE_INTENT_FEE);
        } else if (kind == 2) {
            require(tx.proof.type == tx.proof.DELETE);
        } else if (kind == 3) {
            require(tx.proof.type == tx.proof.GET_PENDING_TX);
        } else if (kind == 4) {
            require(tx.proof.type == tx.proof.GET_INTENT);
        } else {
            require(tx.proof.type == tx.proof.GET_DATA);
        }
        require(tx.proof.expireAt == expectedExpireAt);
        require(tx.proof.hasOnchainOutputs == (expectOnchain == 1));
    }
    function checkValidAt(int expectedValidAt) {
        require(tx.proof.validAt == expectedValidAt);
    }
    function readType() {
        require(tx.proof.type == tx.proof.REGISTER);
    }
    function readExpireAt() {
        require(tx.proof.expireAt >= 0);
    }
    function outside() {
        require(!tx.proof.present);
        require(!tx.proof.hasOnchainOutputs);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)

	encode := func(msg interface{ Encode() (string, error) }) string {
		t.Helper()
		encoded, err := msg.Encode()
		if err != nil {
			t.Fatalf("encode proof message: %v", err)
		}
		return encoded
	}

	run := func(t *testing.T, fn string, inputs map[string][]byte, wantErr string, opts ...arkade.ExecuteOption) {
		t.Helper()
		group := arkadeScriptGroup(t, contract, fn)
		instance := instantiateGroup(t, contract, fn, nil, serverKey.PubKey(), emulatorKey.PubKey())
		deployment := fundingTx(instance.pkScript, 10_000)
		spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, inputs))
		requireVMResult(t, spend, emulatorKey.PubKey(), wantErr, opts...)
	}

	for _, tc := range []struct {
		name          string
		kind          int64
		message       string
		expireAt      int64
		expectOnchain int64
		validAt       int64
		validAtErr    string
	}{
		{
			name:    "register defaults (nil onchain, zero timestamps)",
			kind:    0,
			message: encode(intent.RegisterMessage{BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeRegister}}),
		},
		{
			name: "register empty onchain with timestamps",
			kind: 0,
			message: encode(intent.RegisterMessage{
				BaseMessage:          intent.BaseMessage{Type: intent.IntentMessageTypeRegister},
				OnchainOutputIndexes: []int{},
				ValidAt:              100,
				ExpireAt:             200,
			}),
			expireAt: 200,
			validAt:  100,
		},
		{
			name: "register with onchain output",
			kind: 0,
			message: encode(intent.RegisterMessage{
				BaseMessage:          intent.BaseMessage{Type: intent.IntentMessageTypeRegister},
				OnchainOutputIndexes: []int{0},
				ValidAt:              100,
				ExpireAt:             200,
			}),
			expireAt:      200,
			expectOnchain: 1,
			validAt:       100,
		},
		{
			name: "estimate-intent-fee with valid_at and onchain output",
			kind: 1,
			message: encode(intent.EstimateIntentFeeMessage{
				BaseMessage:          intent.BaseMessage{Type: intent.IntentMessageTypeEstimateFee},
				OnchainOutputIndexes: []int{1},
				ValidAt:              50,
				ExpireAt:             150,
			}),
			expireAt:      150,
			expectOnchain: 1,
			validAt:       50,
		},
		{
			name: "delete has expire_at and no valid_at",
			kind: 2,
			message: encode(intent.DeleteMessage{
				BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeDelete},
				ExpireAt:    300,
			}),
			expireAt:   300,
			validAtErr: "OP_VERIFY failed",
		},
		{
			name:       "get-pending-tx has expire_at and no valid_at",
			kind:       3,
			message:    encode(intent.GetPendingTxMessage{BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeGetPendingTx}}),
			validAtErr: "OP_VERIFY failed",
		},
		{
			name: "get-intent has expire_at and no valid_at",
			kind: 4,
			message: encode(intent.GetIntentMessage{
				BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeGetIntent},
				ExpireAt:    400,
			}),
			expireAt:   400,
			validAtErr: "OP_VERIFY failed",
		},
		{
			name:       "get-data has expire_at and no valid_at",
			kind:       5,
			message:    encode(intent.GetDataMessage{BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeGetData}}),
			validAtErr: "OP_VERIFY failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := arkade.WithIntentMessage(tc.message)
			run(t, "check", map[string][]byte{
				"kind":             scriptInt(t, tc.kind),
				"expectedExpireAt": scriptInt(t, tc.expireAt),
				"expectOnchain":    scriptInt(t, tc.expectOnchain),
			}, "", opt)
			run(t, "checkValidAt", map[string][]byte{
				"expectedValidAt": scriptInt(t, tc.validAt),
			}, tc.validAtErr, opt)
		})
	}

	t.Run("outside a proof", func(t *testing.T) {
		run(t, "outside", nil, "")
		run(t, "readType", nil, "OP_VERIFY failed")
		run(t, "readExpireAt", nil, "OP_VERIFY failed")
		run(t, "checkValidAt", map[string][]byte{"expectedValidAt": scriptInt(t, 0)}, "OP_VERIFY failed")
	})
}
