package e2e

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

func TestPrivateFunctions(t *testing.T) {
	contract := compileArtifact(t, "contracts/private_functions.ark")
	if len(contract.Functions) != 1 || contract.Functions[0].Name != "spend" {
		t.Fatalf("private functions leaked into ABI: %+v", contract.Functions)
	}
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	point := fixedPrivateKey(9).PubKey().SerializeUncompressed()
	group := arkadeScriptGroup(t, contract, "spend")
	instantiated := instantiateGroup(t, contract, "spend", map[string][]byte{
		"config.minimum":   scriptInt(t, 5),
		"config.offsets.0": scriptInt(t, 2),
		"config.offsets.1": scriptInt(t, 3),
	}, serverKey.PubKey(), emulatorKey.PubKey())

	for _, tc := range []struct {
		name        string
		values      [3]int64
		pass        bool
		wrongResult bool
	}{
		{name: "return in first iteration", values: [3]int64{8, 9, 10}, pass: true},
		{name: "return in middle iteration", values: [3]int64{1, 7, 9}, pass: true},
		{name: "return in last iteration", values: [3]int64{1, 2, 6}, pass: true},
		{name: "fallthrough return", values: [3]int64{1, 2, 3}, pass: true},
		{name: "helper requirement fails", values: [3]int64{8, 9, 10}},
		{name: "caller resumes and checks result", values: [3]int64{1, 7, 9}, pass: true, wrongResult: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, nested := int64(5), int64(5)
			for i, value := range tc.values {
				if value >= 5 {
					selected = value + 5 + int64(i)
					nested = value + int64(i)
					break
				}
			}
			expected := 100 + (selected+5)*2 + selected + nested
			wantErr := ""
			if !tc.pass {
				wantErr = "OP_VERIFY failed"
			}
			if tc.wrongResult {
				wantErr = "OP_NUMEQUALVERIFY failed"
				expected++
			}
			pass := int64(0)
			if tc.pass {
				pass = 1
			}
			inputs := map[string][]byte{
				"expected": scriptInt(t, expected),
				"pass":     scriptInt(t, pass),
				"p.x":      scriptPositiveBigInt(t, point[1:33]),
				"p.y":      scriptPositiveBigInt(t, point[33:]),
			}
			for i, value := range tc.values {
				inputs[fmt.Sprintf("values.%d", i)] = scriptInt(t, value)
			}
			deployment := fundingTx(instantiated.pkScript, 10_000)
			spending := spendingPSBTWithWitness(t, deployment, instantiated, 10_000, instantiated.pkScript, arkadeScriptWitness(t, contract, group, inputs))
			requireVMResult(t, spending, emulatorKey.PubKey(), wantErr)
		})
	}
}

// One private function that a leaf tweaks a key to and an Arkade Script function calls.
func TestTweakedPrivateFunction(t *testing.T) {
	const source = `contract C(pubkey owner, int difference, bytes20 digest) {
    private function pay(int[2] parts, signature ownerSig) {
        require(parts[0] - parts[1] == difference);
        require(checkSig(ownerSig, owner));
    }
    function pay(bytes32 preimage, signature operatorSig) tapscript {
        require(hash160(preimage) == digest);
        require(checkSig(operatorSig, tweak(operatorKey, pay)));
    }
    function spend(signature ownerSig, int part) {
        pay([part, 1], ownerSig);
        require(tx.outputs[0].value == 10000);
    }
}`
	path := filepath.Join(t.TempDir(), "tweaked.ark")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, path)
	for _, group := range contract.Functions {
		if len(group.Leaves) != 1 {
			t.Fatalf("%s has %d leaves, want 1", group.Name, len(group.Leaves))
		}
	}
	serverKey, emulatorKey, ownerKey := fixedPrivateKey(1), fixedPrivateKey(2), fixedPrivateKey(4)
	preimage := bytes.Repeat([]byte{0x42}, 32)
	values := map[string][]byte{
		"owner":      schnorr.SerializePubKey(ownerKey.PubKey()),
		"difference": scriptInt(t, 5),
		"digest":     address.Hash160(preimage),
	}
	groups := map[string]instantiatedGroup{}
	for _, name := range []string{"pay", "spend"} {
		groups[name] = instantiateGroup(t, contract, name, values, serverKey.PubKey(), emulatorKey.PubKey())
	}

	for _, tc := range []struct {
		name, function string
		inputs         map[string]int64
		amount         int64
		signer         *btcec.PrivateKey
		wantErr        string
	}{
		{"tweaked", "pay", map[string]int64{"parts.0": 8, "parts.1": 3}, 9_000, ownerKey, ""},
		{"tweaked, parts swapped", "pay", map[string]int64{"parts.0": 3, "parts.1": 8}, 9_000, ownerKey, "OP_NUMEQUALVERIFY failed"},
		{"tweaked, wrong signer", "pay", map[string]int64{"parts.0": 8, "parts.1": 3}, 9_000, serverKey, "signature not empty on failed checksig"},
		{"called", "spend", map[string]int64{"part": 6}, 10_000, ownerKey, ""},
		{"called, helper fails", "spend", map[string]int64{"part": 7}, 10_000, ownerKey, "OP_NUMEQUALVERIFY failed"},
		{"called, caller fails", "spend", map[string]int64{"part": 6}, 9_000, ownerKey, "OP_NUMEQUALVERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instance := groups[tc.function]
			spending := func(signature []byte) *psbt.Packet {
				inputs := map[string][]byte{"ownerSig": signature}
				for name, value := range tc.inputs {
					inputs[name] = scriptInt(t, value)
				}
				return spendingPSBTWithWitness(t, fundingTx(instance.pkScript, 10_000), instance, tc.amount, instance.pkScript,
					arkadeScriptWitness(t, contract, arkadeScriptGroup(t, contract, tc.function), inputs))
			}
			// The sighash leaves out the witness, so an unsigned spend gives the digest.
			signature := signArkadeSighash(t, spending(nil), 0, tc.signer)
			requireVMResult(t, spending(signature), emulatorKey.PubKey(), tc.wantErr)
		})
	}

	t.Run("leaf", func(t *testing.T) {
		pay := groups["pay"]
		for _, tc := range []struct {
			name, script string
			preimage     []byte
			wantErr      string
		}{
			{"key tweaked to pay", "pay", preimage, ""},
			{"key tweaked to spend", "spend", preimage, "signature not empty on failed checksig"},
			{"wrong preimage", "pay", bytes.Repeat([]byte{0x43}, 32), "OP_VERIFY failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tweaked := arkade.ComputeArkadeScriptPrivateKey(emulatorKey, arkade.ArkadeScriptHash(groups[tc.script].arkadeScript))
				requireTapscriptResult(t, fundingTx(pay.pkScript, 10_000), pay, 0, wire.MaxTxInSequenceNum-1,
					[]*btcec.PrivateKey{serverKey, tweaked}, wire.TxWitness{tc.preimage}, tc.wantErr)
			})
		}
	})
}
