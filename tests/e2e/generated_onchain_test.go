package e2e

import (
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// The contracts are reviewed outputs of the Graph IR lowering (packages/compiler-ir/test/golden).
// An onchain spend carries the extension output and no anchor, and has no expiry to read.
func TestGeneratedOnchainPath(t *testing.T) {
	golden := func(parts ...string) artifact {
		return compileArtifact(t, filepath.Join(append([]string{"..", "..", "packages", "compiler-ir", "test", "golden"}, parts...)...))
	}
	serverKey, emulatorKey, signerKey := fixedPrivateKey(1), fixedPrivateKey(2), fixedPrivateKey(3)
	signer := schnorr.SerializePubKey(signerKey.PubKey())
	payeeKey, err := hex.DecodeString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatal(err)
	}
	txid, err := chainhash.NewHashFromStr("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	token := asset.AssetId{Txid: *txid, Index: 3}
	moved := func(amounts ...uint64) extension.Packet {
		outputs := make([]asset.AssetOutput, len(amounts))
		for vout, amount := range amounts {
			outputs[vout] = asset.AssetOutput{Type: asset.AssetOutputTypeLocal, Vout: uint16(vout), Amount: amount}
		}
		inputs := []asset.AssetInput{{Type: asset.AssetInputTypeLocal, Vin: 0, Amount: 1000}}
		return extension.Packet(asset.Packet{{AssetId: &token, Inputs: inputs, Outputs: outputs}})
	}

	for _, tc := range []struct {
		name     string
		contract artifact
		function string
		key      string
		witness  string
		kept     int64
		paid     bool
		anchored bool
		packet   extension.Packet
		wantErr  string
	}{
		{"onchain path, extension and no anchor", golden("onchain", "OnchainVault.ark"), "pay", "owner", "ownerSig", 9_170, true, false, moved(600, 400), ""},
		{"onchain path with an anchor", golden("onchain", "OnchainVault.ark"), "pay", "owner", "ownerSig", 9_170, true, true, moved(600, 400), "OP_NUMEQUALVERIFY failed"},
		{"onchain path with a smaller fee", golden("onchain", "OnchainVault.ark"), "pay", "owner", "ownerSig", 9_171, true, false, moved(600, 400), "OP_NUMEQUALVERIFY failed"},
		{"onchain path with another split", golden("onchain", "OnchainVault.ark"), "pay", "owner", "ownerSig", 9_170, true, false, moved(599, 401), "OP_NUMEQUALVERIFY failed"},
		{"offchain path with its anchor", golden("mint", "Minter.ark"), "burn", "issuer", "issuerSig", 10_000, false, true, moved(600), ""},
		{"offchain path without an anchor", golden("mint", "Minter.ark"), "burn", "issuer", "issuerSig", 10_000, false, false, moved(600), "OP_NUMEQUALVERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			constructor := map[string][]byte{tc.key: signer}
			group := arkadeScriptGroup(t, tc.contract, tc.function)
			instance := instantiateGroup(t, tc.contract, tc.function, constructor, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10_000)
			outputs := []*wire.TxOut{{Value: tc.kept, PkScript: instance.pkScript}}
			if tc.paid {
				outputs = append(outputs, &wire.TxOut{Value: 330, PkScript: p2trTo(payeeKey)})
			}
			values := map[string][]byte{tc.key: signer, tc.witness: nil}
			build := func() *psbt.Packet {
				witness := arkadeScriptWitness(t, tc.contract, group, values)
				if tc.anchored {
					return generatedSpend(t, deployment, instance, outputs, witness, tc.packet)
				}
				return spendingPSBTOutputs(t, deployment, instance, 0, outputs, witness, tc.packet)
			}
			values[tc.witness] = signArkadeSighash(t, build(), 0, signerKey)
			requireVMResult(t, build(), emulatorKey.PubKey(), tc.wantErr)
		})
	}
}
