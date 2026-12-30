package e2e

import (
	"encoding/hex"
	"maps"
	"path/filepath"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// generatedSpend lays a transaction out as a path lowered from Graph IR expects:
// the application outputs, then the extension, then the P2A anchor.
func generatedSpend(
	t *testing.T,
	prevTx *wire.MsgTx,
	group instantiatedGroup,
	outputs []*wire.TxOut,
	witness wire.TxWitness,
	packets ...extension.Packet,
) *psbt.Packet {
	t.Helper()

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: prevTx.TxHash(), Index: 0}})
	for _, output := range outputs {
		tx.AddTxOut(output)
	}
	emulatorPacket, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: 0, Script: group.arkadeScript, Witness: witness})
	if err != nil {
		t.Fatalf("emulator packet: %v", err)
	}
	extensionOutput, err := extension.Extension(append(packets, emulatorPacket)).TxOut()
	if err != nil {
		t.Fatalf("extension output: %v", err)
	}
	tx.AddTxOut(extensionOutput)
	tx.AddTxOut(&wire.TxOut{PkScript: []byte{0x51, 0x02, 0x4e, 0x73}})

	ptx, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		t.Fatalf("PSBT: %v", err)
	}
	ptx.Inputs[0].WitnessUtxo = prevTx.TxOut[0]
	if err := txutils.SetArkPsbtField(ptx, 0, arkade.PrevArkTxField, *prevTx); err != nil {
		t.Fatalf("previous Ark transaction: %v", err)
	}
	ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{group.tapLeafScript}
	return ptx
}

// The contract is the reviewed output of the Graph IR lowering (packages/compiler-ir/test/golden/mint),
// so these cases hold the generator's supply checks to the real VM.
func TestGeneratedSupplyPaths(t *testing.T) {
	contract := compileArtifact(t, filepath.Join("..", "..", "packages", "compiler-ir", "test", "golden", "mint", "Minter.ark"))
	serverKey, emulatorKey, issuerKey := fixedPrivateKey(1), fixedPrivateKey(2), fixedPrivateKey(3)
	constructor := map[string][]byte{"issuer": schnorr.SerializePubKey(issuerKey.PubKey())}
	holderKey, err := hex.DecodeString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatal(err)
	}
	holder := p2trTo(holderKey)

	// The graph names assets by display-order txid; the lowering reverses them for the script.
	assetId := func(display string, index uint16) asset.AssetId {
		txid, err := chainhash.NewHashFromStr(display)
		if err != nil {
			t.Fatal(err)
		}
		return asset.AssetId{Txid: *txid, Index: index}
	}
	ctrl := assetId("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 0)
	old := assetId("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", 3)
	other := asset.AssetId{Txid: chainhash.Hash{7}, Index: 1}
	local := func(vout uint16, amount uint64) asset.AssetOutput {
		return asset.AssetOutput{Type: asset.AssetOutputTypeLocal, Vout: vout, Amount: amount}
	}
	spent := func(amount uint64) []asset.AssetInput {
		return []asset.AssetInput{{Type: asset.AssetInputTypeLocal, Vin: 0, Amount: amount}}
	}
	byId := func(id asset.AssetId) *asset.AssetRef {
		ref, err := asset.NewAssetRefFromId(id)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	byGroup := func(index uint16) *asset.AssetRef {
		ref, err := asset.NewAssetRefFromGroupIndex(index)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	keptCtrl := asset.AssetGroup{AssetId: &ctrl, Inputs: spent(1), Outputs: []asset.AssetOutput{local(0, 1)}}
	issue := func(control *asset.AssetRef, vout uint16, amount uint64) asset.AssetGroup {
		return asset.AssetGroup{ControlAsset: control, Outputs: []asset.AssetOutput{local(vout, amount)}}
	}

	type spend struct {
		name    string
		kept    int64
		paid    int
		packet  asset.Packet
		witness map[string]int64
		wantErr string
	}
	for function, cases := range map[string][]spend{
		"mint": {
			{"issues under the control asset", 9670, 1, asset.Packet{keptCtrl, issue(byId(ctrl), 1, 1000)}, map[string]int64{"studioIssue0": 1}, ""},
			{"issue listed first", 9670, 1, asset.Packet{issue(byId(ctrl), 1, 1000), keptCtrl}, map[string]int64{"studioIssue0": 0}, ""},
			{"names the control group as the issue", 9670, 1, asset.Packet{keptCtrl, issue(byId(ctrl), 1, 1000)}, map[string]int64{"studioIssue0": 0}, "OP_VERIFY failed"},
			{"issues one unit short", 9670, 1, asset.Packet{keptCtrl, issue(byId(ctrl), 1, 999)}, map[string]int64{"studioIssue0": 1}, "OP_NUMEQUALVERIFY failed"},
			{"issues under another control asset", 9670, 1, asset.Packet{keptCtrl, issue(byId(other), 1, 1000)}, map[string]int64{"studioIssue0": 1}, "false stack entry"},
			{"issues without a control asset", 9670, 1, asset.Packet{keptCtrl, issue(nil, 1, 1000)}, map[string]int64{"studioIssue0": 1}, "false stack entry"},
			{"moves an existing asset instead", 9670, 1, asset.Packet{keptCtrl, {AssetId: &other, Outputs: []asset.AssetOutput{local(1, 1000)}}}, map[string]int64{"studioIssue0": 1}, "OP_EQUALVERIFY failed"},
			{"adds a third group", 9670, 1, asset.Packet{keptCtrl, issue(byId(ctrl), 1, 1000), issue(nil, 1, 5)}, map[string]int64{"studioIssue0": 1}, "OP_NUMEQUALVERIFY failed"},
		},
		"burn": {
			{"burns the declared units", 10000, 0, asset.Packet{{AssetId: &old, Inputs: spent(1000), Outputs: []asset.AssetOutput{local(0, 600)}}}, nil, ""},
			{"keeps every unit", 10000, 0, asset.Packet{{AssetId: &old, Inputs: spent(1000), Outputs: []asset.AssetOutput{local(0, 1000)}}}, nil, "OP_NUMEQUALVERIFY failed"},
			{"burns more than declared", 10000, 0, asset.Packet{{AssetId: &old, Inputs: spent(1000), Outputs: []asset.AssetOutput{local(0, 599)}}}, nil, "OP_NUMEQUALVERIFY failed"},
		},
		"reissue": {
			{"adds the declared units", 9670, 1, asset.Packet{keptCtrl, {AssetId: &old, Outputs: []asset.AssetOutput{local(1, 500)}}}, nil, ""},
			{"adds one unit more", 9670, 1, asset.Packet{keptCtrl, {AssetId: &old, Outputs: []asset.AssetOutput{local(1, 501)}}}, nil, "OP_NUMEQUALVERIFY failed"},
			{"issues a new asset instead", 9670, 1, asset.Packet{keptCtrl, issue(byId(ctrl), 1, 500)}, nil, "OP_VERIFY failed"},
		},
		"pair": {
			{"issues an asset and one it controls", 9340, 2, asset.Packet{issue(nil, 1, 1), issue(byGroup(0), 2, 21)}, map[string]int64{"studioIssue0": 0, "studioIssue1": 1}, ""},
			{"names one group twice", 9340, 2, asset.Packet{issue(nil, 1, 1), issue(byGroup(0), 2, 21)}, map[string]int64{"studioIssue0": 0, "studioIssue1": 0}, "OP_VERIFY failed"},
			{"second issue controlled by another asset", 9340, 2, asset.Packet{issue(nil, 1, 1), issue(byId(other), 2, 21)}, map[string]int64{"studioIssue0": 0, "studioIssue1": 1}, "OP_VERIFY failed"},
			{"first issue has a control asset", 9340, 2, asset.Packet{issue(byId(other), 1, 1), issue(byGroup(0), 2, 21)}, map[string]int64{"studioIssue0": 0, "studioIssue1": 1}, "OP_VERIFY failed"},
		},
	} {
		group := arkadeScriptGroup(t, contract, function)
		instance := instantiateGroup(t, contract, function, constructor, serverKey.PubKey(), emulatorKey.PubKey())
		deployment := fundingTx(instance.pkScript, 10_000)
		for _, tc := range cases {
			t.Run(function+"/"+tc.name, func(t *testing.T) {
				outputs := []*wire.TxOut{{Value: tc.kept, PkScript: instance.pkScript}}
				for range tc.paid {
					outputs = append(outputs, &wire.TxOut{Value: 330, PkScript: holder})
				}
				values := maps.Clone(constructor)
				values["issuerSig"] = nil
				for name, position := range tc.witness {
					values[name] = scriptInt(t, position)
				}
				build := func() *psbt.Packet {
					return generatedSpend(t, deployment, instance, outputs,
						arkadeScriptWitness(t, contract, group, values), extension.Packet(tc.packet))
				}
				values["issuerSig"] = signArkadeSighash(t, build(), 0, issuerKey)
				requireVMResult(t, build(), emulatorKey.PubKey(), tc.wantErr)
			})
		}
	}
}

// The renewal path is the reviewed output of the Graph IR lowering (packages/compiler-ir/test/golden/renewable).
func TestGeneratedRenewalPath(t *testing.T) {
	contract := compileArtifact(t, filepath.Join("..", "..", "packages", "compiler-ir", "test", "golden", "renewable", "Keeper.ark"))
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	constructor := map[string][]byte{"owner": schnorr.SerializePubKey(fixedPublicKey(3))}
	group := arkadeScriptGroup(t, contract, "renew")
	instance := instantiateGroup(t, contract, "renew", constructor, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	// The window before the first expiry opened in 1970; the one before the second never does.
	const open, never = 7200, 9223372036854775807
	register := `{"type":"register","onchain_output_indexes":[]}`
	for _, tc := range []struct {
		name         string
		vin          int
		amount       int64
		changeScript bool
		expiry       int64
		message      string
		wantErr      string
	}{
		{"in the window", 1, 9_900, false, open, register, ""},
		{"too early", 1, 9_900, false, never, register, "OP_VERIFY failed"},
		{"not a registration", 1, 9_900, false, open, `{"type":"delete","onchain_output_indexes":[]}`, "OP_EQUALVERIFY failed"},
		{"onchain output", 1, 9_900, false, open, `{"type":"register","onchain_output_indexes":[0]}`, "OP_EQUALVERIFY failed"},
		{"another script", 1, 9_900, true, open, register, "does not preserve source script"},
		{"fee above its bound", 1, 9_899, false, open, register, "false stack entry"},
		{"first input", 0, 9_900, false, open, register, "output index out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outputScript := instance.pkScript
			if tc.changeScript {
				outputScript = p2trScript(t, []byte{0x51})
			}
			ptx := spendingPSBTAt(t, deployment, instance, tc.vin, 0,
				[]*wire.TxOut{{Value: tc.amount, PkScript: outputScript}},
				arkadeScriptWitness(t, contract, group, nil))
			requireVMResult(t, ptx, emulatorKey.PubKey(), tc.wantErr,
				arkade.WithExpiry(tc.expiry), arkade.WithIntentMessage(tc.message))
		})
	}
}
