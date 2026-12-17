package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/btcsuite/btcd/chainhash/v2"
)

func TestGroupInputAndOutputRecords(t *testing.T) {
	source := filepath.Join(t.TempDir(), "group_records.ark")
	err := os.WriteFile(source, []byte(`
contract GroupRecords() {
    function spend(AssetGroup g, int j, int amount, int kind, int index) {
        require(g.inputs[j].amount == amount);
        require(g.inputs[j].type == kind);
        require(g.inputs[j].index == index);
        require(g.outputs[0].index == 1);
        require(g.outputs[0].type == 1);
        require(g.outputs[0].amount == amount);
    }
    function bound(AssetGroup g, int j, int amount, int kind, int index) {
        let record = g.inputs[j];
        let out = g.outputs[0];
        require(record.amount == amount);
        require(record.type == kind);
        require(record.index == index);
        require(out.index == 1);
        require(out.type == 1);
        require(out.amount == amount);
        require(record == g.inputs[j]);
    }
    function source(AssetGroup g, bytes32 txid) {
        require(g.inputs[0].txid == txid);
    }
    function guarded(AssetGroup g, bytes32 txid) {
        require(g.inputs[0].type == 1 || g.inputs[0].txid == txid);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)

	local, intent := asset.AssetId{Txid: chainhash.Hash{4}, Index: 3}, asset.AssetId{Txid: chainhash.Hash{5}, Index: 0}
	burnt := asset.AssetId{Txid: chainhash.Hash{6}, Index: 0}
	// A group's inputs share one type, so each kind gets its own group. The third burns a unit,
	// so its input and output amounts differ.
	packet := asset.Packet{
		{
			AssetId: &local,
			Inputs:  []asset.AssetInput{{Type: asset.AssetInputTypeLocal, Vin: 0, Amount: 7}},
			Outputs: []asset.AssetOutput{{Type: asset.AssetOutputTypeLocal, Vout: 1, Amount: 7}},
		},
		{
			AssetId: &intent,
			Inputs:  []asset.AssetInput{{Type: asset.AssetInputTypeIntent, Txid: chainhash.Hash{8}, Vin: 3, Amount: 11}},
			Outputs: []asset.AssetOutput{{Type: asset.AssetOutputTypeLocal, Vout: 1, Amount: 11}},
		},
		{
			AssetId: &burnt,
			Inputs:  []asset.AssetInput{{Type: asset.AssetInputTypeIntent, Txid: chainhash.Hash{8}, Vin: 3, Amount: 12}},
			Outputs: []asset.AssetOutput{{Type: asset.AssetOutputTypeLocal, Vout: 1, Amount: 11}},
		},
	}
	sourceGroup := arkadeScriptGroup(t, contract, "source")
	sourceInstance := instantiateGroup(t, contract, "source", nil, serverKey.PubKey(), emulatorKey.PubKey())
	sourceDeployment := fundingTx(sourceInstance.pkScript, 10_000)
	for _, tc := range []struct {
		name    string
		g       int64
		txid    chainhash.Hash
		wantErr string
	}{
		{"intent txid", 1, chainhash.Hash{8}, ""},
		{"wrong txid", 1, chainhash.Hash{9}, "false stack entry"},
		{"local input has no txid", 0, chainhash.Hash{8}, "OP_EQUALVERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"g": scriptInt(t, tc.g), "txid": tc.txid[:]}
			spend := spendingPSBTWithWitness(t, sourceDeployment, sourceInstance, 10_000, sourceInstance.pkScript,
				arkadeScriptWitness(t, contract, sourceGroup, values), extension.Packet(packet))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
	guarded := arkadeScriptGroup(t, contract, "guarded")
	guardedInstance := instantiateGroup(t, contract, "guarded", nil, serverKey.PubKey(), emulatorKey.PubKey())
	guardedDeployment := fundingTx(guardedInstance.pkScript, 10_000)
	for _, tc := range []struct {
		name    string
		g       int64
		txid    chainhash.Hash
		wantErr string
	}{
		{"guarded local input", 0, chainhash.Hash{}, ""},
		{"guarded intent input", 1, chainhash.Hash{8}, ""},
		{"guarded wrong txid", 1, chainhash.Hash{9}, "false stack entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"g": scriptInt(t, tc.g), "txid": tc.txid[:]}
			spend := spendingPSBTWithWitness(t, guardedDeployment, guardedInstance, 10_000, guardedInstance.pkScript,
				arkadeScriptWitness(t, contract, guarded, values), extension.Packet(packet))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
	// Field reads and a bound record read the same fields of either input kind.
	for _, function := range []string{"spend", "bound"} {
		group := arkadeScriptGroup(t, contract, function)
		instance := instantiateGroup(t, contract, function, nil, serverKey.PubKey(), emulatorKey.PubKey())
		deployment := fundingTx(instance.pkScript, 10_000)
		for _, tc := range []struct {
			name                      string
			g, j, amount, kind, index int64
			wantErr                   string
		}{
			{"local input", 0, 0, 7, 1, 0, ""},
			{"intent input", 1, 0, 11, 2, 3, ""},
			{"wrong amount", 1, 0, 7, 2, 3, "OP_NUMEQUALVERIFY failed"},
			{"wrong input amount", 2, 0, 11, 2, 3, "OP_NUMEQUALVERIFY failed"},
			{"wrong output amount", 2, 0, 12, 2, 3, "OP_NUMEQUALVERIFY failed"},
			{"wrong type", 0, 0, 7, 2, 0, "OP_NUMEQUALVERIFY failed"},
			{"wrong index", 1, 0, 11, 2, 0, "OP_NUMEQUALVERIFY failed"},
			{"input out of range", 0, 1, 7, 1, 0, "input index out of range"},
		} {
			t.Run(function+"/"+tc.name, func(t *testing.T) {
				values := map[string][]byte{
					"g": scriptInt(t, tc.g), "j": scriptInt(t, tc.j), "amount": scriptInt(t, tc.amount),
					"kind": scriptInt(t, tc.kind), "index": scriptInt(t, tc.index),
				}
				spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript,
					arkadeScriptWitness(t, contract, group, values), extension.Packet(packet))
				requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
			})
		}
	}
}
