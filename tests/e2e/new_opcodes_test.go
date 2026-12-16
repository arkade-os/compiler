package e2e

import (
	"fmt"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

func TestTunnel(t *testing.T) {
	contract := compileArtifact(t, "contracts/new_opcodes.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	id := asset.AssetId{Txid: chainhash.Hash{4}, Index: 3}
	for _, test := range []struct {
		name         string
		function     string
		amount       int64
		assets       uint64
		gidx         int64
		outputIndex  int64
		changeScript bool
		wantErr      string
	}{
		{name: "all preserved", function: "all", amount: 10000, assets: 7},
		{name: "value mismatch", function: "all", amount: 9999, assets: 7, wantErr: "does not preserve source value"},
		{name: "asset mismatch", function: "all", amount: 10000, assets: 6, wantErr: "does not preserve source assets"},
		{name: "script mismatch", function: "all", amount: 10000, assets: 7, changeScript: true, wantErr: "does not preserve source script"},
		{name: "negative index", function: "all", amount: 10000, assets: 7, outputIndex: -1, wantErr: "output index out of range"},
		{name: "bound and helper exceptions", function: "except", amount: 10000, assets: 6, gidx: 3},
		{name: "wrong exception", function: "except", amount: 10000, assets: 6, gidx: 2, wantErr: "does not preserve source assets"},
		{name: "native exception", function: "native", amount: 10000, assets: 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			group := arkadeScriptGroup(t, contract, test.function)
			instance := instantiateGroup(t, contract, test.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10000)
			packet := asset.Packet{{
				AssetId: &id,
				Inputs:  []asset.AssetInput{{Type: asset.AssetInputTypeLocal, Vin: 0, Amount: 7}},
				Outputs: []asset.AssetOutput{{Type: asset.AssetOutputTypeLocal, Vout: 0, Amount: test.assets}},
			}}
			values := map[string][]byte{
				"outputIndex":    scriptInt(t, test.outputIndex),
				"exception.txid": id.Txid[:],
				"exception.gidx": scriptInt(t, test.gidx),
			}
			outputScript := instance.pkScript
			if test.changeScript {
				outputScript = p2trScript(t, []byte{0x51})
			}
			ptx := spendingPSBTWithWitness(t, deployment, instance, test.amount, outputScript,
				arkadeScriptWitness(t, contract, group, values), packet)
			requireVMResult(t, ptx, emulatorKey.PubKey(), test.wantErr)
		})
	}
}

func TestOpcodeExecutionContext(t *testing.T) {
	contract := compileArtifact(t, "contracts/new_opcodes.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	message := arkade.WithIntentMessage(`{"type":"register","expire_at":0,"enabled":false,"empty":"","items":[7]}`)
	for _, test := range []struct {
		name     string
		function string
		inputs   map[string][]byte
		options  []arkade.ExecuteOption
		wantErr  string
	}{
		{name: "expiry", function: "expiry", inputs: map[string][]byte{"expected": scriptInt(t, 123456)}, options: []arkade.ExecuteOption{arkade.WithExpiry(123456)}},
		{name: "missing expiry", function: "expiry", inputs: map[string][]byte{"expected": scriptInt(t, 123456)}, wantErr: "expiry not set"},
		{name: "past clock", function: "clock", inputs: map[string][]byte{"deadline": scriptInt(t, 0)}},
		{name: "future clock", function: "clock", inputs: map[string][]byte{"deadline": scriptInt(t, 9223372036854775807)}, wantErr: "OP_VERIFY failed"},
		{name: "negative clock", function: "clock", inputs: map[string][]byte{"deadline": scriptInt(t, -1)}, wantErr: "negative timestamp"},
		{name: "proof fields including false zero and empty", function: "proof", options: []arkade.ExecuteOption{message}},
		{name: "missing proof", function: "proof", wantErr: "OP_VERIFY failed"},
		{name: "missing type", function: "proof", options: []arkade.ExecuteOption{arkade.WithIntentMessage(`{"expire_at":0,"enabled":false,"empty":"","items":[7]}`)}, wantErr: "OP_VERIFY failed"},
		{name: "missing field", function: "proof", options: []arkade.ExecuteOption{arkade.WithIntentMessage(`{"type":"register"}`)}, wantErr: "OP_VERIFY failed"},
		{name: "fractional field", function: "proof", options: []arkade.ExecuteOption{arkade.WithIntentMessage(`{"type":"register","expire_at":0.5,"enabled":false,"empty":"","items":[7]}`)}, wantErr: "OP_VERIFY failed"},
		{name: "null field", function: "proof", options: []arkade.ExecuteOption{arkade.WithIntentMessage(`{"type":"register","expire_at":null,"enabled":false,"empty":"","items":[7]}`)}, wantErr: "OP_VERIFY failed"},
		{name: "has without context", function: "noProof"},
		{name: "has with context", function: "noProof", options: []arkade.ExecuteOption{message}, wantErr: "false stack entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			group := arkadeScriptGroup(t, contract, test.function)
			instance := instantiateGroup(t, contract, test.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10000)
			ptx := spendingPSBTWithWitness(t, deployment, instance, 10000, instance.pkScript,
				arkadeScriptWitness(t, contract, group, test.inputs))
			requireVMResult(t, ptx, emulatorKey.PubKey(), test.wantErr, test.options...)
		})
	}
}

func TestRenew(t *testing.T) {
	contract := compileArtifact(t, "contracts/new_opcodes.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	// The window before the first expiry opened in 1970; the one before the second never does.
	const open, never = 86400, 9223372036854775807
	register := `{"type":"register","onchain_output_indexes":[]}`
	for _, test := range []struct {
		name         string
		function     string
		vin          int
		amount       int64
		changeScript bool
		expiry       int64
		message      string
		wantErr      string
	}{
		{name: "in the window", function: "renew", vin: 1, amount: 10000, expiry: open, message: register},
		{name: "too early", function: "renew", vin: 1, amount: 10000, expiry: never, message: register, wantErr: "OP_VERIFY failed"},
		{name: "not a registration", function: "renew", vin: 1, amount: 10000, expiry: open, message: `{"type":"delete","onchain_output_indexes":[]}`, wantErr: "OP_EQUALVERIFY failed"},
		{name: "onchain output", function: "renew", vin: 1, amount: 10000, expiry: open, message: `{"type":"register","onchain_output_indexes":[0]}`, wantErr: "OP_EQUALVERIFY failed"},
		{name: "missing field", function: "renew", vin: 1, amount: 10000, expiry: open, message: `{"type":"register"}`, wantErr: "OP_VERIFY failed"},
		{name: "missing proof", function: "renew", vin: 1, amount: 10000, expiry: open, wantErr: "OP_VERIFY failed"},
		{name: "value mismatch", function: "renew", vin: 1, amount: 9999, expiry: open, message: register, wantErr: "does not preserve source value"},
		{name: "script mismatch", function: "renew", vin: 1, amount: 10000, changeScript: true, expiry: open, message: register, wantErr: "does not preserve source script"},
		{name: "first input", function: "renew", vin: 0, amount: 10000, expiry: open, message: register, wantErr: "output index out of range"},
		{name: "fee within its bound", function: "renewForFee", vin: 1, amount: 9900, expiry: open, message: register},
		{name: "fee above its bound", function: "renewForFee", vin: 1, amount: 9899, expiry: open, message: register, wantErr: "false stack entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			group := arkadeScriptGroup(t, contract, test.function)
			instance := instantiateGroup(t, contract, test.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10000)
			outputScript := instance.pkScript
			if test.changeScript {
				outputScript = p2trScript(t, []byte{0x51})
			}
			ptx := spendingPSBTAt(t, deployment, instance, test.vin, 0,
				[]*wire.TxOut{{Value: test.amount, PkScript: outputScript}},
				arkadeScriptWitness(t, contract, group, nil))
			options := []arkade.ExecuteOption{arkade.WithExpiry(test.expiry)}
			if test.message != "" {
				options = append(options, arkade.WithIntentMessage(test.message))
			}
			requireVMResult(t, ptx, emulatorKey.PubKey(), test.wantErr, options...)
		})
	}
}

func TestECPairing(t *testing.T) {
	contract := compileArtifact(t, "contracts/new_opcodes.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	_, _, g1, g2 := bn254.Generators()
	var negG1 bn254.G1Affine
	negG1.Neg(&g1)
	coordinate := func(element fp.Element) []byte {
		bytes := element.Bytes()
		return scriptPositiveBigInt(t, bytes[:])
	}
	// e(first, G2) * e(second, G2) == 1 exactly when second == -first.
	pairs := func(prefix string, first, second bn254.G1Affine) map[string][]byte {
		inputs := map[string][]byte{}
		for i, point := range []bn254.G1Affine{first, second} {
			inputs[fmt.Sprintf("%sg1.%d.x", prefix, i)] = coordinate(point.X)
			inputs[fmt.Sprintf("%sg1.%d.y", prefix, i)] = coordinate(point.Y)
			inputs[fmt.Sprintf("%sg2.%d.xC1", prefix, i)] = coordinate(g2.X.A1)
			inputs[fmt.Sprintf("%sg2.%d.xC0", prefix, i)] = coordinate(g2.X.A0)
			inputs[fmt.Sprintf("%sg2.%d.yC1", prefix, i)] = coordinate(g2.Y.A1)
			inputs[fmt.Sprintf("%sg2.%d.yC0", prefix, i)] = coordinate(g2.Y.A0)
		}
		return inputs
	}
	// Only proof `balanced` pairs to one, so a spend passes exactly when `index` selects it.
	proofs := func(index, balanced int) map[string][]byte {
		inputs := map[string][]byte{"index": scriptInt(t, int64(index))}
		for i := range 2 {
			second := g1
			if i == balanced {
				second = negG1
			}
			for name, value := range pairs(fmt.Sprintf("proofs.%d.", i), g1, second) {
				inputs[name] = value
			}
		}
		return inputs
	}
	for _, test := range []struct {
		name     string
		function string
		inputs   map[string][]byte
		wantErr  string
	}{
		{name: "balanced pairs", function: "pairing", inputs: pairs("", g1, negG1)},
		{name: "unbalanced pairs", function: "pairing", inputs: pairs("", g1, g1), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "computed balanced pairs", function: "computedPairing", inputs: pairs("", g1, negG1)},
		{name: "computed unbalanced pairs", function: "computedPairing", inputs: pairs("", g1, g1), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "literal balanced pairs", function: "literalPairing", inputs: pairs("", g1, negG1)},
		{name: "literal unbalanced pairs", function: "literalPairing", inputs: pairs("", g1, g1), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "selected balanced proof", function: "pairingProof", inputs: proofs(1, 1)},
		{name: "selected unbalanced proof", function: "pairingProof", inputs: proofs(1, 0), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "first balanced proof", function: "pairingProof", inputs: proofs(0, 0)},
		{name: "first unbalanced proof", function: "pairingProof", inputs: proofs(0, 1), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "computed index balanced proof", function: "computedProof", inputs: proofs(1, 1)},
		{name: "computed index unbalanced proof", function: "computedProof", inputs: proofs(1, 0), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "computed index first balanced proof", function: "computedProof", inputs: proofs(0, 0)},
		{name: "computed index first unbalanced proof", function: "computedProof", inputs: proofs(0, 1), wantErr: "OP_ECPAIRING OP_VERIFY failed"},
		{name: "computed index out of range", function: "computedProof", inputs: proofs(2, 0), wantErr: "OP_VERIFY failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			group := arkadeScriptGroup(t, contract, test.function)
			instance := instantiateGroup(t, contract, test.function, nil, serverKey.PubKey(), emulatorKey.PubKey())
			deployment := fundingTx(instance.pkScript, 10000)
			ptx := spendingPSBTWithWitness(t, deployment, instance, 10000, instance.pkScript,
				arkadeScriptWitness(t, contract, group, test.inputs))
			requireVMResult(t, ptx, emulatorKey.PubKey(), test.wantErr)
		})
	}
}
