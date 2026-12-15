package e2e

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type hirVector struct {
	Artifact    int
	Source      string
	Function    string
	Constructor map[string]string
	Witness     map[string]string
	Locktime    uint32 `json:",string"`
	InputValue  int64  `json:",string"`
	Outputs     []string
	Accept      bool
}

// hirKey is the test key `n` of the HIR interpreter's vectors.
func hirKey(n int) byte {
	return byte(10 + n)
}

// TestHIRInterpreterMatchesVM spends each compiled Arkade Script function the HIR interpreter
// ran, with the inputs it ran on, and requires the VM to accept exactly when it did.
func TestHIRInterpreterMatchesVM(t *testing.T) {
	path := os.Getenv("HIR_VECTORS")
	if path == "" {
		t.Skip("HIR_VECTORS is not set")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<26)
	var header struct{ Artifacts []artifact }
	if !lines.Scan() {
		t.Fatal("no vectors")
	}
	if err := json.Unmarshal(lines.Bytes(), &header); err != nil {
		t.Fatal(err)
	}
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	count := 0
	for ; lines.Scan(); count++ {
		var vector hirVector
		if err := json.Unmarshal(lines.Bytes(), &vector); err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%s/%s/%d", vector.Source, vector.Function, count)
		t.Run(name, func(t *testing.T) {
			contract := header.Artifacts[vector.Artifact]
			constructor, _ := hirItems(t, vector.Constructor)
			instance := instantiateGroup(t, contract, vector.Function, constructor, serverKey.PubKey(), emulatorKey.PubKey())
			group := arkadeScriptGroup(t, contract, vector.Function)
			deployment := fundingTx(instance.pkScript, vector.InputValue)
			outputs := make([]*wire.TxOut, len(vector.Outputs))
			for index, value := range vector.Outputs {
				amount, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				outputs[index] = &wire.TxOut{Value: amount, PkScript: instance.pkScript}
			}
			spending := func(witness map[string][]byte) *psbt.Packet {
				return spendingPSBTOutputs(t, deployment, instance, vector.Locktime, outputs, arkadeScriptWitness(t, contract, group, witness))
			}
			witness, signers := hirItems(t, vector.Witness)
			unsigned := spending(witness)
			for input, spelled := range signers {
				parts := strings.Split(spelled, ":")
				key, err := strconv.Atoi(parts[1])
				if err != nil {
					t.Fatal(err)
				}
				if len(parts) == 3 {
					message, err := hex.DecodeString(strings.TrimPrefix(parts[2], "0x"))
					if err != nil {
						t.Fatal(err)
					}
					witness[input] = signBIP340(t, fixedPrivateKey(hirKey(key)), message)
				} else {
					witness[input] = signArkadeSighash(t, unsigned, 0, fixedPrivateKey(hirKey(key)))
				}
			}
			_, err := executeArkadeScripts(spending(witness), emulatorKey.PubKey())
			if vector.Accept && err != nil {
				t.Errorf("the VM rejected, the interpreter accepted: %v\n%s", err, lines.Text())
			}
			if !vector.Accept && err == nil {
				t.Errorf("the VM accepted, the interpreter rejected\n%s", lines.Text())
			}
		})
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no vectors")
	}
}

// hirItems decodes each spelled stack item: 0x-prefixed bytes, `key:n` for test key n's
// x-only key, or `sig:n` and `sig:n:message` for a signature the caller makes, left empty here
// and returned by input name.
func hirItems(t *testing.T, spelled map[string]string) (map[string][]byte, map[string]string) {
	t.Helper()
	items := make(map[string][]byte, len(spelled))
	signers := map[string]string{}
	for name, item := range spelled {
		switch {
		case strings.HasPrefix(item, "0x"):
			data, err := hex.DecodeString(item[2:])
			if err != nil {
				t.Fatal(err)
			}
			items[name] = data
		case strings.HasPrefix(item, "key:"):
			key, err := strconv.Atoi(item[4:])
			if err != nil {
				t.Fatal(err)
			}
			items[name] = schnorr.SerializePubKey(fixedPublicKey(hirKey(key)))
		case strings.HasPrefix(item, "sig:"):
			items[name] = nil
			signers[name] = item
		default:
			t.Fatalf("unknown item %q", item)
		}
	}
	return items, signers
}
