package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Mirrors contracts/static_arrays.ark, computed independently of the compiler.
func expectedTotal(weights [4]int64, samples [5]int64, index, writeIndex int64) int64 {
	scale := [3]int64{1, 2, 3}
	scale[writeIndex+1] = 10
	total := samples[index]*scale[writeIndex+1] + scale[0]
	for i, weight := range weights {
		total += weight * int64(i+1)
	}
	for j, sample := range samples {
		if sample > 0 {
			total += sample * int64(j+1)
		} else {
			total -= scale[2]
		}
	}
	return total
}

func TestStaticArrays(t *testing.T) {
	contract := compileArtifact(t, "contracts/static_arrays.ark")
	serverKey := fixedPrivateKey(1)
	emulatorKey := fixedPrivateKey(2)
	ownerKey := fixedPrivateKey(4)

	// The ABI keeps one entry per source parameter, sized.
	if got := contract.ConstructorInputs[0]; got.Name != "weights" || got.Type != "int[4]" {
		t.Fatalf("constructor input 0 = %+v, want weights int[4]", got)
	}
	group := arkadeScriptGroup(t, contract, "spend")
	if !slices.Contains(group.Arkade.ASM, "OP_PUT") {
		t.Fatalf("Arkade Script does not contain OP_PUT: %v", group.Arkade.ASM)
	}
	if got := group.Arkade.Inputs[3]; got.Name != "samples" || got.Type != "int[5]" {
		t.Fatalf("Arkade Script input 3 = %+v, want samples int[5]", got)
	}

	weights := [4]int64{2, 3, 5, 7}
	// Constructor arrays expand into one placeholder per element.
	constructorValues := map[string][]byte{
		"owner": schnorr.SerializePubKey(ownerKey.PubKey()),
	}
	for i, weight := range weights {
		constructorValues[fmt.Sprintf("weights.%d", i)] = scriptInt(t, weight)
	}
	arrays := instantiateGroup(
		t, contract, "spend", constructorValues, serverKey.PubKey(), emulatorKey.PubKey(),
	)

	testCases := []struct {
		name       string
		index      int64
		writeIndex int64
		samples    [5]int64
		total      int64
		wantErr    string
	}{
		// writeIndex + 1 targets each local-array element and pins its stack order.
		{name: "first element", index: 0, writeIndex: -1, samples: [5]int64{4, 6, 8, 1, 2}},
		{name: "middle element", index: 2, writeIndex: 0, samples: [5]int64{5, -1, 7, 0, 9}},
		{name: "last element", index: 4, writeIndex: 1, samples: [5]int64{1, 2, 3, 4, 5}},
		{
			name:    "index past the declared size is rejected",
			index:   5,
			samples: [5]int64{1, 2, 3, 4, 5},
			wantErr: "OP_VERIFY failed",
		},
		{
			// A negative index isolates the lower bound check: without it,
			// OP_PICK would fail on the negative depth rather than OP_VERIFY.
			name:    "negative index fails the bound check",
			index:   -1,
			samples: [5]int64{1, 2, 3, 4, 5},
			wantErr: "OP_VERIFY failed",
		},
		{
			// Without the array upper bound, OP_PUT could overwrite an adjacent slot.
			name:       "computed write index past the array is rejected",
			index:      1,
			writeIndex: 2,
			samples:    [5]int64{1, 2, 3, 4, 5},
			wantErr:    "OP_VERIFY failed",
		},
		{
			name:       "negative computed write index fails the bound check",
			index:      1,
			writeIndex: -2,
			samples:    [5]int64{1, 2, 3, 4, 5},
			wantErr:    "OP_VERIFY failed",
		},
		{
			name:    "wrong total is rejected",
			index:   1,
			samples: [5]int64{1, 2, 3, 4, 5},
			total:   1,
			wantErr: "OP_NUMEQUALVERIFY failed",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			total := testCase.total
			if total == 0 {
				index := testCase.index
				if index < 0 || index >= int64(len(testCase.samples)) {
					index = 0
				}
				writeIndex := testCase.writeIndex
				if writeIndex < -1 || writeIndex > 1 {
					writeIndex = 0
				}
				total = expectedTotal(weights, testCase.samples, index, writeIndex)
			}

			values := map[string][]byte{
				"index":      scriptInt(t, testCase.index),
				"writeIndex": scriptInt(t, testCase.writeIndex),
				"expected":   scriptInt(t, total),
				"ownerSig":   nil,
			}
			for i, sample := range testCase.samples {
				values[fmt.Sprintf("samples.%d", i)] = scriptInt(t, sample)
			}

			deployment := fundingTx(arrays.pkScript, 10_000)
			unsigned := spendingPSBTWithWitness(
				t, deployment, arrays, 10_000, arrays.pkScript,
				arkadeScriptWitness(t, contract, group, values),
			)
			values["ownerSig"] = signArkadeSighash(t, unsigned, 0, ownerKey)
			signed := spendingPSBTWithWitness(
				t, deployment, arrays, 10_000, arrays.pkScript,
				arkadeScriptWitness(t, contract, group, values),
			)

			requireVMResult(t, signed, emulatorKey.PubKey(), testCase.wantErr)
		})
	}
}

func TestComputedLoopIterables(t *testing.T) {
	source := filepath.Join(t.TempDir(), "loops.ark")
	err := os.WriteFile(source, []byte(`
struct Point { int x; int y; }
struct Shape { Point[2] points; }
contract Loops() {
    private function values(int v) int[2] { require(v != 7); return [v, v + 1]; }
    private function points(int v) Point[2] { return [{ x: v, y: v * 2 }, { x: v + 1, y: v * 3 }]; }
    private function shape(int v) Shape { return { points: points(v) }; }
    private function at(int k) int { return k; }
    function spend(int v, int k, int expected) {
        int total = 0;
        for (i, item) in values(v) { total = total + item * (i + 1); }
        for (i, p) in points(v) { total = total + p.y - p.x * i; }
        for (i, w) in [v, 5] { total = total + w * i; }
        for (i, p) in shape(v).points { total = total + p.x * i; }
        Shape[2] shapes = [shape(v), shape(v + 2)];
        for (i, p) in shapes[at(k)].points { total = total + p.y * (i + 1) - p.x; }
        require(total == expected);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	// Each loop's terms differ when its elements or fields are read out of order, and the
	// last loop's when it reads the shape k does not select.
	total := func(v, k int64) int64 {
		return (v + (v+1)*2) + (2*v + 3*v - (v + 1)) + 5 + (v + 1) + 6*(v+2*k) - 1
	}
	for _, tc := range []struct {
		name        string
		v, k, delta int64
		wantErr     string
	}{
		{"elements in order", 4, 0, 0, ""},
		{"second shape", 4, 1, 0, ""},
		{"wrong total", 4, 0, 1, "OP_NUMEQUALVERIFY failed"},
		{"helper requirement fails", 7, 0, 0, "OP_VERIFY failed"},
		{"shape index out of range", 4, 2, 0, "OP_VERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"v": scriptInt(t, tc.v), "k": scriptInt(t, tc.k), "expected": scriptInt(t, total(tc.v, tc.k)+tc.delta)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}

// A loop whose body writes its iterable's index reads each element through the index's current value.
func TestLoopsSeeWritesToTheirIndex(t *testing.T) {
	source := filepath.Join(t.TempDir(), "index.ark")
	err := os.WriteFile(source, []byte(`
struct S { int[2] vals; }
contract Index() {
    function spend(int k, int expected) {
        S[2] local = [{ vals: [1, 2] }, { vals: [3, 4] }];
        int total = 0;
        for (j, y) in local[k].vals { total = total + y; k = k + 1; }
        require(total == expected);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	for _, tc := range []struct {
		name        string
		k, expected int64
		wantErr     string
	}{
		{"index moves between reads", 0, 1 + 4, ""},
		{"index read once before the loop", 0, 1 + 2, "OP_NUMEQUALVERIFY failed"},
		{"index moves out of range", 1, 3, "OP_VERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"k": scriptInt(t, tc.k), "expected": scriptInt(t, tc.expected)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}

// A loop reads each element when the body uses it, so a write in the body to a later element is
// seen whether the iterable's index is a runtime value or folds to a literal.
func TestLoopsSeeWritesToTheirIterable(t *testing.T) {
	source := filepath.Join(t.TempDir(), "writes.ark")
	err := os.WriteFile(source, []byte(`
struct S { int[2] vals; }
contract Writes() {
    function spend(int k, int expected) {
        S[2] local = [{ vals: [1, 2] }, { vals: [3, 4] }];
        int total = 0;
        for (j, y) in local[k].vals { local[k].vals[1] = 100; total = total + y; }
        for (j, y) in local[0 + 0].vals { local[0].vals[1] = 200; total = total + y; }
        require(total == expected);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	for _, tc := range []struct {
		name        string
		k, expected int64
		wantErr     string
	}{
		{"first struct", 0, 1 + 100 + 1 + 200, ""},
		{"second struct", 1, 3 + 100 + 1 + 200, ""},
		{"elements copied before the loop", 0, 1 + 2 + 1 + 100, "OP_NUMEQUALVERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"k": scriptInt(t, tc.k), "expected": scriptInt(t, tc.expected)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}

// A loop value used as an index reads the element the body wrote, not the one the loop started with.
func TestLoopValuesIndexWhatTheBodyWrote(t *testing.T) {
	source := filepath.Join(t.TempDir(), "alias.ark")
	err := os.WriteFile(source, []byte(`
contract Alias() {
    function spend(int x) {
        int[2] arr = [0, 0];
        int[3] other = [10, 20, 30];
        for (i, v) in arr { arr[i] = 2; require(other[v] == x); }
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	for _, tc := range []struct {
		name    string
		x       int64
		wantErr string
	}{
		{"written element", 30, ""},
		{"element before the write", 10, "OP_NUMEQUALVERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"x": scriptInt(t, tc.x)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}

// A loop whose body writes its iterable reads elements in place, yet checks its index when the
// loop starts, so a spend that reads no element still fails on a bad index.
func TestInPlaceLoopsCheckTheirIndexAtEntry(t *testing.T) {
	source := filepath.Join(t.TempDir(), "marks.ark")
	err := os.WriteFile(source, []byte(`
struct S { int[2] vals; }
contract Marks() {
    private function at(int k, int v) int { require(v != 7); return k; }
    function spend(int k, int v, int n, int expected) {
        S[2] local = [{ vals: [1, 2] }, { vals: [3, 4] }];
        int total = 0;
        for (j, y) in local[at(k, v)].vals { if (j < n) { total = total + y; local[0].vals[j] = 0; } }
        require(total == expected);
    }
}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	contract := compileArtifact(t, source)
	serverKey, emulatorKey := fixedPrivateKey(1), fixedPrivateKey(2)
	group := arkadeScriptGroup(t, contract, "spend")
	instance := instantiateGroup(t, contract, "spend", nil, serverKey.PubKey(), emulatorKey.PubKey())
	deployment := fundingTx(instance.pkScript, 10_000)
	for _, tc := range []struct {
		name              string
		k, v, n, expected int64
		wantErr           string
	}{
		{"in range, reads nothing", 1, 0, 0, 0, ""},
		{"in range, reads both", 1, 0, 2, 3 + 4, ""},
		{"out of range, reads nothing", 2, 0, 0, 0, "OP_VERIFY failed"},
		{"negative, reads nothing", -1, 0, 0, 0, "OP_VERIFY failed"},
		{"helper requirement fails, reads nothing", 0, 7, 0, 0, "OP_VERIFY failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"k": scriptInt(t, tc.k), "v": scriptInt(t, tc.v), "n": scriptInt(t, tc.n), "expected": scriptInt(t, tc.expected)}
			spend := spendingPSBTWithWitness(t, deployment, instance, 10_000, instance.pkScript, arkadeScriptWitness(t, contract, group, values))
			requireVMResult(t, spend, emulatorKey.PubKey(), tc.wantErr)
		})
	}
}
