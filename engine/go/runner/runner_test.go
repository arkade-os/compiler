package runner

import (
	"testing"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/txscript/v2"
)

func TestOnlyAVerifyErrorAtTheExpectedCheckPasses(t *testing.T) {
	message := "negative rate"
	test := Test{Fails: &message, Checks: []Check{{At: 1, Message: message}}}
	script := []byte{txscript.OP_0, txscript.OP_VERIFY}
	failure := func(code txscript.ErrorCode, position int) error {
		return &arkade.ExecutionError{Position: position, Err: txscript.Error{ErrorCode: code}}
	}

	for _, tc := range []struct {
		name string
		err  error
		pass bool
	}{
		{"verify at the check", failure(txscript.ErrVerify, 1), true},
		{"other error at the check", failure(txscript.ErrInvalidStackOperation, 1), false},
		{"verify elsewhere", failure(txscript.ErrVerify, 0), false},
		{"success", nil, false},
	} {
		if got := passed(test, script, tc.err); got != tc.pass {
			t.Errorf("%s: passed = %v, want %v", tc.name, got, tc.pass)
		}
	}
}
