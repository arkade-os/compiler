package runner

import "testing"

func TestRunReportsTheVerifyThatFailed(t *testing.T) {
	// <limit> OP_LESSTHAN OP_VERIFY OP_1, with the witness as the left operand.
	script, err := Load([]string{"<limit>", "OP_LESSTHAN", "OP_VERIFY", "OP_1"}, map[string][]byte{"limit": {5}})
	if err != nil {
		t.Fatal(err)
	}
	if failure := script.Run([][]byte{{4}}); failure != nil {
		t.Fatalf("4 < 5 failed: %+v", failure)
	}
	failure := script.Run([][]byte{{6}})
	if failure == nil || !failure.Verify || failure.Instruction == nil || *failure.Instruction != 2 {
		t.Fatalf("6 < 5: %+v", failure)
	}
	// An empty stack fails OP_LESSTHAN, which is no verify.
	if failure := script.Run(nil); failure == nil || failure.Verify {
		t.Fatalf("no witness: %+v", failure)
	}
	if _, err := Load([]string{"<missing>"}, nil); err == nil {
		t.Fatal("a placeholder without a value loaded")
	}
}
