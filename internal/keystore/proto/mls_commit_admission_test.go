package proto

import "testing"

func TestMLSCommitAdmissionCanonicalGolden(t *testing.T) {
	got := MLSCommitAdmissionCanonical("33333333-3333-4333-8333-333333333333", 7,
		"66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925", MLSCommitAdmission{AdmittedAt: 1758240300, ServerKeyVersion: 2})
	want := "dragpass.chat.commit.admission|1|33333333-3333-4333-8333-333333333333|7|66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925|1758240300|2"
	if got != want {
		t.Fatalf("admission canonical differs from shared golden: %q", got)
	}
}
