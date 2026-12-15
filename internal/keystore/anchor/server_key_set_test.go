package anchor

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The cross-repository vector (lv177 plan, section 2). ariadne's
// rootsig.SetPayload pins the same input, bytes and digest; a change to
// either builder breaks one of the two tests.
const (
	vectorPEMSHA256V2 = "b1483e011aac79a14f5120b671ac4a94993713daf6c0732e0384ea0d97a8c534"
	vectorPEMSHA256V3 = "8c150bdf57a3b5286d11ad5e7ffddf22f60ee9709cff6b4ac3aa829db04bca8a"
	vectorPayload     = "dragpass-server-key-set-v2\n" +
		"sequence=3\n" +
		"issued_at=1797300000\n" +
		"active_version=3\n" +
		"key=2|b1483e011aac79a14f5120b671ac4a94993713daf6c0732e0384ea0d97a8c534|1765764000|1799892000\n" +
		"key=3|8c150bdf57a3b5286d11ad5e7ffddf22f60ee9709cff6b4ac3aa829db04bca8a|1797300000|1828836000\n"
	vectorPayloadSHA256 = "9e089eb87ebc0d8d59ed68143693135309deae06e3f185e83ac82f4f07995c71"
)

func vectorSet() ServerKeySet {
	return ServerKeySet{
		Sequence:      3,
		IssuedAt:      1797300000,
		ActiveVersion: 3,
		Entries: []ServerKeySetEntry{
			{Version: 2, PEMSHA256: vectorPEMSHA256V2, NotBefore: 1765764000, NotAfter: 1799892000},
			{Version: 3, PEMSHA256: vectorPEMSHA256V3, NotBefore: 1797300000, NotAfter: 1828836000},
		},
	}
}

func TestBuildServerKeySetPayloadPinsTheCrossRepositoryVector(t *testing.T) {
	for label, want := range map[string]string{
		"lv177 test vector pem v2": vectorPEMSHA256V2,
		"lv177 test vector pem v3": vectorPEMSHA256V3,
	} {
		sum := sha256.Sum256([]byte(label))
		if hex.EncodeToString(sum[:]) != want {
			t.Fatalf("vector PEM hash of %q drifted", label)
		}
	}

	got, err := BuildServerKeySetPayload(vectorSet())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if string(got) != vectorPayload {
		t.Fatalf("payload = %q, want %q", got, vectorPayload)
	}
	if len(got) != 262 {
		t.Fatalf("payload is %d bytes, want 262", len(got))
	}
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != vectorPayloadSHA256 {
		t.Fatalf("payload sha256 = %x, want %s", sum, vectorPayloadSHA256)
	}
}

func TestBuildServerKeySetPayloadRefusesAnInvalidSet(t *testing.T) {
	entry := func(v uint, nb, na int64) ServerKeySetEntry {
		return ServerKeySetEntry{Version: v, PEMSHA256: vectorPEMSHA256V2, NotBefore: nb, NotAfter: na}
	}
	nine := make([]ServerKeySetEntry, 9)
	for i := range nine {
		nine[i] = entry(uint(i+1), 1, 2)
	}
	cases := map[string]func(*ServerKeySet){
		"sequence 0":             func(s *ServerKeySet) { s.Sequence = 0 },
		"no entries":             func(s *ServerKeySet) { s.Entries = nil },
		"nine entries":           func(s *ServerKeySet) { s.Entries = nine; s.ActiveVersion = 9 },
		"unsorted":               func(s *ServerKeySet) { s.Entries[0], s.Entries[1] = s.Entries[1], s.Entries[0] },
		"duplicate version":      func(s *ServerKeySet) { s.Entries[0].Version = 3 },
		"version 0":              func(s *ServerKeySet) { s.Entries[0].Version = 0 },
		"active not an entry":    func(s *ServerKeySet) { s.ActiveVersion = 4 },
		"not_before = not_after": func(s *ServerKeySet) { s.Entries[0].NotAfter = s.Entries[0].NotBefore },
		"not_before > not_after": func(s *ServerKeySet) { s.Entries[1].NotBefore = s.Entries[1].NotAfter + 1 },
		"negative not_before":    func(s *ServerKeySet) { s.Entries[0].NotBefore = -1 },
		"negative issued_at":     func(s *ServerKeySet) { s.IssuedAt = -1 },
		"uppercase pem hash":     func(s *ServerKeySet) { s.Entries[0].PEMSHA256 = strings.ToUpper(vectorPEMSHA256V2) },
		"short pem hash":         func(s *ServerKeySet) { s.Entries[0].PEMSHA256 = vectorPEMSHA256V2[:63] },
		"pem hash with newline":  func(s *ServerKeySet) { s.Entries[0].PEMSHA256 = vectorPEMSHA256V2[:63] + "\n" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			set := vectorSet()
			mutate(&set)
			if got, err := BuildServerKeySetPayload(set); err == nil {
				t.Fatalf("built %q", got)
			}
		})
	}
}
