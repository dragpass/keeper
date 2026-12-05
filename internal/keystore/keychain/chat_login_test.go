package keychain

import (
	"errors"
	"strings"
	"testing"

	"github.com/dragpass/keeper/config"
)

type claimWriteFault struct {
	SecretStore
	armed bool
}

func (s *claimWriteFault) Set(service, account, value string) error {
	if strings.HasPrefix(account, "chat_claim_v1_") && s.armed {
		s.armed = false
		if err := s.SecretStore.Set(service, account, value); err != nil {
			return err
		}
		return errors.New("lost write answer")
	}
	return s.SecretStore.Set(service, account, value)
}

func TestChatClaimHighWaterSurvivesLostWriteAnswer(t *testing.T) {
	store := NewMemorySecretStore()
	if err := saveChatLogin(store, ChatLoginState{Generation: "AAAAAAAAAAAAAAAAAAAAAA"}); err != nil {
		t.Fatal(err)
	}
	fault := &claimWriteFault{SecretStore: store, armed: true}
	if err := ConsumeChatClaim(fault, "AAAAAAAAAAAAAAAAAAAAAA", "holder", 2); err == nil {
		t.Fatal("uncertain write admitted claim")
	}
	if err := ConsumeChatClaim(store, "AAAAAAAAAAAAAAAAAAAAAA", "holder", 2); !errors.Is(err, ErrChatLoginStale) {
		t.Fatal("equal replay admitted")
	}
	if err := ConsumeChatClaim(store, "AAAAAAAAAAAAAAAAAAAAAA", "holder", 1); !errors.Is(err, ErrChatLoginStale) {
		t.Fatal("older replay admitted")
	}
	if err := ConsumeChatClaim(store, "AAAAAAAAAAAAAAAAAAAAAA", "holder", 3); err != nil {
		t.Fatal("fresh sequence refused")
	}
	for key := range store.Snapshot() {
		if strings.Contains(key, "chat_claim_v1_") {
			account := strings.TrimPrefix(key, config.Service+"|")
			for _, bad := range []string{"0", "02", "-1", "garbage", "9007199254740992"} {
				_ = store.Set(config.Service, account, bad)
				if err := ConsumeChatClaim(store, "AAAAAAAAAAAAAAAAAAAAAA", "holder", 4); err == nil {
					t.Fatal("corrupt high-water reset")
				}
			}
		}
	}
}

// lv75: an ended generation takes no claim, even one the admission check
// above it did not see; only the named account's current generation ends.
func TestEndedChatLoginTakesNoClaim(t *testing.T) {
	store := NewMemorySecretStore()
	const account = "11111111-1111-4111-8111-111111111111"
	const generation = "AAAAAAAAAAAAAAAAAAAAAA"
	if err := saveChatLogin(store, ChatLoginState{Generation: generation, AccountID: account}); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][2]string{{account, "BBBBBBBBBBBBBBBBBBBBBA"}, {"22222222-2222-4222-8222-222222222222", generation}} {
		if ended, err := EndChatLogin(store, other[0], other[1]); err != nil || ended {
			t.Fatal("an end for another login ended this one")
		}
	}
	if err := ConsumeChatClaim(store, generation, "holder", 1); err != nil {
		t.Fatal("claim before the end refused")
	}
	if ended, err := EndChatLogin(store, account, generation); err != nil || !ended {
		t.Fatal("end of the current login not recorded")
	}
	if err := ConsumeChatClaim(store, generation, "holder", 2); !errors.Is(err, ErrChatLoginStale) {
		t.Fatal("claim after the end admitted")
	}
	if ended, err := EndChatLogin(store, account, generation); err != nil || ended {
		t.Fatal("duplicate end wrote again")
	}
}
