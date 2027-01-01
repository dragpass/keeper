package handlers

import (
	"errors"
	"sync"
	"time"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

var errOperatorProofUsed = errors.New("this request was already used; start again in the operator console")

// operatorProofEntry is the one open request. Its token carried a valid
// server signature when it was opened.
type operatorProofEntry struct {
	token   string
	request proto.OperatorRecoveryRequest
	alias   string
	wrapped string
	result  proto.OperatorRecoveryProofResultResponseData
}

// OperatorRecoveryProofStore keeps at most one request, in memory only. It
// never holds the RK24 or a key made from it. A request that was answered or
// cancelled is remembered until it would have expired, so the same signed
// token does not open twice; a Keeper restart forgets that, and the server,
// which spends each challenge once, is what then refuses it.
type OperatorRecoveryProofStore struct {
	mu      sync.Mutex
	current *operatorProofEntry
	spent   map[string]time.Time
}

func NewOperatorRecoveryProofStore() *OperatorRecoveryProofStore {
	return &OperatorRecoveryProofStore{spent: make(map[string]time.Time)}
}

func (e *operatorProofEntry) expires() time.Time { return time.Unix(e.request.ExpiresAt, 0) }

// open makes entry the waiting request. The latest one wins: an older request
// is dropped, and its command then finds nothing to answer.
func (s *OperatorRecoveryProofStore) open(entry operatorProofEntry, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, until := range s.spent {
		if !now.Before(until) {
			delete(s.spent, id)
		}
	}
	if _, used := s.spent[entry.request.ChallengeID]; used {
		return errOperatorProofUsed
	}
	if s.current != nil && s.current.request.ChallengeID == entry.request.ChallengeID && s.current.token != entry.token {
		return errOperatorProofUsed
	}
	entry.result = proto.OperatorRecoveryProofResultResponseData{State: proto.OperatorRecoveryStateWaiting}
	s.current = &entry
	return nil
}

// waiting returns the request the command may answer.
func (s *OperatorRecoveryProofStore) waiting(now time.Time) (operatorProofEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.result.State != proto.OperatorRecoveryStateWaiting {
		return operatorProofEntry{}, false
	}
	return *s.current, true
}

// finish ends the waiting request challengeID with result. It reports false
// when that request is no longer the waiting one.
func (s *OperatorRecoveryProofStore) finish(challengeID string, result proto.OperatorRecoveryProofResultResponseData, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.request.ChallengeID != challengeID || s.current.result.State != proto.OperatorRecoveryStateWaiting {
		return false
	}
	s.spent[challengeID] = s.current.expires()
	s.current.result = result
	s.current.wrapped = ""
	return true
}

// peek returns the request challengeID names, whatever its state.
func (s *OperatorRecoveryProofStore) peek(challengeID string, now time.Time) (operatorProofEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.request.ChallengeID != challengeID {
		return operatorProofEntry{}, false
	}
	return *s.current, true
}

// forget drops a request whose proof was handed out.
func (s *OperatorRecoveryProofStore) forget(challengeID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil && s.current.request.ChallengeID == challengeID {
		s.current = nil
	}
}

// expireLocked also takes back a proof nobody fetched in time.
func (s *OperatorRecoveryProofStore) expireLocked(now time.Time) {
	if s.current == nil || now.Before(s.current.expires()) || s.current.result.State == proto.OperatorRecoveryStateCancelled {
		return
	}
	s.current.result = proto.OperatorRecoveryProofResultResponseData{State: proto.OperatorRecoveryStateExpired}
	s.current.wrapped = ""
}
