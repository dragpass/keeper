package handlers

import (
	"errors"
	"sync"
	"time"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

var errReissueRequestUsed = errors.New("this request was already used; start again in the DragPass app")

// reissueConfirmation is the one open request of the password basis. Its token
// carried a valid server signature when it was opened.
type reissueConfirmation struct {
	token        string
	request      proto.RecoveryKeyReissueRequest
	encryptedDEK string
	state        string
	triesLeft    int
	openedAt     time.Time
	// replacedOpenedAt is when the request this one took the place of was
	// opened, in Unix seconds; 0 when nothing was open.
	replacedOpenedAt int64
}

// RecoveryReissueConfirmationStore keeps at most one request, in memory only,
// and never a password. A request that ended, was used or gave way to a newer
// one is remembered until it would have expired, so opening it again gives no
// new tries and no second use. A Keeper restart ends the open request and
// forgets the rest; the server spends each challenge once.
type RecoveryReissueConfirmationStore struct {
	mu      sync.Mutex
	current *reissueConfirmation
	spent   map[string]time.Time
}

func NewRecoveryReissueConfirmationStore() *RecoveryReissueConfirmationStore {
	return &RecoveryReissueConfirmationStore{spent: make(map[string]time.Time)}
}

func (c *reissueConfirmation) expires() time.Time { return time.Unix(c.request.ExpiresAt, 0) }

// open makes the request the waiting one. The latest wins, as on the server,
// where a new challenge ends the one before; the entry remembers that it
// replaced one, which the command says. Opening the current
// one again changes nothing, its tries included.
func (s *RecoveryReissueConfirmationStore) open(token string, request proto.RecoveryKeyReissueRequest, encryptedDEK string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, until := range s.spent {
		if !now.Before(until) {
			delete(s.spent, id)
		}
	}
	if _, used := s.spent[request.ChallengeID]; used {
		return errReissueRequestUsed
	}
	var replaced int64
	s.expireLocked(now)
	if s.current != nil {
		if s.current.token == token {
			return nil
		}
		s.spendLocked()
		if s.current.request.ChallengeID == request.ChallengeID {
			return errReissueRequestUsed
		}
		if s.current.state == proto.RecoveryReissueStateWaiting || s.current.state == proto.RecoveryReissueStateConfirmed {
			replaced = s.current.openedAt.Unix()
		}
	}
	s.current = &reissueConfirmation{
		token: token, request: request, encryptedDEK: encryptedDEK,
		state: proto.RecoveryReissueStateWaiting, triesLeft: proto.RecoveryReissueConfirmationTries,
		openedAt: now, replacedOpenedAt: replaced,
	}
	return nil
}

// waiting returns the request the command may answer.
func (s *RecoveryReissueConfirmationStore) waiting(now time.Time) (reissueConfirmation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.state != proto.RecoveryReissueStateWaiting {
		return reissueConfirmation{}, false
	}
	return *s.current, true
}

// peek returns the request challengeID names, whatever its state.
func (s *RecoveryReissueConfirmationStore) peek(challengeID string, now time.Time) (reissueConfirmation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.request.ChallengeID != challengeID {
		return reissueConfirmation{}, false
	}
	return *s.current, true
}

// tried records one checked password. A match confirms the request; the last
// wrong one ends it. It reports false when the request is no longer waiting.
func (s *RecoveryReissueConfirmationStore) tried(challengeID string, matches bool, now time.Time) (triesLeft int, open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isWaitingLocked(challengeID, now) {
		return 0, false
	}
	if matches {
		s.current.state = proto.RecoveryReissueStateConfirmed
		return s.current.triesLeft, true
	}
	if s.current.triesLeft--; s.current.triesLeft == 0 {
		s.endLocked()
	}
	return s.current.triesLeft, true
}

// cancel also withdraws a confirmation that was not used yet: Ctrl+C during the
// check of the password still means no.
func (s *RecoveryReissueConfirmationStore) cancel(challengeID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.request.ChallengeID != challengeID ||
		(s.current.state != proto.RecoveryReissueStateWaiting && s.current.state != proto.RecoveryReissueStateConfirmed) {
		return false
	}
	s.endLocked()
	return true
}

// consume uses a confirmation up. It is true once, and only for the exact
// request that was confirmed.
func (s *RecoveryReissueConfirmationStore) consume(token string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	if s.current == nil || s.current.token != token || s.current.state != proto.RecoveryReissueStateConfirmed {
		return false
	}
	s.spendLocked()
	s.current = nil
	return true
}

func (s *RecoveryReissueConfirmationStore) isWaitingLocked(challengeID string, now time.Time) bool {
	s.expireLocked(now)
	return s.current != nil && s.current.request.ChallengeID == challengeID && s.current.state == proto.RecoveryReissueStateWaiting
}

func (s *RecoveryReissueConfirmationStore) endLocked() {
	s.spendLocked()
	s.current.state = proto.RecoveryReissueStateCancelled
	s.current.encryptedDEK = ""
}

func (s *RecoveryReissueConfirmationStore) spendLocked() {
	s.spent[s.current.request.ChallengeID] = s.current.expires()
}

// expireLocked also takes back a confirmation nobody used in time.
func (s *RecoveryReissueConfirmationStore) expireLocked(now time.Time) {
	if s.current == nil || now.Before(s.current.expires()) || s.current.state == proto.RecoveryReissueStateCancelled {
		return
	}
	s.current.state = proto.RecoveryReissueStateExpired
	s.current.encryptedDEK = ""
}
