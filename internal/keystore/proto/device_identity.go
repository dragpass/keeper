// device_identity.go — device id, account binding and device sign-out
// payloads (0.0.58). Nothing here is key material.

package proto

import "encoding/base64"

// AccountAliasMaxBytes is ariadne's alias column width. The Keeper checks
// the shape loosely (it is a hint, never an identity) but keeps anything it
// could not be out of the keychain.
const AccountAliasMaxBytes = 32

// DeviceIDEnsureRequest optionally names the id the caller already uses. It
// is adopted only when no id is stored and no MLS leaf record names one.
type DeviceIDEnsureRequest struct {
	CandidateDeviceID string `json:"candidate_device_id,omitempty"`
}

func (r *DeviceIDEnsureRequest) Validate() error {
	return requireOptionalAccountUUID(r.CandidateDeviceID, "candidate_device_id")
}

// DeviceIDEnsureResponseData is the id and where it came from:
// stored | leaf | candidate | generated.
type DeviceIDEnsureResponseData struct {
	DeviceID string `json:"device_id"`
	Source   string `json:"source"`
}

// AccountBindingSetRequest is the account the App just signed in to. Renew
// says the App has just opened a session (sign-in, signup, recovery) rather
// than restored one, which moves the generation even for the same record.
type AccountBindingSetRequest struct {
	AccountID string `json:"account_id"`
	Alias     string `json:"alias"`
	Renew     bool   `json:"renew,omitempty"`
}

func (r *AccountBindingSetRequest) Validate() error {
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	return requireAccountAlias(r.Alias, "alias")
}

// AccountBindingSetResponseData says whether the record changed and what it
// now holds.
type AccountBindingSetResponseData struct {
	ChatStateGeneration string `json:"chat_state_generation,omitempty"`
	Changed             bool   `json:"changed"`
	Generation          uint64 `json:"generation"`
}

// DeviceAccountStatusRequest takes no input.
type DeviceAccountStatusRequest struct{}

// DeviceAccountStatusResponseData is what the Extension needs to decide
// whether to sign itself in. The fingerprint is of the public account key.
type DeviceAccountStatusResponseData struct {
	ConditionalChatPurge  bool   `json:"conditional_chat_purge"`
	ChatStateGeneration   string `json:"chat_state_generation,omitempty"`
	DeviceID              string `json:"device_id,omitempty"`
	AccountID             string `json:"account_id,omitempty"`
	Alias                 string `json:"alias,omitempty"`
	Generation            uint64 `json:"generation"`
	AccountKeyFingerprint string `json:"account_key_fingerprint,omitempty"`
	DeviceMasterPresent   bool   `json:"device_master_present"`
	SignedOut             bool   `json:"signed_out"`
}

// DeviceSignoutRequest takes no input.
type DeviceSignoutRequest struct{}

// DeviceSignoutResponseData reports what the sign-out removed.
type DeviceSignoutResponseData struct {
	DeviceMasterRemoved bool   `json:"device_master_removed"`
	ClosedGroupSessions int    `json:"closed_group_sessions"`
	Generation          uint64 `json:"generation"`
}

// AccountBindingSignoutRequest takes no input.
type AccountBindingSignoutRequest struct{}

// AccountBindingSignoutResponseData says whether the binding was marked
// signed out just now and what its generation is.
type AccountBindingSignoutResponseData struct {
	Changed    bool   `json:"changed"`
	Generation uint64 `json:"generation"`
}

// requireAccountAlias accepts what ariadne's accountalias validator could
// accept: 3..32 bytes of lowercase ASCII letters, digits and . _ -, starting
// with a letter. The server stays the judge of the exact grammar.
func requireAccountAlias(value, field string) error {
	if len(value) < 3 || len(value) > AccountAliasMaxBytes {
		return newValidationError(field, "must be 3..32 characters")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		letter := c >= 'a' && c <= 'z'
		if i == 0 && !letter {
			return newValidationError(field, "must start with a lowercase letter")
		}
		if !letter && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return newValidationError(field, "must be lowercase letters, digits, '.', '_' or '-'")
		}
	}
	return nil
}

type ArchiveLoginIdentity struct {
	AccountID  string `json:"account_id"`
	Generation string `json:"generation"`
}

func (r ArchiveLoginIdentity) Validate() error {
	if err := requireMessageUUID(r.AccountID, "account_id"); err != nil {
		return err
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(r.Generation)
	if err != nil || len(b) != 16 || len(r.Generation) != 22 {
		return newValidationError("generation", "must be a 16-byte Base64URL generation")
	}
	return nil
}

// IntentID names the initiating login when its commit answer was lost.
type ArchiveAppLoginEndRequest struct {
	AfterSequence *uint64 `json:"after_sequence,omitempty"`
	AccountID     string  `json:"account_id"`
	Generation    string  `json:"generation,omitempty"`
	IntentID      string  `json:"intent_id,omitempty"`
}

func (r ArchiveAppLoginEndRequest) Validate() error {
	if r.AfterSequence != nil && (r.IntentID == "" || *r.AfterSequence >= 9007199254740991) {
		return newValidationError("after_sequence", "invalid login preparation sequence")
	}
	identity := ArchiveLoginIdentity{AccountID: r.AccountID, Generation: r.Generation}
	if r.IntentID != "" {
		if r.Generation != "" {
			return newValidationError("generation", "cannot be combined with intent_id")
		}
		identity.Generation = r.IntentID
	}
	return identity.Validate()
}

// ChatLoginEndRequest names the chat login generation a normal App logout
// ends (lv75). Keeper ends only that generation of that account.
type ChatLoginEndRequest struct {
	AccountID  string `json:"account_id"`
	Generation string `json:"generation"`
}

func (r ChatLoginEndRequest) Validate() error {
	return ArchiveLoginIdentity{AccountID: r.AccountID, Generation: r.Generation}.Validate()
}
