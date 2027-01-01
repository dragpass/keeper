// identity_models.go — public key / alias signing payloads.
// SignAliasWithTimestamp / SignChallengeToken request·response + GetPublicKey / GetServerPublicKey response.

package proto

type SignAliasWithTimestampRequest struct {
	Alias string `json:"alias"`
}

func (r SignAliasWithTimestampRequest) Validate() error {
	return requireString(r.Alias, "alias")
}

type SignChallengeTokenRequest struct {
	ChallengeToken   string `json:"challenge_token"`
	Signature        string `json:"signature"`
	ServerKeyVersion uint   `json:"server_key_version,omitempty"` // falls back to active when 0
}

func (r SignChallengeTokenRequest) Validate() error {
	if err := requireString(r.ChallengeToken, "challenge_token"); err != nil {
		return err
	}
	return requireString(r.Signature, "signature")
}

type GetPublicKeyResponseData struct {
	PublicKey string `json:"publickey"`
}

type GetServerPublicKeyResponseData struct {
	PublicKey string `json:"publickey"`
}

type SignAliasWithTimestampResponseData struct {
	Signature string `json:"signature"`
	Timestamp int64  `json:"timestamp"`
}

type SignChallengeTokenResponseData struct {
	Signature string `json:"signature"`
}

// ResetDeviceIdentityRequest carries no payload — see ActionResetDeviceIdentity.
type ResetDeviceIdentityRequest struct{}

// ResetDeviceIdentityResponseData reports the Keychain slots that were actually
// removed. Idempotent: absent slots are omitted, so the list is empty (never
// null — the handler emits `[]`) when nothing was present. Only slot names are
// returned; no key material is ever echoed.
type ResetDeviceIdentityResponseData struct {
	Cleared []string `json:"cleared"`
}
