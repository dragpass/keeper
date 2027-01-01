// request_key.go — per-device request-signing key handlers.
//
// HandleRequestKeyGenerate / HandleRequestKeyStatus / HandleSignRequest —
// lifecycle of the Ed25519 keypair used to sign ordinary API requests.
//
// This key is never used for unwrap / login challenge / recovery — fully
// separated from the identity keypair (RSA, identity.go) in slot / algorithm
// / handler.
//
// The canonical_request input must contain only meta information
// (method/path/timestamp, etc.). The handler does not inspect the input, so
// the client (Extension/Keeper wrapper) must ensure it never includes
// plaintext payload / token / secret itself.

package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/keychain"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// fingerprintBase64Public — same formula as server-side services.fingerprintBase64Public.
// hex(sha256(base64 public key)). Both sides see the same identifier for the same key.
func fingerprintBase64Public(b64 string) string {
	sum := sha256.Sum256([]byte(b64))
	return hex.EncodeToString(sum[:])
}

// HandleRequestKeyGenerate — generates a new Ed25519 keypair if no active key exists.
//
// If an active key is already present, it does not create a new one and only
// returns the existing key's meta — idempotent. Rotation has its own action
// (rotate_request_key_*), so this action is for status checks after
// enrollment / re-enrollment.
func HandleRequestKeyGenerate(d Deps, req proto.RequestKeyGenerateRequest) proto.BaseResponse {
	d.Logger.Println("request key generate processing...")

	// If an active key already exists, return only its meta (idempotent). A
	// key that could not be read is not created anew: the new one would
	// replace the key the server knows this device by.
	existing, absent, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPublicKey)
	if err != nil {
		d.Logger.Printf("request key generate: active key unreadable: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "request signing key is unreadable")
	}
	if !absent {
		fp := fingerprintBase64Public(existing)
		d.Logger.Println("request key generate: active key already present, returning meta")
		return proto.BaseResponse{Success: true, Data: proto.RequestKeyGenerateResponseData{
			PublicKey:   existing,
			Fingerprint: fp,
		}}
	}

	pub, priv, err := crypto.RequestKey.Generate(d.Random())
	if err != nil {
		d.Logger.Printf("request key generate: keygen failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeInternal, "request key keygen failed: "+err.Error())
	}

	// private key is 64B (32B seed || 32B public) — stored as base64.
	// During the brief encoding window we use a raw slice and zeroize after
	// encoding. memguard is unusable here because it conflicts with the
	// crypto/ed25519 weak-ref cache.
	defer secure.Zeroize(priv)
	privB64 := base64.StdEncoding.EncodeToString(priv)
	defer secure.WipeString(&privB64)

	pubB64 := base64.StdEncoding.EncodeToString(pub)

	if err := keychain.SaveRequestSigningPrivateKey(d.Store, privB64); err != nil {
		d.Logger.Printf("request key generate: save priv failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "save request priv key failed: "+err.Error())
	}
	if err := keychain.SaveRequestSigningPublicKey(d.Store, pubB64); err != nil {
		d.Logger.Printf("request key generate: save pub failed: %v", err)
		// Partial failure — only priv is saved. The next generate call sees
		// GetRequestSigningPublicKey as not_found and creates anew, but the
		// priv slot is overwritten, so it never gets stuck.
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "save request pub key failed: "+err.Error())
	}

	d.Logger.Println("request key generate: new ed25519 keypair saved")
	return proto.BaseResponse{Success: true, Data: proto.RequestKeyGenerateResponseData{
		PublicKey:   pubB64,
		Fingerprint: fingerprintBase64Public(pubB64),
	}}
}

// HandleRequestKeyStatus — active key presence + public key + fingerprint.
// Active-key absence signals "normal — not enrolled yet", so it returns 200
// with has_active=false.
func HandleRequestKeyStatus(d Deps, req proto.RequestKeyStatusRequest) proto.BaseResponse {
	d.Logger.Println("request key status processing...")

	pubB64, absent, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPublicKey)
	if err != nil {
		d.Logger.Printf("request key status: active key unreadable: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "request signing key is unreadable")
	}
	if absent {
		return proto.BaseResponse{Success: true, Data: proto.RequestKeyStatusResponseData{
			HasActive: false,
		}}
	}
	return proto.BaseResponse{Success: true, Data: proto.RequestKeyStatusResponseData{
		HasActive:   true,
		PublicKey:   pubB64,
		Fingerprint: fingerprintBase64Public(pubB64),
	}}
}

// HandleSignRequest — signs canonical_request with the active key.
//
// canonical_request must never contain plaintext payload / token / secret
// itself. The handler does not inspect the input, so this is the client's
// responsibility.
//
// If there is no active key → not_found, the caller triggers the enroll flow.
//
// Only a dp-req-v1 canonical of ten fields is signed, so no other signing
// domain (dp-app-refresh-v1) can be obtained through this action. Once this
// Keeper owns a device id (device_id_ensure), its device field must be that
// id, so no caller gets a request signed as another device. Before that there
// is nothing to compare with and any device field is signed, as before.
func HandleSignRequest(d Deps, req proto.SignRequestRequest) proto.BaseResponse {
	d.Logger.Println("sign request processing...")

	if err := req.Validate(); err != nil {
		return errs.Response(err)
	}
	fields := strings.Split(req.CanonicalRequest, "\n")
	if len(fields) != canonicalRequestFields || fields[0] != "dp-req-v1" {
		d.Logger.Println("sign request: refused, canonical is not dp-req-v1")
		return errs.CodeResponse(errs.ErrCodeValidation, "canonical_request is not a dp-req-v1 canonical")
	}
	if resp, ok := checkStoredDeviceID(d, fields[canonicalRequestFields-1], "canonical_request"); !ok {
		return resp
	}
	return signRequestCanonical(d, req.CanonicalRequest)
}

// canonicalRequestFields is the dp-req-v1 layout ariadne verifies: version,
// method, path, query, timestamp, nonce, body hash, account id, token id,
// device id, one per line.
const canonicalRequestFields = 10

// checkStoredDeviceID refuses a signature for a device other than the stored
// device id. A stored id that cannot be read refuses too: signing then would
// skip the check exactly when it is in doubt.
func checkStoredDeviceID(d Deps, deviceID, field string) (proto.BaseResponse, bool) {
	stored, found, err := keychain.GetDeviceID(d.Store)
	if err != nil {
		d.Logger.Printf("sign request: device id unreadable: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "device id is unreadable"), false
	}
	if found && deviceID != stored {
		d.Logger.Println("sign request: refused, device id is not this Keeper's")
		return errs.CodeResponse(errs.ErrCodeValidation, field+" device id does not match this device"), false
	}
	return proto.BaseResponse{}, true
}

// readRequestKeyItem reads one request key item. absent reports an item that
// is not stored, or is stored empty. Every other failure of the read comes
// back as err: clients take "no request key" as leave to send a request
// unsigned or to enroll a new key, so a key that could not be read must not
// be answered as an absent one (lv202).
func readRequestKeyItem(store keychain.SecretStore, read func(keychain.SecretStore) (string, error)) (value string, absent bool, err error) {
	value, err = read(store)
	if errors.Is(err, keychain.ErrSecretNotFound) || (err == nil && value == "") {
		return "", true, nil
	}
	return value, false, err
}

func signRequestCanonical(d Deps, canonical string) proto.BaseResponse {

	privB64, absent, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPrivateKey)
	if err != nil {
		d.Logger.Printf("sign request: request key unreadable: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "request signing key is unreadable")
	}
	if absent {
		d.Logger.Println("sign request: no active request key")
		return errs.CodeResponse(errs.ErrCodeNotFound, "request signing key not found. enroll first")
	}
	// The signature names its key by the public key's fingerprint. Without
	// it the server could not find the key and would refuse the signature.
	pubB64, absent, err := readRequestKeyItem(d.Store, keychain.GetRequestSigningPublicKey)
	if err != nil || absent {
		d.Logger.Println("sign request: request public key unavailable")
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "request signing public key is unavailable")
	}

	rawPriv, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		d.Logger.Printf("sign request: base64 decode of stored priv failed: %v", err)
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "stored request priv key corrupt")
	}
	if !crypto.RequestKey.ValidPrivateKey(rawPriv) {
		d.Logger.Printf("sign request: stored priv key wrong size: %d", len(rawPriv))
		return errs.CodeResponse(errs.ErrCodeStorageFailure,
			fmt.Sprintf("stored request priv key length=%d want %d", len(rawPriv), crypto.RequestKey.PrivateKeySize()))
	}

	// crypto/ed25519 uses a weak-ref-based fips140cache, so casting a memguard
	// mlock'd region directly to PrivateKey fails to register a weak handle
	// (panic). During the short signing window we use the raw slice as-is and
	// discard via defer zeroize.
	defer secure.Zeroize(rawPriv)

	sig, err := crypto.RequestKey.Sign(rawPriv, []byte(canonical))
	if err != nil {
		return errs.CodeResponse(errs.ErrCodeStorageFailure, "stored request priv key corrupt")
	}
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	d.Logger.Println("sign request: signature produced")
	return proto.BaseResponse{Success: true, Data: proto.SignRequestResponseData{
		Signature:   sigB64,
		PublicKey:   pubB64,
		Fingerprint: fingerprintBase64Public(pubB64),
	}}
}
