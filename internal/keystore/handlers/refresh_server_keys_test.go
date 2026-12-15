package handlers

// refresh_server_keys shape refusals (K9). Shape is checked before the root,
// so these need no root and run in every build.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/errs"
)

func TestRefreshServerKeysRefusesAMalformedSet(t *testing.T) {
	k1, k2 := serverKeyForTest(t, 1), serverKeyForTest(t, 2)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))
	privDER, err := x509.MarshalPKCS8PrivateKey(k1.priv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&k1.priv.PublicKey)}))

	nine := make([]setKey, 9)
	for i := range nine {
		nine[i] = setKey{version: uint(i + 1), pem: k1.pem}
	}
	cases := map[string]func(*RefreshServerKeysRequest){
		"unknown format": func(r *RefreshServerKeysRequest) { r.KeySet.Format = "dragpass-server-key-set-v1" },
		"no format":      func(r *RefreshServerKeysRequest) { r.KeySet.Format = "" },
		"sequence 0":     func(r *RefreshServerKeysRequest) { r.KeySet.Sequence = 0 },
		"no keys":        func(r *RefreshServerKeysRequest) { r.KeySet.Keys = nil },
		"nine keys": func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys = setRequest(t, nil, 1, 9, nine...).KeySet.Keys
			r.KeySet.ActiveVersion = 9
		},
		"unsorted versions": func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[0], r.KeySet.Keys[1] = r.KeySet.Keys[1], r.KeySet.Keys[0]
		},
		"duplicate version": func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].Version = 2 },
		"version 0":         func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].Version = 0 },
		"active not a key":  func(r *RefreshServerKeysRequest) { r.KeySet.ActiveVersion = 3 },
		"active version 0":  func(r *RefreshServerKeysRequest) { r.KeySet.ActiveVersion = 0 },
		"window inverted":   func(r *RefreshServerKeysRequest) { r.KeySet.Keys[1].NotBeforeUnix = r.KeySet.Keys[1].NotAfterUnix + 1 },
		"window empty":      func(r *RefreshServerKeysRequest) { r.KeySet.Keys[1].NotBeforeUnix = r.KeySet.Keys[1].NotAfterUnix },
		"empty PEM":         func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = "" },
		"PEM with two keys": func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = k1.pem + k2.pem },
		"not PEM":           func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = "not a key" },
		"a non-RSA key":     func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = ecPEM },
		"a private key":     func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = privPEM },
		// The verifier parses PKIX only: a PKCS#1 key would install and then
		// never verify.
		"a PKCS#1 RSA key": func(r *RefreshServerKeysRequest) { r.KeySet.Keys[0].PublicKeyPEM = pkcs1PEM },
		"malformed key body": func(r *RefreshServerKeysRequest) {
			r.KeySet.Keys[0].PublicKeyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			deps, _, store := newTestDeps(t)
			req := setRequest(t, nil, 1, 2, setKey{version: 1, pem: k1.pem}, setKey{version: 2, pem: k2.pem})
			mutate(&req)
			if err := req.Validate(); err == nil {
				t.Fatal("Validate accepted the set")
			}
			refusedUnchanged(t, deps, store, req, string(errs.ErrCodeValidation))
		})
	}
}
