package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The key determines the signature scheme. That holds only while a role takes
// one scheme for each key type, so for every key type a role accepts, the
// tests below sign one message with each scheme that type is used with, and
// the role must accept exactly one. A role that is given a second scheme for
// a key type it already has fails here, whatever its label says.

var schemeMessage = []byte("one message under every scheme of a key type")

// keyOfType is a public key of one type and its signature of schemeMessage
// under every scheme of that type.
type keyOfType struct {
	name       string
	raw        []byte
	pem        string
	signatures map[string][]byte
}

func keysOfEveryType(t *testing.T) []keyOfType {
	t.Helper()
	must := func(signature []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	publicPEM := func(public any) string {
		der := must(x509.MarshalPKIXPublicKey(public))
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	sum256, sum384, sum512 := sha256.Sum256(schemeMessage), sha512.Sum384(schemeMessage), sha512.Sum512(schemeMessage)

	rsaKey := testKeyOfSize(t, 2048)
	pss := func(hash stdcrypto.Hash, digest []byte, salt int) []byte {
		return must(rsa.SignPSS(rand.Reader, rsaKey, hash, digest, &rsa.PSSOptions{SaltLength: salt, Hash: hash}))
	}
	pkcs1 := func(hash stdcrypto.Hash, digest []byte) []byte {
		return must(rsa.SignPKCS1v15(rand.Reader, rsaKey, hash, digest))
	}

	edPublic, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := func(message []byte, options *ed25519.Options) []byte {
		return must(edKey.Sign(nil, message, options))
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return []keyOfType{
		{name: "RSA", pem: publicPEM(&rsaKey.PublicKey), signatures: map[string][]byte{
			"PSS SHA-256":              pss(stdcrypto.SHA256, sum256[:], rsa.PSSSaltLengthEqualsHash),
			"PSS SHA-256 without salt": pss(stdcrypto.SHA256, sum256[:], 0),
			"PSS SHA-384":              pss(stdcrypto.SHA384, sum384[:], rsa.PSSSaltLengthEqualsHash),
			"PSS SHA-512":              pss(stdcrypto.SHA512, sum512[:], rsa.PSSSaltLengthEqualsHash),
			"PKCS #1 v1.5 SHA-256":     pkcs1(stdcrypto.SHA256, sum256[:]),
			"PKCS #1 v1.5 SHA-384":     pkcs1(stdcrypto.SHA384, sum384[:]),
			"PKCS #1 v1.5 SHA-512":     pkcs1(stdcrypto.SHA512, sum512[:]),
		}},
		{name: "Ed25519", pem: publicPEM(edPublic), raw: edPublic, signatures: map[string][]byte{
			"Ed25519":    ed(schemeMessage, &ed25519.Options{}),
			"Ed25519ph":  ed(sum512[:], &ed25519.Options{Hash: stdcrypto.SHA512}),
			"Ed25519ctx": ed(schemeMessage, &ed25519.Options{Context: "context"}),
		}},
		{name: "ECDSA P-256", pem: publicPEM(&ecKey.PublicKey), signatures: map[string][]byte{
			"SHA-256": must(ecdsa.SignASN1(rand.Reader, ecKey, sum256[:])),
			"SHA-384": must(ecdsa.SignASN1(rand.Reader, ecKey, sum384[:])),
			"SHA-512": must(ecdsa.SignASN1(rand.Reader, ecKey, sum512[:])),
		}},
	}
}

func TestEverySigningRoleHasOneSchemePerKeyType(t *testing.T) {
	// Each role gives the check of a signature under key, or false when the
	// role does not take a key of that type.
	type check = func(signature []byte) error
	fromPEM := func(role PEMRole) func(keyOfType) (check, bool) {
		return func(key keyOfType) (check, bool) {
			public, err := role.ParsePublic(key.pem)
			return func(s []byte) error { return public.Verify(schemeMessage, s) }, err == nil
		}
	}
	fromRaw := func(role RawRole) func(keyOfType) (check, bool) {
		return func(key keyOfType) (check, bool) {
			return func(s []byte) error { return role.Verify(key.raw, schemeMessage, s) }, role.ValidPublicKey(key.raw)
		}
	}
	roles := map[string]func(keyOfType) (check, bool){
		"ServerKey":            fromPEM(ServerKey),
		"RootKey":              fromPEM(RootKey),
		"ArchiveKey":           fromPEM(ArchiveKey),
		"ArchiveSessionKey":    fromPEM(ArchiveSessionKey),
		"anyRole":              fromPEM(anyRole),
		"accountKeyParameters": fromPEM(accountKeyParameters),
		"AccountSigningKey": func(key keyOfType) (check, bool) {
			public, err := AccountSigningKey.ParsePublic(key.pem)
			return func(s []byte) error { return public.Verify(schemeMessage, s) }, err == nil
		},
		"RequestKey":       fromRaw(RequestKey),
		"MLSLeafKey":       fromRaw(MLSLeafKey),
		"ShareProofKey":    fromRaw(ShareProofKey),
		"RecoveryProofKey": fromRaw(RecoveryProofKey),
	}
	declared, _ := declaredRolesAndLabels(t)
	if covered := slices.Sorted(maps.Keys(roles)); !slices.Equal(covered, declared) {
		t.Fatalf("the package declares the roles %v and this test covers %v", declared, covered)
	}

	keys := keysOfEveryType(t)
	for name, accepts := range roles {
		types := 0
		for _, key := range keys {
			verify, ok := accepts(key)
			if !ok {
				continue
			}
			types++
			var schemes []string
			for scheme, signature := range key.signatures {
				if verify(signature) == nil {
					schemes = append(schemes, scheme)
				}
			}
			if len(schemes) != 1 {
				t.Errorf("%s accepts %d schemes for an %s key, want 1: %v", name, len(schemes), key.name, schemes)
			}
		}
		if types == 0 {
			t.Errorf("%s takes no key type this test knows; add the type to keysOfEveryType", name)
		}
	}
}

// Of all labels the package has, a key's signature verifies under one: its
// own scheme's.
func TestSignatureVerifiesOnlyUnderTheKeysOwnLabel(t *testing.T) {
	_, labels := declaredRolesAndLabels(t)
	labels = append(labels, "", "RSA-PSS-SHA256", "rsa-pkcs1-sha256", "none")

	signature, err := (&PrivateKey{rsa: testKeyOfSize(t, 2048)}).Sign(schemeMessage)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []PEMRole{ServerKey, RootKey, ArchiveKey, ArchiveSessionKey} {
		key, err := role.ParsePublic(publicPEMOfSize(t, 2048))
		if err != nil {
			t.Fatal(err)
		}
		var accepted []string
		for _, label := range labels {
			switch err := key.VerifyLabeled(label, schemeMessage, signature); {
			case err == nil:
				accepted = append(accepted, label)
			case !errors.Is(err, ErrSignatureAlgorithm):
				t.Errorf("%s, label %q: got %v, want ErrSignatureAlgorithm", role.name, label, err)
			}
		}
		if want := []string{"rsa-pss-sha256"}; !slices.Equal(accepted, want) {
			t.Errorf("%s verifies under the labels %q, want %q", role.name, accepted, want)
		}
		// The right label vouches for nothing by itself.
		if err := key.VerifyLabeled("rsa-pss-sha256", []byte("another message"), signature); err == nil || errors.Is(err, ErrSignatureAlgorithm) {
			t.Errorf("%s, another message under the key's label: %v", role.name, err)
		}
	}
}

// An account encryption key has one label, the one existing rows, records and
// statements hold.
func TestAccountEncryptionKeyLabel(t *testing.T) {
	key, err := AccountEncryptionKey.ParsePublic(publicPEMOfSize(t, 2048))
	if err != nil {
		t.Fatal(err)
	}
	if key.Algorithm() != "rsa-oaep-sha256-2048" || AccountEncryptionKey.Algorithm() != key.Algorithm() {
		t.Errorf("key label %q, role label %q", key.Algorithm(), AccountEncryptionKey.Algorithm())
	}
	_, labels := declaredRolesAndLabels(t)
	for _, label := range append(labels, "", "RSA-OAEP-256") {
		if got, want := AccountEncryptionKey.Accepts(label), label == "rsa-oaep-sha256-2048"; got != want {
			t.Errorf("Accepts(%q) = %t", label, got)
		}
	}
}

func TestRoleSealedSizeIsTheSizeOfAWrap(t *testing.T) {
	for _, role := range []PEMRole{ArchiveKey, ArchiveSessionKey} {
		kp, err := GenerateRSAKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		key, err := role.ParsePublic(kp.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := key.Wrap([]byte("secret"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if role.SealedSize() != len(wrapped) || key.SealedSize() != len(wrapped) {
			t.Errorf("%s: role size %d, key size %d, a wrap has %d", role.name, role.SealedSize(), key.SealedSize(), len(wrapped))
		}
	}
}

// declaredRolesAndLabels reads this package's source for the variables that
// are roles whose keys verify signatures and for the values of its Algorithm
// constants, so a role or a label added later is covered without being listed.
func declaredRolesAndLabels(t *testing.T) (roles, labels []string) {
	t.Helper()
	signing := map[string]bool{"PEMRole": true, "RawRole": true, "signingRole": true}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			general, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range general.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				declaredType, _ := value.Type.(*ast.Ident)
				for i, name := range value.Names {
					if i >= len(value.Values) {
						continue
					}
					switch v := value.Values[i].(type) {
					case *ast.CompositeLit:
						if of, ok := v.Type.(*ast.Ident); ok && signing[of.Name] {
							roles = append(roles, name.Name)
						}
					case *ast.BasicLit:
						if general.Tok == token.CONST && declaredType != nil && declaredType.Name == "Algorithm" {
							label, err := strconv.Unquote(v.Value)
							if err != nil {
								t.Fatal(err)
							}
							labels = append(labels, label)
						}
					}
				}
			}
		}
	}
	if len(labels) < 3 {
		t.Fatalf("found only the labels %q; the scan is broken", labels)
	}
	slices.Sort(roles)
	return roles, labels
}
