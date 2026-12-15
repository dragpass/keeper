package keychain

// Bootstrap seeds the v1 server key slot before any key set is installed.

import (
	"encoding/base64"
	"fmt"

	"github.com/dragpass/keeper/internal/keystore/logger"
)

const (
	// serverPubKey is the Base64 of the v1 production server public key PEM,
	// the key used before a root-signed set is installed through
	// `refresh_server_keys` (which needs a root key built in). Once a set is
	// installed, only the set decides which versions are usable.
	serverPubKey = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF3MG1NZ0FycExYVUhTemJmTGNudAowU1NhTEVhMnhCVms2SXNGTFlOVEl2NzdiZTdYdHhwZzRPd0hDc3JMMzAxV3R0Z2FEWDJBM0pYSnZEQ3FuNXJsCkZGbXNQY2RoeGxwbWdsRjNmODVSMW5KNlB6RW9Dekt1aVVjWE1pc21YSkJteGU2bEpDenZoWXJnbWpKT2xtMkUKY0xJUUpzelFvMUllRml3Mm5wN2c2TzNGSCt2aXRYSkRmV2toakV2RlFGQnd6aFp6cXZUT1o3SDNveUhGZ3RGSwpYeEJwOW5uN2N5L2RmRmVlYkRhSzBmVE1jQ2dEMWxGMjUwZDJMNDdPUmIrbkpEaklObjU4WkZxRVIvTkhWb3dpCnRyanFROU5mWG9rVVFYV2RCWHpjajZDMnNFbGRuR3B5TzFIUzhpYVEvM0RYeXZ2eG9oUWQrWTl3RDJqQnBOajkKYVFJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg=="
)

// EnsureServerPublicKey seeds the v1 slot from the built-in key when no set
// record is installed and the slot is empty. It never overwrites a slot: an
// isolated E2E stack may have put its own v1 key there, and a refreshed set
// is described by its record, not by the v1 slot.
//
// The check and the write run under the keychain process lock, so bootstrap
// cannot seed v1 between the slot writes and the record write of a set
// another Keeper process is installing. The lock waits a bounded time; if it
// cannot be taken, start goes on without seeding (a later start seeds), since
// failing start would cost more than a missing v1 seed.
func EnsureServerPublicKey(store SecretStore, log logger.Logger) error {
	var seedErr error
	if err := WithKeychainProcessLock(store, func() error {
		seedErr = seedV1ServerPublicKeyLocked(store, log)
		return nil
	}); err != nil {
		log.Printf("bootstrap: keychain lock unavailable, server public key v1 not seeded: %v", err)
		return nil
	}
	return seedErr
}

func seedV1ServerPublicKeyLocked(store SecretStore, log logger.Logger) error {
	rec, err := GetServerKeySetRecord(store)
	if err != nil {
		// A corrupt or unreadable record fails every check closed until it
		// is replaced; seeding cannot repair it.
		log.Printf("bootstrap: server key set record unreadable: %v", err)
		return nil
	}
	if rec != nil {
		return nil
	}
	if _, err := GetServerPublicKeyByVersion(store, bootstrapServerKeyVersion); err == nil {
		return nil
	}

	serverPubKeyBytes, err := base64.StdEncoding.DecodeString(serverPubKey)
	if err != nil {
		return fmt.Errorf("failed to decode hardcoded server public key: %v", err)
	}
	if err := SaveServerPublicKeyForVersion(store, bootstrapServerKeyVersion, string(serverPubKeyBytes)); err != nil {
		return fmt.Errorf("failed to save server public key v%d: %v", bootstrapServerKeyVersion, err)
	}

	log.Printf("bootstrap: server public key v%d seeded into Keychain", bootstrapServerKeyVersion)
	return nil
}
