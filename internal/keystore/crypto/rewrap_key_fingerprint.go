package crypto

// RewrapKeyFingerprint identifies the key Keeper actually parses for a
// signed rewrap decision: the hex SHA-256 of its DER SubjectPublicKeyInfo.
// Account pins still hash the exact PEM bytes. It identifies a key of any
// size; whether a use accepts the key is its role's decision.
func RewrapKeyFingerprint(publicKeyPEM string) (string, error) {
	key, err := parseRSAPublic(publicKeyPEM)
	if err != nil {
		return "", err
	}
	return (&PublicKey{rsa: key}).SPKIFingerprint()
}
