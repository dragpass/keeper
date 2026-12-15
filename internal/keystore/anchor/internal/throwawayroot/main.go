// Command throwawayroot generates a per-run RSA 2048 root key for
// `make test-release-root`. It writes the private key (PKCS#8 PEM, mode 0600)
// to -out and prints the Base64 of the public key PEM, the value the release
// anchor takes through -ldflags. Nothing imports this package, so no Keeper
// binary carries it; the key lives only in the temporary directory the
// make target removes.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
)

func main() {
	out := flag.String("out", "", "path for the private key PEM (created, mode 0600)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: throwawayroot -out <private key path>")
		os.Exit(2)
	}
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, "throwawayroot:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: privDER}); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	fmt.Println(base64.StdEncoding.EncodeToString(pubPEM))
	return nil
}
