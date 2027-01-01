package crypto

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// algorithmPackages are the packages that name an asymmetric algorithm.
// Only this package and the exceptions below may import them.
var algorithmPackages = map[string]bool{
	"crypto/rsa":      true,
	"crypto/ed25519":  true,
	"crypto/ecdsa":    true,
	"crypto/ecdh":     true,
	"crypto/elliptic": true,
}

// rsaParsers are the jwt helpers that parse RSA without importing
// crypto/rsa.
var rsaParsers = []string{"ParseRSAPublicKeyFromPEM", "ParseRSAPrivateKeyFromPEM"}

// boundaryExceptions are the non-test files and directories outside this
// package that may name an algorithm, each with its reason. A directory
// ends in "/".
var boundaryExceptions = map[string]string{
	"internal/keystore/crypto/cryptotest/":             "test support: builds and inspects keys with the algorithm's own types",
	"internal/keystore/anchor/internal/throwawayroot/": "generates a throwaway root key for tests",
}

func TestOnlyThisPackageNamesAnAsymmetricAlgorithm(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	used := map[string]bool{}
	var offenders []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if d.IsDir() {
			switch rel {
			case "vendor", ".git", "mls", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		if filepath.ToSlash(filepath.Dir(rel)) == "internal/keystore/crypto" {
			return nil
		}
		names, err := algorithmNames(path)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return nil
		}
		if key := exceptionFor(rel); key != "" {
			used[key] = true
			return nil
		}
		offenders = append(offenders, rel+": "+strings.Join(names, ", "))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(offenders)
	for _, o := range offenders {
		t.Errorf("names an asymmetric algorithm outside internal/keystore/crypto: %s", o)
	}
	for key := range boundaryExceptions {
		if !used[key] {
			t.Errorf("exception %q no longer names an algorithm; remove it from boundaryExceptions", key)
		}
	}
}

// algorithmNames returns what in the file names an algorithm: imports of
// the algorithm packages and uses of the jwt RSA parsers.
func algorithmNames(path string) ([]string, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		if algorithmPackages[p] {
			names = append(names, p)
		}
	}
	for _, fn := range rsaParsers {
		if strings.Contains(string(src), "."+fn+"(") {
			names = append(names, "jwt."+fn)
		}
	}
	return names, nil
}

func exceptionFor(rel string) string {
	if _, ok := boundaryExceptions[rel]; ok {
		return rel
	}
	for key := range boundaryExceptions {
		if strings.HasSuffix(key, "/") && strings.HasPrefix(rel, key) {
			return key
		}
	}
	return ""
}
