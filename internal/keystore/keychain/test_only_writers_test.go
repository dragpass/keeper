package keychain

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// testOnlyWriters are the exported writers of this package that no release
// code may call. Each writes a key slot without the check the release writers
// of that slot make first, so tests use them to start from a given state and
// nothing else does.
var testOnlyWriters = map[string]bool{
	"SaveDeviceKey":                true,
	"SavePersonalDeviceWrappedDEK": true,
	"SavePrivateKey":               true,
	"SavePublicKey":                true,
	"SavePendingPrivateKey":        true,
	"SavePendingPublicKey":         true,
}

// TestReleaseCodeDoesNotCallTheTestOnlyWriters parses every Go file of the
// module that is not a test file, whatever its build constraints, and fails on
// a reference to one of testOnlyWriters other than its declaration.
func TestReleaseCodeDoesNotCallTheTestOnlyWriters(t *testing.T) {
	const keychainImport = "github.com/dragpass/keeper/internal/keystore/keychain"
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(here, "..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found from %s: %v", here, err)
	}

	declared := map[string]bool{}
	files := 0
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			// Hidden directories, vendored code, fixtures and the Rust
			// build output hold no Keeper Go source.
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "target") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		rel, _ := filepath.Rel(root, path)
		report := func(pos token.Pos, writer string) {
			t.Errorf("%s:%d: release code references keychain.%s, which only tests may call",
				rel, fset.Position(pos).Line, writer)
		}

		if filepath.Dir(path) == here {
			// Inside the package the writers are plain identifiers; the
			// declaration itself is the one reference allowed.
			declarations := map[*ast.Ident]bool{}
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && testOnlyWriters[fn.Name.Name] {
					declarations[fn.Name] = true
					declared[fn.Name.Name] = true
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && testOnlyWriters[id.Name] && !declarations[id] {
					report(id.Pos(), id.Name)
				}
				return true
			})
			return nil
		}

		// Elsewhere a reference is a selector on the name the file imports
		// this package under.
		local := ""
		for _, imp := range file.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p != keychainImport {
				continue
			}
			local = "keychain"
			if imp.Name != nil {
				local = imp.Name.Name
			}
		}
		if local == "" {
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !testOnlyWriters[sel.Sel.Name] {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == local {
				report(sel.Pos(), sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A renamed or removed writer must leave this list too, or the test
	// would pass while guarding nothing.
	for writer := range testOnlyWriters {
		if !declared[writer] {
			t.Errorf("%s is listed as a test-only writer but this package does not declare it", writer)
		}
	}
	if files < 100 {
		t.Fatalf("parsed %d Go files under %s; the walk did not reach the module", files, root)
	}
}
