package arch_test

import (
	"bufio"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const modulePrefix = "github.com/gofastercloud/qaudit/"

var forbiddenPkgImports = []string{
	modulePrefix + "cmd",
	modulePrefix + "internal",
	"github.com/spf13/cobra",
	"github.com/modelcontextprotocol/go-sdk",
}

var removedGo127DebugTokens = []string{
	"asynctimerchan",
	"tlsunsafeekm",
	"tlsrsakex",
	"tls3des",
	"tls10server",
	"x509keypairleaf",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), ".."))
}

func TestPkgBoundaryImports(t *testing.T) {
	root := repoRoot(t)
	pkgDir := filepath.Join(root, "pkg")
	fset := token.NewFileSet()

	var parsedFiles int
	err := filepath.WalkDir(pkgDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		file, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Errorf("failed to parse %s: %v", rel, parseErr)
			return nil
		}
		parsedFiles++

		nonCommercialOnly := hasBuildTag(file, "ja4plus_noncommercial")

		for _, imp := range file.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			for _, forbidden := range forbiddenPkgImports {
				if importPath == forbidden || strings.HasPrefix(importPath, forbidden+"/") {
					t.Errorf("%s imports forbidden package %q (pkg/ must remain independent of %s)", rel, importPath, forbidden)
				}
			}

			// Enforce non-commercial JA4+ isolation in default builds.
			if !nonCommercialOnly {
				lower := strings.ToLower(importPath)
				if strings.Contains(lower, "foxio") || strings.Contains(lower, "ja4plus") || strings.Contains(lower, "ja4+") {
					t.Errorf("%s imports non-commercial JA4+ package %q without //go:build ja4plus_noncommercial", rel, importPath)
				}
			}
		}

		// Ensure ja4plus.go remains gated behind ja4plus_noncommercial.
		if strings.HasSuffix(rel, filepath.Join("pkg", "fingerprint", "ja4plus.go")) && !nonCommercialOnly {
			t.Errorf("%s must carry //go:build ja4plus_noncommercial", rel)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", pkgDir, err)
	}
	if parsedFiles == 0 {
		t.Fatalf("expected Go source files under %s, found 0", pkgDir)
	}
}

func TestNoRemovedGo127DebugDirectives(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "build" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		// Parse AST comments and also scan raw lines so build-excluded files are checked uniformly.
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Errorf("failed to parse %s: %v", rel, parseErr)
		} else {
			for _, cg := range file.Comments {
				for _, c := range cg.List {
					checkGoDebugLine(t, rel, c.Text)
				}
			}
		}

		f, openErr := os.Open(path)
		if openErr != nil {
			return openErr
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			checkGoDebugLine(t, rel, sc.Text())
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
}

func checkGoDebugLine(t *testing.T, rel, line string) {
	t.Helper()
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "//go:debug") {
		return
	}
	lower := strings.ToLower(trimmed)
	for _, tok := range removedGo127DebugTokens {
		if strings.Contains(lower, tok) {
			t.Errorf("%s contains removed Go 1.27 //go:debug directive token %q in %q", rel, tok, trimmed)
		}
	}
}

func hasBuildTag(file *ast.File, tag string) bool {
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) {
				expr, err := constraint.Parse(c.Text)
				if err != nil {
					continue
				}
				// Evaluate with only `tag` enabled vs disabled.
				withTag := expr.Eval(func(t string) bool { return t == tag })
				withoutTag := expr.Eval(func(t string) bool { return false })
				if withTag && !withoutTag {
					return true
				}
			}
		}
	}
	return false
}

func TestNoDeletedSprawlPackageImports(t *testing.T) {
	root := repoRoot(t)

	deletedDirs := []string{"pkg/policy", "pkg/intel", "pkg/cbombridge"}
	for _, relDir := range deletedDirs {
		absDir := filepath.Join(root, relDir)
		if _, err := os.Stat(absDir); !os.IsNotExist(err) {
			t.Errorf("deleted sprawl directory %s still exists on disk (stat err: %v)", relDir, err)
		}
	}

	deletedPkgs := []string{
		modulePrefix + "pkg/policy",
		modulePrefix + "pkg/intel",
		modulePrefix + "pkg/cbombridge",
	}

	scanRoots := []string{"cmd", "internal", "pkg", "integrations", "test"}
	fset := token.NewFileSet()
	var parsedFiles int

	for _, dir := range scanRoots {
		absRoot := filepath.Join(root, dir)
		if _, err := os.Stat(absRoot); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Errorf("failed to parse %s: %v", rel, parseErr)
				return nil
			}
			parsedFiles++
			for _, imp := range file.Imports {
				importPath := strings.Trim(imp.Path.Value, `"`)
				for _, deleted := range deletedPkgs {
					if importPath == deleted || strings.HasPrefix(importPath, deleted+"/") {
						t.Errorf("%s imports deleted sprawl package %q", rel, importPath)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", absRoot, err)
		}
	}

	if parsedFiles == 0 {
		t.Fatalf("expected Go source files across %v, found 0", scanRoots)
	}
}

func TestNoPrivateGoFasterCloudImports(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	var parsedFiles int

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "build" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Errorf("failed to parse %s: %v", rel, parseErr)
			return nil
		}
		parsedFiles++
		for _, imp := range file.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(importPath, "github.com/gofastercloud/") &&
				importPath != "github.com/gofastercloud/qaudit" &&
				!strings.HasPrefix(importPath, modulePrefix) {
				t.Errorf("%s imports private repository %q; qaudit must remain standalone OSS", rel, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
	if parsedFiles == 0 {
		t.Fatalf("expected Go source files under %s, found 0", root)
	}
}

func TestGoModZeroPrivateDeps(t *testing.T) {
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "module ") {
			continue
		}
		if strings.Contains(line, "github.com/gofastercloud/") && !strings.Contains(line, "github.com/gofastercloud/qaudit") {
			t.Errorf("go.mod contains private dependency %q; qaudit must have zero private module deps", line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan go.mod: %v", err)
	}
}

func TestNoNormativeComplianceOrOSINTScrapers(t *testing.T) {
	root := repoRoot(t)
	forbiddenDirs := []string{
		"pkg/compliance",
		"pkg/grader",
		"pkg/ct",
		"pkg/osint",
		"pkg/whois",
		"pkg/rdap",
	}
	for _, relDir := range forbiddenDirs {
		if _, err := os.Stat(filepath.Join(root, relDir)); !os.IsNotExist(err) {
			t.Errorf("forbidden normative/OSINT directory %s exists on disk", relDir)
		}
	}

	forbiddenImportTokens := []string{
		"crt.sh",
		"whois",
		"rdap",
		modulePrefix + "pkg/compliance",
		modulePrefix + "pkg/grader",
	}
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "pkg", "integrations"} {
		absRoot := filepath.Join(root, dir)
		if _, err := os.Stat(absRoot); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return walkErr
			}
			rel, _ := filepath.Rel(root, path)
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Errorf("failed to parse %s: %v", rel, parseErr)
				return nil
			}
			for _, imp := range file.Imports {
				importPath := strings.Trim(imp.Path.Value, `"`)
				lower := strings.ToLower(importPath)
				for _, tok := range forbiddenImportTokens {
					if strings.Contains(lower, tok) {
						t.Errorf("%s imports forbidden normative/OSINT package %q", rel, importPath)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", absRoot, err)
		}
	}
}
