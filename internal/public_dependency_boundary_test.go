package internal

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPublicComputeDependencyBoundary(t *testing.T) {
	root := ".."
	const privateModule = "github.com/GoCodeAlone/workflow-compute"
	isPrivate := func(s string) bool {
		return s == privateModule || strings.HasPrefix(s, privateModule+"/")
	}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && (entry.Name() == ".git" || entry.Name() == "dist" || entry.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if isPrivate(name) {
				t.Errorf("private module import in %s", path)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			for _, field := range strings.Fields(line) {
				if isPrivate(strings.Trim(field, "\"")) {
					t.Errorf("private module reference in %s", name)
				}
			}
		}
	}
	for _, name := range []string{"build.yml", "release.yml", "tag-qualification.yml", "archive-qualification.yml"} {
		data, err := os.ReadFile(filepath.Join(root, ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{
			"GOPRIVATE=github.com/GoCodeAlone/",
			"GOPRIVATE='github.com/GoCodeAlone/",
			"GONOSUMDB=github.com/GoCodeAlone/",
			"x-access-token:${RELEASES_TOKEN}@github.com/GoCodeAlone/",
			"repository: GoCodeAlone/workflow-compute",
			"check-workflow-compute-alignment.sh",
		} {
			if strings.Contains(string(data), forbidden) {
				t.Errorf("private module acquisition in %s", name)
			}
		}
	}
}
