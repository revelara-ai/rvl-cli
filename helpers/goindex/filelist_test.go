package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// A --file-list replaces the walk: only the listed files' packages load, and
// only their records come back.

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGroupByModuleTakesTheOutermostModuleAndDropsNestedOnes(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod":             "module example.invalid/harbor\n",
		"dock/crane.go":      "package dock\n",
		"tools/go.mod":       "module example.invalid/harbor/tools\n",
		"tools/gen/gen.go":   "package gen\n",
		"svc/ferry/go.mod":   "module example.invalid/ferry\n",
		"svc/ferry/ferry.go": "package ferry\n",
	})
	g := groupByModule(root, []string{"dock/crane.go", "tools/gen/gen.go"})
	if !reflect.DeepEqual(g.modules, []string{root}) {
		t.Fatalf("one module at the root, got %v", g.modules)
	}
	if want := []string{filepath.Join(root, "dock", "crane.go")}; !reflect.DeepEqual(g.byModule[root], want) {
		t.Fatalf("the nested module's file is not the root module's: %v", g.byModule[root])
	}

	// No root module: each service is its own.
	other := t.TempDir()
	writeTree(t, other, map[string]string{
		"svc/ferry/go.mod":   "module example.invalid/ferry\n",
		"svc/ferry/ferry.go": "package ferry\n",
		"loose/main.go":      "package main\n",
	})
	g = groupByModule(other, []string{"svc/ferry/ferry.go", "loose/main.go"})
	if want := []string{filepath.Join(other, "svc", "ferry")}; !reflect.DeepEqual(g.modules, want) {
		t.Fatalf("want the one service module, got %v", g.modules)
	}
}

func TestPackagePatternsNameTheDirectoriesOfTheNonTestFiles(t *testing.T) {
	mod := filepath.Join("/repo")
	got := packagePatterns(mod, []string{
		"/repo/main.go",
		"/repo/dock/crane.go",
		"/repo/dock/hoist.go",
		"/repo/dock/crane_test.go",
		"/repo/quay/quay_test.go",
	})
	if want := []string{".", "./dock"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRetrieveFromAListReadsNoUnlistedPackage(t *testing.T) {
	root := t.TempDir()
	call := func(pkg string) string {
		return "package " + pkg + "\n\nimport \"net/http\"\n\nfunc Fetch() {\n\t_, _ = http.Get(\"http://example.invalid\")\n}\n"
	}
	writeTree(t, root, map[string]string{
		"go.mod":           "module example.invalid/harbor\n\ngo 1.22\n",
		"dock/crane.go":    call("dock"),
		"scratch/crane.go": call("scratch"),
	})
	sites, scan := runRetrieveFrom(root, "harbor", groupByModule(root, []string{"dock/crane.go"}))
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	if len(sites) == 0 {
		t.Fatal("the listed file's call was not retrieved")
	}
	for _, s := range sites {
		if s.File != "dock/crane.go" {
			t.Fatalf("a record from an unlisted file: %q", s.File)
		}
	}
}
