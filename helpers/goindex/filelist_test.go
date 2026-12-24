package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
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

// The stats record counts the files a run was given and the ones it read:
// a given file no loaded package holds is counted as given and not read.
func TestRetrievalStatsCountGivenAndReadFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod":              "module example.invalid/harbor\n\ngo 1.22\n",
		"dock/crane.go":       "package dock\n\nfunc Lift() int { return 1 }\n",
		"dock/inner/go.mod":   "module example.invalid/inner\n\ngo 1.22\n",
		"dock/inner/winch.go": "package inner\n\nfunc Wind() int { return 2 }\n",
	})
	given := []string{"dock/crane.go", "dock/inner/winch.go"}
	_, scan := runRetrieveFrom(root, "harbor", groupByModule(root, given))
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	st := retrievalStatsFor(root, "harbor", given)
	if st.Kind != "retrieval_stats" || st.FilesTotal != 2 || st.FilesParsed != 1 {
		t.Fatalf("got %+v, want 2 given and 1 read", st)
	}
	if st := retrievalStatsFor(root, "harbor", []string{"dock/inner/winch.go"}); st.FilesTotal != 1 || st.FilesParsed != 0 {
		t.Fatalf("got %+v, want 1 given and none read", st)
	}
	if st := retrievalStatsFor(root, "harbor", nil); st.FilesTotal != 1 || st.FilesParsed != 1 {
		t.Fatalf("got %+v, want the one file the run read", st)
	}
}

// A module whose second file imports "C": each file makes one call.
func writeCgoTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod": "module example.test/cgosite\n\ngo 1.22\n",
		"plain.go": "package main\n\nimport (\n\t\"net/http\"\n\t\"time\"\n)\n\n" +
			"func main() {\n\tc := &http.Client{Timeout: 3 * time.Second}\n" +
			"\t_, _ = c.Get(\"https://orders.example.test/ping\")\n\tviaC()\n}\n",
		"cgosite.go": "package main\n\n/*\nstatic int twice(int x) { return 2 * x; }\n*/\nimport \"C\"\n\n" +
			"import (\n\t\"net/http\"\n\t\"time\"\n)\n\n" +
			"func viaC() {\n\tc := &http.Client{Timeout: time.Duration(C.twice(2)) * time.Second}\n" +
			"\t_, _ = c.Get(\"https://ledger.example.test/ping\")\n}\n",
	})
	return root
}

// siteLines is the file:line of each site, once each.
func siteLines(sites []RetrievedSite) map[string]bool {
	got := map[string]bool{}
	for _, s := range sites {
		got[s.File+":"+strconv.Itoa(s.Line)] = true
	}
	return got
}

// With cgo on, a file that imports "C" is read from cgo's copy of it, and its
// sites name the original file and line, with the original source.
func TestRetrieveReadsAFileThatImportsC(t *testing.T) {
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "gcc"
	}
	if _, err := exec.LookPath(cc); err != nil {
		t.Skipf("no C compiler (%s) on the PATH, so cgo cannot build the file: %v", cc, err)
	}
	t.Setenv("CGO_ENABLED", "1")
	root := writeCgoTree(t)
	sites, scan := runRetrieveFrom(root, "cgosite", nil)
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	if want := map[string]bool{"plain.go:10": true, "cgosite.go:15": true}; !reflect.DeepEqual(siteLines(sites), want) {
		t.Fatalf("got sites at %v, want %v", siteLines(sites), want)
	}
	for _, s := range sites {
		if s.File != "cgosite.go" || len(s.Construction) == 0 {
			continue
		}
		if c := s.Construction[0]; c.File != "cgosite.go" || c.Line != 14 ||
			c.Source != "&http.Client{Timeout: time.Duration(C.twice(2)) * time.Second}" {
			t.Fatalf("the construction is not the original file's source: %+v", c)
		}
	}
	if st := retrievalStatsFor(root, "cgosite", nil); st.FilesTotal != 2 || st.FilesParsed != 2 || len(st.FilesUnread) != 0 {
		t.Fatalf("got %+v, want both files read", st)
	}
}

// With cgo off the build leaves the file out, and the stats record says it
// was not read rather than leaving it out too.
func TestRetrieveCountsAFileThatImportsCAsNotReadWithCgoOff(t *testing.T) {
	t.Setenv("CGO_ENABLED", "0")
	root := writeCgoTree(t)
	sites, scan := runRetrieveFrom(root, "cgosite", nil)
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	if want := map[string]bool{"plain.go:10": true}; !reflect.DeepEqual(siteLines(sites), want) {
		t.Fatalf("got sites at %v, want %v", siteLines(sites), want)
	}
	st := retrievalStatsFor(root, "cgosite", nil)
	if st.FilesTotal != 2 || st.FilesParsed != 1 || !reflect.DeepEqual(st.FilesUnread, []string{"cgosite.go"}) {
		t.Fatalf("got %+v, want cgosite.go counted and not read", st)
	}
	st = retrievalStatsFor(root, "cgosite", []string{"plain.go", "cgosite.go"})
	if st.FilesTotal != 2 || st.FilesParsed != 1 || !reflect.DeepEqual(st.FilesUnread, []string{"cgosite.go"}) {
		t.Fatalf("given both files, got %+v, want cgosite.go counted and not read", st)
	}
}

func writeList(t *testing.T, entries ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "files.lst")
	var b []byte
	for _, e := range entries {
		b = append(append(b, e...), 0)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadFileListRefusesAnEntryOutsideTheRoot(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "lantern", "wick.go")
	for _, bad := range []string{"../lantern/wick.go", "dock/../../lantern/wick.go", outside} {
		_, err := readFileList(root, writeList(t, "dock/crane.go", bad))
		if err == nil {
			t.Fatalf("entry %q was accepted", bad)
		}
		if !strings.Contains(err.Error(), bad) {
			t.Fatalf("the error does not name the entry %q: %v", bad, err)
		}
	}
}

func TestReadFileListGroupsRelativeEntries(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod":          "module example.invalid/orchard\n",
		"press/cider.go":  "package press\n",
		"barn/./stall.go": "package barn\n",
	})
	g, err := readFileList(root, writeList(t, "press/cider.go", "barn/./stall.go", "notes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"press/cider.go", "barn/stall.go"}; !reflect.DeepEqual(g.rel, want) {
		t.Fatalf("got %v, want %v", g.rel, want)
	}
	want := []string{filepath.Join(root, "press", "cider.go"), filepath.Join(root, "barn", "stall.go")}
	if !reflect.DeepEqual(g.modules, []string{root}) || !reflect.DeepEqual(g.byModule[root], want) {
		t.Fatalf("got modules %v, files %v", g.modules, g.byModule[root])
	}
}

// A //line directive can name any path; the text of a file outside the
// package must not come back as a snippet.
func TestRetrieveDoesNotReadAFileALineDirectiveNamesOutsideThePackage(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte(strings.Repeat("OUTSIDE-TEXT ", 20)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod": "module example.test/linesite\n\ngo 1.22\n",
		"main.go": "package main\n\nimport (\n\t\"net/http\"\n\t\"time\"\n)\n\n" +
			"//line " + outside + ":1:1\n" +
			"func main() { c := &http.Client{Timeout: 3 * time.Second}; _, _ = c.Get(\"https://orders.example.test/ping\") }\n",
	})
	sites, scan := runRetrieveFrom(root, "linesite", nil)
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	if len(sites) == 0 {
		t.Fatal("got no sites, want the call in main.go")
	}
	for _, s := range sites {
		if b, _ := json.Marshal(s); strings.Contains(string(b), "OUTSIDE-TEXT") {
			t.Fatalf("a snippet holds the text of a file outside the package: %s", b)
		}
	}
}
