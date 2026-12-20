package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A spec for a function the scanned repository declares itself is useful to
// that one repository only, so the packet says where the CALLED function is
// declared. The receiver type is the wrong test: a repository type that embeds
// *sql.DB has the standard library's ExecContext, and that call is a real
// database/sql surface.
func TestAPIInRepoMarksCallsToFunctionsTheRepositoryDeclares(t *testing.T) {
	root := t.TempDir()
	write := func(name, src string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Two modules, as in a monorepo: a call from one into the other is still
	// a call into the repository.
	write("svc/go.mod", "module example.com/shop/svc\n\ngo 1.21\n\n"+
		"require example.com/shop/lib v0.0.0\n\nreplace example.com/shop/lib => ../lib\n")
	write("lib/go.mod", "module example.com/shop/lib\n\ngo 1.21\n")
	write("lib/lib.go", `package lib

func Get(key string) string { return key }
`)
	write("svc/svc.go", `package svc

import (
	"context"
	"database/sql"

	"example.com/shop/lib"
)

type Store struct{ *sql.DB }

type Ledger struct{}

func (Ledger) Query(q string) error { return nil }

func Local(l Ledger) error { return l.Query("x") }

func Promoted(ctx context.Context, s Store) { s.ExecContext(ctx, "x") }

func Dependency(ctx context.Context, db *sql.DB) { db.ExecContext(ctx, "x") }

func Sibling() string { return lib.Get("k") }
`)
	sites, scan := runRetrieveAll(root, "shop")
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	got := map[string]RetrievedSite{}
	for _, s := range sites {
		got[s.Symbol] = s
	}
	for symbol, want := range map[string]bool{
		"Local":      true,
		"Promoted":   false,
		"Dependency": false,
		"Sibling":    true,
	} {
		s, ok := got[symbol]
		if !ok {
			t.Fatalf("no site retrieved in %s; got %+v", symbol, sites)
		}
		if s.Prov.APIInRepo != want {
			t.Errorf("%s: %s.%s api_in_repo = %v, want %v",
				symbol, s.ClientType, s.Method, s.Prov.APIInRepo, want)
		}
	}

	// On the wire the mark is present only when true, so a packet from a
	// repository with no such call is byte-identical to what it was.
	for symbol, want := range map[string]bool{"Local": true, "Dependency": false} {
		b, err := json.Marshal(got[symbol])
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(b), `"api_in_repo":true`); has != want {
			t.Errorf("%s: api_in_repo on the wire = %v, want %v: %s", symbol, has, want, b)
		}
		if !want && strings.Contains(string(b), "api_in_repo") {
			t.Errorf("%s: a false mark must be absent: %s", symbol, b)
		}
	}
}

func TestInRepoMatchesAModulePathOnAPathBoundary(t *testing.T) {
	mods := []string{"example.com/shop"}
	for path, want := range map[string]bool{
		"example.com/shop":          true,
		"example.com/shop/internal": true,
		"example.com/shopping":      false,
		"example.com":               false,
		"net/http":                  false,
	} {
		if got := inRepo(mods, path); got != want {
			t.Errorf("inRepo(%q) = %v, want %v", path, got, want)
		}
	}
}

// A repository type that forwards each method to one library method hides
// the library from the call site. The call is emitted as the library call it
// becomes, so the deadline judged is the one at the call site.
func TestACallThroughAThinRepositoryWrapperIsTheLibraryCall(t *testing.T) {
	root := t.TempDir()
	// An offline stand-in for the pool's package path, just enough to
	// type-check. It sits outside the scanned root: it is not repository code.
	stub := t.TempDir()
	writeIn := func(dir, name, src string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, src string) { t.Helper(); writeIn(root, name, src) }
	writeIn(stub, "go.mod", "module github.com/jackc/pgx/v5\n\ngo 1.21\n")
	writeIn(stub, "pgxpool/pool.go", `package pgxpool

import "context"

type Result struct{ N int64 }

type Pool struct{}

func (*Pool) Exec(ctx context.Context, q string, args ...any) (Result, error) {
	return Result{}, nil
}

func (*Pool) Query(ctx context.Context, q string, args ...any) (Result, error) {
	return Result{}, nil
}
`)
	write("app/go.mod", "module example.com/larder/app\n\ngo 1.21\n\n"+
		"require github.com/jackc/pgx/v5 v5.0.0\n\nreplace github.com/jackc/pgx/v5 => "+stub+"\n")
	write("app/vault/vault.go", `package vault

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

type ShardConns struct{ conns *pgxpool.Pool }

func (s *ShardConns) Exec(c context.Context, q string, args ...any) (pgxpool.Result, error) {
	return s.conns.Exec(c, q, args...)
}

// Two library calls: not followed.
type TwoStep struct{ conns *pgxpool.Pool }

func (s *TwoStep) Exec(c context.Context, q string) (pgxpool.Result, error) {
	if _, err := s.conns.Exec(c, q); err != nil {
		return pgxpool.Result{}, err
	}
	return s.conns.Query(c, q)
}

// A different library method: not followed.
type Renamer struct{ conns *pgxpool.Pool }

func (s *Renamer) Exec(c context.Context, q string) (pgxpool.Result, error) {
	return s.conns.Query(c, q)
}

// Its own context is not the one passed on: not followed.
type Detached struct{ conns *pgxpool.Pool }

func (s *Detached) Exec(c context.Context, q string) (pgxpool.Result, error) {
	return s.conns.Exec(context.Background(), q)
}

// Reaches the library through another repository wrapper: not followed.
type Layered struct{ under *ShardConns }

func (s *Layered) Exec(c context.Context, q string) (pgxpool.Result, error) {
	return s.under.Exec(c, q)
}
`)
	write("app/ledger/ledger.go", `package ledger

import (
	"context"
	"time"

	"example.com/larder/app/vault"
)

type Ledger struct {
	db      *vault.ShardConns
	two     *vault.TwoStep
	renamed *vault.Renamer
	loose   *vault.Detached
	layered *vault.Layered
}

func (l *Ledger) Void(ctx context.Context, ref string) error {
	ctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	_, err := l.db.Exec(ctx, "DELETE FROM entries WHERE ref = $1", ref)
	return err
}

func (l *Ledger) Mark(ref string) error {
	_, err := l.db.Exec(context.Background(), "UPDATE entries SET marked = true WHERE ref = $1", ref)
	return err
}

func (l *Ledger) Twice(ctx context.Context) error {
	_, err := l.two.Exec(ctx, "SELECT 1")
	return err
}

func (l *Ledger) Renamed(ctx context.Context) error {
	_, err := l.renamed.Exec(ctx, "SELECT 1")
	return err
}

func (l *Ledger) Loose(ctx context.Context) error {
	_, err := l.loose.Exec(ctx, "SELECT 1")
	return err
}

func (l *Ledger) Layered(ctx context.Context) error {
	_, err := l.layered.Exec(ctx, "SELECT 1")
	return err
}
`)
	sites, scan := runRetrieveAll(root, "larder")
	if scan.Err != nil {
		t.Fatal(scan.Err)
	}
	const pool = "github.com/jackc/pgx/v5/pgxpool.Pool"
	inLedger := map[string]RetrievedSite{}
	innerEmitted := false
	for _, s := range sites {
		if s.SiteKind != "" {
			continue
		}
		if s.File == "app/ledger/ledger.go" {
			inLedger[s.Symbol] = s
		}
		if s.File == "app/vault/vault.go" && s.Symbol == "Exec" && s.ClientType == pool &&
			strings.Contains(s.CallSite, "s.conns.Exec(c,") {
			innerEmitted = true
		}
	}
	if !innerEmitted {
		t.Errorf("the library call inside the wrapper is no longer emitted: %+v", sites)
	}

	for symbol, wantBound := range map[string]bool{"Void": true, "Mark": false} {
		s, ok := inLedger[symbol]
		if !ok {
			t.Fatalf("no site in %s; got %+v", symbol, inLedger)
		}
		if s.ClientType != pool || s.Method != "Exec" {
			t.Errorf("%s: site is %s.%s, want %s.Exec", symbol, s.ClientType, s.Method, pool)
		}
		if s.Prov.APIInRepo {
			t.Errorf("%s: a library call is marked api_in_repo", symbol)
		}
		if s.Prov.Wrapper != "example.com/larder/app/vault.ShardConns.Exec" {
			t.Errorf("%s: wrapper = %q", symbol, s.Prov.Wrapper)
		}
		if !strings.Contains(s.CallSite, "l.db.Exec(") {
			t.Errorf("%s: snippet is not the caller's: %q", symbol, s.CallSite)
		}
		// The deadline judged is the caller's own.
		if got := strings.Contains(s.Enclosing, "context.WithTimeout"); got != wantBound {
			t.Errorf("%s: enclosing derives a deadline = %v, want %v: %q",
				symbol, got, wantBound, s.Enclosing)
		}
		if !wantBound && !strings.Contains(s.Enclosing, "context.Background()") {
			t.Errorf("%s: enclosing does not hold the unbounded context: %q", symbol, s.Enclosing)
		}
	}
	b, err := json.Marshal(inLedger["Void"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"wrapper":"example.com/larder/app/vault.ShardConns.Exec"`) {
		t.Errorf("the wrapper is not on the wire: %s", b)
	}

	for symbol, wrapper := range map[string]string{
		"Twice":   "TwoStep",
		"Renamed": "Renamer",
		"Loose":   "Detached",
		"Layered": "Layered",
	} {
		s, ok := inLedger[symbol]
		if !ok {
			t.Fatalf("no site in %s; got %+v", symbol, inLedger)
		}
		if want := "example.com/larder/app/vault." + wrapper; s.ClientType != want {
			t.Errorf("%s: client type = %s, want %s (not followed)", symbol, s.ClientType, want)
		}
		if s.Prov.Wrapper != "" {
			t.Errorf("%s: wrapper = %q, want none", symbol, s.Prov.Wrapper)
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"wrapper"`) {
			t.Errorf("%s: an empty wrapper must be absent: %s", symbol, b)
		}
	}
}
