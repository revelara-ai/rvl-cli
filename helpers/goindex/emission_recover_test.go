package main

import (
	"os"
	"path/filepath"
	"testing"
)

// a recover() that hands the failure back to the caller is NOT a swallow.

func recoverFixture(t *testing.T, body string) []RetrievedSite {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fx\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := "package fx\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n\n" + body
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got, _ := runRetrieveAll(dir, "t")
	var sw []RetrievedSite
	for _, s := range got {
		if s.ClientType == "recover_block" {
			sw = append(sw, s)
		}
	}
	return sw
}

func TestRecoverAssigningNamedResultIsNotASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func Patch() (e error) {
	defer func() {
		if err := recover(); err != nil {
			e = fmt.Errorf("unexpected panic: %v", err)
		}
	}()
	return nil
}
`)
	if len(sw) != 0 {
		t.Fatalf("propagating recover reported as a swallow: %+v", sw)
	}
}

func TestRecoverThatRepanicsIsNotASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func Repanic() {
	defer func() {
		if err := recover(); err != nil {
			panic(err)
		}
	}()
}
`)
	if len(sw) != 0 {
		t.Fatalf("re-panicking recover reported as a swallow: %+v", sw)
	}
}

// THE CASE THAT MUST STILL FIRE. Discarding the panic with no emission and no
// propagation is the real defect, and the fix must not suppress it.
func TestRecoverThatDiscardsIsStillASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func Discard() {
	defer func() {
		if err := recover(); err != nil {
			_ = err
		}
	}()
}
`)
	if len(sw) != 1 {
		t.Fatalf("a discarding recover must remain a swallow, got %+v", sw)
	}
}

// Scoping check: a function whose NORMAL path assigns the named result but
// whose deferred block discards the panic is still a swallow. Looking at the
// whole function body instead of the recovering block would clear it wrongly.
func TestNormalPathAssignmentDoesNotClearADiscardingRecover(t *testing.T) {
	sw := recoverFixture(t, `
func Mixed() (err error) {
	defer func() {
		if r := recover(); r != nil {
			_ = r
		}
	}()
	err = fmt.Errorf("normal path")
	return err
}
`)
	if len(sw) != 1 {
		t.Fatalf("a discarding recover must survive a normal-path assignment, got %+v", sw)
	}
}

// Judging it against the outer scope finds nothing, which is why the walk is
// per-scope.
func TestRecoverAssigningAnInnerClosuresNamedResultIsNotASwallow(t *testing.T) {
	sw := recoverFixture(t, `
type handler func(int) (int, error)

func Middleware() handler {
	return func(i int) (_ int, retErr error) {
		defer func() {
			if r := recover(); r != nil {
				retErr = fmt.Errorf("panic: %v", r)
			}
		}()
		return i, nil
	}
}
`)
	if len(sw) != 0 {
		t.Fatalf("closure-scoped propagation reported as a swallow: %+v", sw)
	}
}

// ...and a discarding recover inside an inner closure must STILL fire.
func TestDiscardingRecoverInsideAnInnerClosureIsStillASwallow(t *testing.T) {
	sw := recoverFixture(t, `
type handler2 func(int) (int, error)

func Middleware2() handler2 {
	return func(i int) (_ int, retErr error) {
		defer func() {
			if r := recover(); r != nil {
				_ = r
			}
		}()
		return i, nil
	}
}
`)
	if len(sw) != 1 {
		t.Fatalf("a discarding recover in a closure must remain a swallow, got %+v", sw)
	}
}

// an earlier change, third shape. A recover that LOGS through a framework the
// extractor did not know was reported as emitting nothing. A missing framework
// can only ever invent a swallow, never hide one.
func TestRecoverThatLogsViaTheStandardLogPackageIsNotASwallow(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fx\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package fx

import "log"

func Handler() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered: %v", r)
		}
	}()
}
`
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got, _ := runRetrieveAll(dir, "t")
	for _, s := range got {
		if s.ClientType == "recover_block" {
			t.Fatalf("a recover that logs via the stdlib is not a swallow: %+v", s)
		}
	}
}

func TestStandardLogIsRecognisedButLogSubpackagesAreNotDoubleCounted(t *testing.T) {
	if _, ok := emissionFramework("log"); !ok {
		t.Error("the standard log package must be recognised")
	}
	cat, ok := emissionFramework("log/slog")
	if !ok || cat != "log" {
		t.Error("log/slog must still resolve through its own arm")
	}
	for _, p := range []string{"github.com/hashicorp/go-hclog", "k8s.io/klog/v2", "github.com/golang/glog"} {
		if _, ok := emissionFramework(p); !ok {
			t.Errorf("%s must be recognised", p)
		}
	}
	// Not a logger: must stay unrecognised, or every call becomes an emission.
	if _, ok := emissionFramework("github.com/some/logistics"); ok {
		t.Error("a package merely starting with 'log' must not match")
	}
}

// The same panic-to-error idiom one indirection over: the failure goes back
// through a POINTER OUT-PARAMETER rather than a named result. A `defer
// convertPanicToError(&tok, &err)` helper is the ordinary Go way to share this
// across call sites, and nats names the function exactly that.
func TestRecoverAssigningAnErrorOutParamIsNotASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func ConvertPanicToError(e *error) {
	if e == nil || *e != nil {
		return
	} else if err := recover(); err == nil {
		return
	} else {
		*e = fmt.Errorf("%v", err)
	}
}
`)
	if len(sw) != 0 {
		t.Fatalf("propagation through *error reported as a swallow: %+v", sw)
	}
}

// The slice form nats uses for its error LIST.
func TestRecoverAppendingToAnErrorSliceOutParamIsNotASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func ConvertPanicToErrorList(errors *[]error) {
	if errors == nil {
		return
	} else if err := recover(); err == nil {
		return
	} else {
		*errors = append(*errors, fmt.Errorf("%v", err))
	}
}
`)
	if len(sw) != 0 {
		t.Fatalf("propagation through *[]error reported as a swallow: %+v", sw)
	}
}

// A pointer parameter of some OTHER type is not an escape hatch: writing the
// panic into an unrelated out-param still loses the error.
func TestRecoverWritingToANonErrorOutParamIsStillASwallow(t *testing.T) {
	sw := recoverFixture(t, `
func StashIt(msg *string) {
	defer func() {
		if r := recover(); r != nil {
			*msg = fmt.Sprint(r)
		}
	}()
}
`)
	if len(sw) != 1 {
		t.Fatalf("a non-error out-param must not clear the swallow, got %+v", sw)
	}
}

// recoverSourceFixture is recoverFixture for a whole file, so a case can import
// the logger it needs.
func recoverSourceFixture(t *testing.T, src string) []RetrievedSite {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fx\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	got, _ := runRetrieveAll(dir, "t")
	var sw []RetrievedSite
	for _, s := range got {
		if s.ClientType == "recover_block" {
			sw = append(sw, s)
		}
	}
	return sw
}

// The shared recover helper: the handler logs nothing itself but hands the
// value to a function in the same repository that does.
func TestRecoverHandingOffToALocalLoggerIsNotASwallow(t *testing.T) {
	sw := recoverSourceFixture(t, `package fx

import "log/slog"

func Shield(lg *slog.Logger, tag string) {
	v := recover()
	if v == nil {
		return
	}
	reportFault(lg, tag, v)
}

func reportFault(lg *slog.Logger, tag string, r any) {
	lg.Error("shielded worker panicked", "tag", tag, "value", r)
}
`)
	if len(sw) != 0 {
		t.Fatalf("a recover that logs one call away reported as a swallow: %+v", sw)
	}
}

// The same handler, but the helper drops the value: still a swallow.
func TestRecoverHandingOffToALocalNoOpIsStillASwallow(t *testing.T) {
	sw := recoverSourceFixture(t, `package fx

import "log/slog"

func Shield(lg *slog.Logger, tag string) {
	v := recover()
	if v == nil {
		return
	}
	reportFault(lg, tag, v)
}

func reportFault(lg *slog.Logger, tag string, r any) {
	_, _, _ = lg, tag, r
}
`)
	if len(sw) != 1 {
		t.Fatalf("a helper that drops the value must leave the swallow, got %+v", sw)
	}
}

// Only one hop is followed: a logger two calls away does not clear it.
func TestRecoverReachingALoggerTwoHopsAwayIsStillASwallow(t *testing.T) {
	sw := recoverSourceFixture(t, `package fx

import "log/slog"

func Shield(lg *slog.Logger, tag string) {
	v := recover()
	if v == nil {
		return
	}
	relayFault(lg, tag, v)
}

func relayFault(lg *slog.Logger, tag string, r any) {
	reportFault(lg, tag, r)
}

func reportFault(lg *slog.Logger, tag string, r any) {
	lg.Error("shielded worker panicked", "tag", tag, "value", r)
}
`)
	if len(sw) != 1 {
		t.Fatalf("a logger two hops away must not clear the swallow, got %+v", sw)
	}
}

// A call through an interface is not followed, even when the only
// implementation in the repository logs.
func TestRecoverHandingOffThroughAnInterfaceIsStillASwallow(t *testing.T) {
	sw := recoverSourceFixture(t, `package fx

import "log/slog"

type faultSink interface {
	Report(tag string, r any)
}

type slogSink struct{ lg *slog.Logger }

func (s slogSink) Report(tag string, r any) {
	s.lg.Error("shielded worker panicked", "tag", tag, "value", r)
}

var _ faultSink = slogSink{}

func Shield(sink faultSink, tag string) {
	v := recover()
	if v == nil {
		return
	}
	sink.Report(tag, v)
}
`)
	if len(sw) != 1 {
		t.Fatalf("a call through an interface must not clear the swallow, got %+v", sw)
	}
}
