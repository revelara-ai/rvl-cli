// Retrieval mode: emit the SOURCE that bears on a call site, never a verdict.
//
// The split this enforces
//
// Per-language work is RETRIEVAL: mechanical, semantically neutral, no
// reliability opinion. "Here is the function that calls this one." "Here is
// where this client was constructed." That is compiler work and it is genuinely
// cheap to add per language.
//
// Everything in main.go that crossed that line is deliberately absent here.
// There is no ancestor_bounded, no client_phase_only, no derivesDeadline in
// the output. Those encoded reliability knowledge in hand-written name lists,
// which is how a matcher gets rebuilt inside an AST.
//
// Selection must stay neutral too. Callers are included by GRAPH PROXIMITY and a
// byte budget, never by whether their contents look relevant -- filtering on
// content would smuggle the judgement back in through the retrieval policy. When
// the budget truncates, the provenance block says so, so the reader can tell
// "searched everything and found nothing" from "ran out of room".
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/constant"
	"io"
	"io/fs"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/packages"
)

// Retrieval policy knobs.
var (
	maxCallersEmitted = 4
	maxCtorsEmitted   = 2
	maxCalleesEmitted = 4
	maxSnippetBytes   = 2400
)

// Snippet is a piece of retrieved source with enough provenance to cite it.
type Snippet struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol"`
	Source string `json:"source"`
	// Whether the ctx this caller PASSES to the callee was assigned from
	// context.WithTimeout/WithDeadline in this caller's body. This is the
	// dataflow question, and it is the one that matters: main() contains a
	// WithTimeout in almost every Go program, which made the coarser
	// DerivesDeadline flag useless as a verdict input.
	PassesBoundedCtx bool `json:"passes_bounded_ctx,omitempty"`
	// Whether this function itself calls context.WithTimeout/WithDeadline. A FACT
	// about the code, resolved through the type checker so a local helper named
	// WithTimeout cannot spoof it. The judgement -- whether the site is therefore
	// bounded -- stays downstream.
	DerivesDeadline bool `json:"derives_deadline,omitempty"`
}

// RootFact describes a function the upward walk stopped at because nothing in
// this repository calls it. Whether that makes it a genuine program entrypoint
// (so the chain really is complete) or an externally-invoked API (so it is not)
// is a JUDGEMENT, and it belongs to the consumer. The previous entrypointish()
// name list -- matching "Handler", "Middleware", main, Run -- made that call
// here, in a hand-written matcher, and it was the single thing licensing every
// reason-from-absence verdict. These are the structural facts instead.
type RootFact struct {
	Symbol      string `json:"symbol"`
	Package     string `json:"package"`
	Signature   string `json:"signature"`
	Doc         string `json:"doc,omitempty"`
	Exported    bool   `json:"exported"`
	InPkgMain   bool   `json:"in_package_main"`
	RefAsValue  int    `json:"referenced_as_value"` // passed/assigned, not called
}

// Provenance describes what the retriever looked at and what it had to leave
// out. This is metadata about the SEARCH, not a claim about the code.
type Provenance struct {
	CallersTotal    int        `json:"callers_total"`
	CallersIncluded int        `json:"callers_included"`
	AncestryDepth   int        `json:"ancestry_depth_searched"`
	ChainRoots      []RootFact `json:"chain_roots"`
	HitDepthCap     bool       `json:"hit_depth_cap"`
	HitCallerBudget bool       `json:"hit_caller_budget"`
	ClientTypeKnown bool       `json:"client_type_resolved"`
	// The called function is declared in the scanned repository, so the
	// surface is the repository's own code and not an API that other
	// repositories share. Asked of the CALLEE, not of the receiver type: a
	// repository type that embeds *sql.DB has database/sql's ExecContext, and
	// that call is not in the repository. Absent on the wire when false.
	APIInRepo bool `json:"api_in_repo,omitempty"`
	// The call goes through this repository method (pkgpath.Type.Method),
	// which hands it to the library call the site names. Absent when the
	// call is made directly.
	Wrapper string `json:"wrapper,omitempty"`
	CalleesTotal    int        `json:"callees_total"`
	CalleesIncluded int        `json:"callees_included"`

	// The context question, answered structurally. These count the traced
	// ancestry rather than concluding from it: how many distinct functions were
	// reached, and how many of them establish a deadline. All-of-them and
	// none-of-them are very different situations and the difference belongs to
	// the reader.
	AncestorsTraced       int  `json:"ancestors_traced"`
	AncestorsWithDeadline int  `json:"ancestors_with_deadline"`
	EnclosingTakesCtx     bool `json:"enclosing_takes_context"`
	// Direct callers resolved by DATAFLOW rather than by body presence: how
	// many pass a ctx traced to a WithTimeout, out of how many were checked.
	DirectCallers         int  `json:"direct_callers"`
	DirectPassingBounded  int  `json:"direct_callers_passing_bounded_ctx"`
}

// PacketSchema is the version of the emitted packet contract. rvl absorbs
// helper churn behind this number: a consumer that does not know a version
// refuses the stream rather than guessing at its shape. It MUST agree with
// pyindex's and tsindex's PACKET_SCHEMA and rvl_core::PACKET_SCHEMA.
//
// v2 adds const_args (constant-valued arguments at the call site) and
// macro_expansion (always false for Go, which has no macros; mechanical for
// C/C++). v2 is a strict superset of v1.
const PacketSchema = 2

// Lang names the language every packet from this helper was retrieved from,
// spelled the way the sibling helpers spell theirs ("python", "typescript",
// "csharp", "java", "rust", "c_cpp"). It is a constant because it is a property
// of the HELPER, not of any site: goindex only ever reads Go.
//
// Go was the one language that emitted no language at all, which made a Go site
// indistinguishable on the wire from a site whose language could not be
// resolved — and a consumer that cannot tell those apart has to treat both as
// unknown, so the language of every Go surface was silently unavailable
// downstream.
const Lang = "go"

// ConstArg is a constant-valued argument observed at the call site (schema
// v2). Evidence, never a verdict: WHAT the value means (CURLOPT_TIMEOUT vs
// CURLOPT_URL) is library knowledge and belongs to the spec layer. Only
// literals and constants the type checker folds for free are reported — no
// deep constant propagation.
type ConstArg struct {
	// Index is the zero-based position of the argument as written.
	Index int `json:"index"`
	// Name is the keyword/parameter name where the language surface has one;
	// Go calls are purely positional, so it is always absent here.
	Name string `json:"name,omitempty"`
	// Value is the source-level rendering of the folded constant
	// (go/constant's String: `"SELECT 1"` for strings, `50` for ints).
	Value string `json:"value"`
	// How the value was determined: "literal" for a literal token at the
	// call, "named_constant" for a resolved constant reference or folded
	// constant expression (2*time.Second).
	How string `json:"how"`
}

type RetrievedSite struct {
	// Schema is stamped on every record so a stream is self-describing even
	// when lines are split, filtered, or concatenated across helpers.
	Schema int `json:"packet_schema"`
	// SiteKey uniquely identifies this site. A file:line is NOT unique: one
	// location can resolve to several sites with different client types (and
	// different verdicts), so downstream indexes and joins key on this.
	SiteKey string `json:"site_key"`
	// Lang is the language this site was retrieved from, always [Lang] here.
	// Stamped by encodeRetrieved rather than by each construction site, for the
	// same reason Schema and SiteKey are: one funnel means no record kind can
	// be added later that forgets it.
	Lang string `json:"lang"`

	Snapshot   string `json:"snapshot_id"`
	File       string `json:"file_path"`
	Line       int    `json:"line_number"`
	Symbol     string `json:"symbol"`
	Method     string `json:"func"`
	Receiver   string `json:"receiver"`
	ClientType string `json:"client_type"`
	// FrameworkType is set on a reader call (io.ReadAll) only: where the
	// reader comes from, as "net/http.Response.Body" or "os.File". The call
	// names no client, and the reader is what bounds the read, so this is the
	// identity a spec is keyed on. rvl tries it before ClientType. Absent when
	// the origin is not known. It is not part of the site key.
	FrameworkType string `json:"framework_type,omitempty"`

	CallSite  string `json:"snippet"`
	Enclosing string `json:"enclosing_function_body"`

	Callers      []Snippet `json:"callers"`
	// Callees: in-repo functions the enclosing function CALLS. A deadline can be
	// established below the call as easily as above it, so a one-directional walk
	// is structurally half-blind.
	Callees      []Snippet `json:"callees"`
	Construction []Snippet `json:"client_construction"`
	// ConstructionScope says what Construction is. "receiver": the values
	// that reach this call's receiver, traced through the type checker, and
	// possibly none (a library's own value, such as http.DefaultClient).
	// "type": the receiver could not be traced, so these are constructions of
	// the same type found elsewhere in the repository, candidates only. One
	// bounded client must never vouch for another, so downstream reads a
	// "type" construction as evidence to abstain on, never to pass.
	// "unresolved": the receiver was traced to a value built outside this
	// repository (a dependency's call result), so there is no construction to
	// attach and none of the type elsewhere speaks for it. Additive within the
	// v2 packet train, like SiteKind.
	ConstructionScope string `json:"client_construction_scope,omitempty"`
	// PoolReach: the pool this call's receiver traces to, and the entry
	// points that reach it, each a handler or a job (poolreach.go). Absent
	// when the receiver traces to no construction. Additive within the v2
	// packet train.
	PoolReach []PoolReach `json:"pool_reach,omitempty"`
	Prov         Provenance `json:"provenance"`

	// ConstArgs: constant-valued arguments at this call site (schema v2).
	// Emitted as [] when none resolve, so the packet shape is stable.
	ConstArgs []ConstArg `json:"const_args"`
	// MacroExpansion: whether the site sits inside a macro expansion. Go has
	// no macros, so always false here; C/C++ retrievers set it mechanically
	// from expansion locations.
	MacroExpansion bool `json:"macro_expansion"`
	// SiteKind distinguishes what this record inventories. Empty = classic G1
	// client-call site; "server_entry" = an HTTP handler/route/middleware
	// registration (G2); "background_job" = a G3 scheduler/queue
	// registration or worker-loop entry; "emission_point" = a G4
	// emission aggregate; "misuse_shape" = an error-handling
	// shape aggregate (misuse.go); "unsized_construction" = a pool, cache
	// or whole-body read built here (bounds.go); "protective_site" = a rate
	// limiter call (protective.go). Additive default-carrying
	// field within the v2 packet train — not a schema bump.
	SiteKind string `json:"site_kind,omitempty"`
	// Guard is the condition of the innermost if statement whose branch
	// holds the site, as written, and `!(cond)` in its else branch. Set on a
	// construction_fields site only (construction.go): a TLS setting made
	// under `if opts.Insecure` is the user's opt-out, not the code's default.
	// Absent when no if in the function holds it.
	Guard string `json:"guard,omitempty"`
	// GuardParams are the parameters of the function holding the site that
	// Guard reads by bare name, sorted: `if insecure` on the caller's
	// argument is an opt-out, on a local it is not. Absent when there are
	// none.
	GuardParams []string `json:"guard_params,omitempty"`
}

// --- G3 background-job registration surfaces ---
//
// jobFrameworks lists the scheduler/queue surfaces whose registration calls
// (and worker-loop entries) are emitted as background_job sites. Like
// ioMethods this is a RETRIEVAL selection table, not a judgment: it picks
// WHICH sites to surface; whether a registration needs a bound is spec
// knowledge (ApiSpec.site_kinds downstream). Detection is TYPE-driven — the
// callee must RESOLVE into the framework's package path — so an unresolved or
// same-named local method is never guessed at (abstain-by-omission).
var jobFrameworks = []struct {
	pkg        string          // exact package path, or a path prefix (versioned modules append /vN)
	methods    map[string]bool // registration / loop-entry functions
	clientType string          // canonical identity when the receiver is not a typed value (package funcs)
}{
	{"github.com/robfig/cron", map[string]bool{"AddFunc": true, "AddJob": true, "Schedule": true}, "github.com/robfig/cron.Cron"},
	{"github.com/hibiken/asynq", map[string]bool{"HandleFunc": true, "Handle": true}, "github.com/hibiken/asynq.ServeMux"},
	{"github.com/riverqueue/river", map[string]bool{"AddWorker": true, "AddWorkerSafely": true}, "github.com/riverqueue/river"},
	// gocron/v2 registers s.NewJob(gocron.DurationJob(d), gocron.NewTask(f)).
	// NewTask is the row, not NewJob: the job function is its argument.
	{"github.com/go-co-op/gocron", map[string]bool{"NewTask": true}, "github.com/go-co-op/gocron.Scheduler"},
	{"time", map[string]bool{"NewTicker": true, "Tick": true}, "time.Ticker"},
}

// jobFrameworkType returns the canonical framework identity for a callee that
// registers background work, or "" when the callee is not a recognized
// registration surface. Matching is on the callee's RESOLVED package path
// (exact, or a subpackage/versioned suffix), never on the receiver's text.
func jobFrameworkType(callee *types.Func) string {
	pkg := callee.Pkg()
	if pkg == nil {
		return ""
	}
	path := pkg.Path()
	for _, fw := range jobFrameworks {
		if !fw.methods[callee.Name()] {
			continue
		}
		if path == fw.pkg || strings.HasPrefix(path, fw.pkg+"/") {
			return fw.clientType
		}
	}
	return ""
}

// siteKindServerEntry mirrors rvl_core::SITE_KIND_SERVER_ENTRY.
const siteKindServerEntry = "server_entry"

// serverEntryFrameworks maps a framework router TYPE (version-normalized, see
// normalizeVersionedType) to the registration methods that inventory a
// server-entry point on it. RETRIEVAL, not judgement: the table names the
// mainstream framework surfaces the type information can identify
// mechanically; an unknown router type abstains (no emission) rather than
// guessing. Middleware attachment verbs (Use, Mount, Route) ride the same
// table — the evaluator downstream distinguishes them by method name.
var serverEntryFrameworks = map[string]map[string]bool{
	"net/http.ServeMux": {"Handle": true, "HandleFunc": true},
	"github.com/gorilla/mux.Router": {
		"Handle": true, "HandleFunc": true, "Use": true,
	},
	"github.com/gin-gonic/gin.Engine": {
		"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
		"HEAD": true, "OPTIONS": true, "Any": true, "Handle": true, "Use": true,
	},
	"github.com/gin-gonic/gin.RouterGroup": {
		"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
		"HEAD": true, "OPTIONS": true, "Any": true, "Handle": true, "Use": true,
	},
	"github.com/labstack/echo.Echo": {
		"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
		"HEAD": true, "OPTIONS": true, "Any": true, "Add": true, "Use": true,
	},
	"github.com/labstack/echo.Group": {
		"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
		"HEAD": true, "OPTIONS": true, "Any": true, "Add": true, "Use": true,
	},
	"github.com/go-chi/chi.Mux": {
		"Get": true, "Post": true, "Put": true, "Delete": true, "Patch": true,
		"Head": true, "Options": true, "Handle": true, "HandleFunc": true,
		"Method": true, "MethodFunc": true, "Use": true, "Route": true, "Mount": true,
	},
	"github.com/go-chi/chi.Router": {
		"Get": true, "Post": true, "Put": true, "Delete": true, "Patch": true,
		"Head": true, "Options": true, "Handle": true, "HandleFunc": true,
		"Method": true, "MethodFunc": true, "Use": true, "Route": true, "Mount": true,
	},
}

// Package-level registration functions (no receiver type to resolve), keyed
// by the type checker's FullName.
var serverEntryPkgFuncs = map[string]string{
	"net/http.Handle":     "net/http",
	"net/http.HandleFunc": "net/http",
}

// normalizeVersionedType strips a Go-modules major-version segment from a
// type string's package path ("github.com/go-chi/chi/v5.Mux" ->
// "github.com/go-chi/chi.Mux") so one table row covers every major version.
func normalizeVersionedType(t string) string {
	dot := strings.LastIndex(t, ".")
	if dot < 0 {
		return t
	}
	pkg, name := t[:dot], t[dot+1:]
	if slash := strings.LastIndex(pkg, "/"); slash >= 0 {
		last := pkg[slash+1:]
		if len(last) >= 2 && last[0] == 'v' && isAllDigits(last[1:]) {
			pkg = pkg[:slash]
		}
	}
	return pkg + "." + name
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// serverEntryClientType reports whether a selector call is a server-entry
// registration the table recognizes, and the framework identity to stamp as
// client_type. Resolution is fully typed: a receiver whose type does not
// resolve to a known router type abstains, never guesses.
//
// A service's own router type that embeds a known router (an unnamed field,
// pointer or value) and wraps its registration methods is that router: its
// mux.Handle(...) is the registration, with the handler in the call text,
// while the forwarding call inside the wrapper names no handler. One level
// of embedding only, and only for a type the repository declares; a router
// held in a named field abstains.
func serverEntryClientType(info *types.Info, sel *ast.SelectorExpr, callee *types.Func, repoMods []string) (string, bool) {
	if callee == nil {
		return "", false
	}
	if ct, ok := serverEntryPkgFuncs[callee.FullName()]; ok {
		return ct, true
	}
	t := info.TypeOf(sel.X)
	if t == nil {
		return "", false
	}
	typeStr := strings.TrimPrefix(t.String(), "*")
	methods, known := serverEntryFrameworks[normalizeVersionedType(typeStr)]
	if known {
		if !methods[callee.Name()] {
			return "", false
		}
		return typeStr, true
	}
	return embeddedRouterType(t, callee.Name(), repoMods)
}

// embeddedRouterType returns the known router type that t, a repository
// type, embeds directly and whose registration methods include method.
func embeddedRouterType(t types.Type, method string, repoMods []string) (string, bool) {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj().Pkg() == nil || !inRepo(repoMods, named.Obj().Pkg().Path()) {
		return "", false
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return "", false
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Embedded() {
			continue
		}
		typeStr := strings.TrimPrefix(f.Type().String(), "*")
		if methods, known := serverEntryFrameworks[normalizeVersionedType(typeStr)]; known && methods[method] {
			return typeStr, true
		}
	}
	return "", false
}

type srcIndex struct {
	files map[string][]byte
}

func (s *srcIndex) text(pkg *packages.Package, from, to ast.Node) string {
	f1, o1 := s.offset(pkg, from.Pos())
	f2, o2 := s.offset(pkg, to.End())
	b := s.read(f1)
	if f1 != f2 || b == nil || o1 < 0 || o2 > len(b) || o1 >= o2 {
		return ""
	}
	out := string(b[o1:o2])
	if len(out) > maxSnippetBytes {
		out = out[:maxSnippetBytes] + "\n// ... truncated"
	}
	return out
}

// span is the byte length of n's source, before any truncation.
func (s *srcIndex) span(pkg *packages.Package, n ast.Node) int {
	_, o1 := s.offset(pkg, n.Pos())
	_, o2 := s.offset(pkg, n.End())
	if o1 < 0 || o2 < o1 {
		return 0
	}
	return o2 - o1
}

func (s *srcIndex) read(filename string) []byte {
	b, ok := s.files[filename]
	if !ok {
		// #nosec G304 -- filename is a file the package loader parsed, or one
		// of the package's own source files that a //line directive names
		// (offset refuses any other), and reading those is what this helper is for.
		raw, err := os.ReadFile(filename)
		if err != nil {
			raw = nil
		}
		s.files[filename] = raw
		b = raw
	}
	return b
}

// offset is pos as a byte offset into the file a reader sees. A //line
// directive (cgo's copy of a file that imports "C") moves the position to
// the original file, where the copy's offset means nothing, so the offset is
// found there from the line and column. -1 when that file does not hold them,
// or is not one of the package's own source files: a //line directive in a
// scanned file can name any path, and its text must not reach a snippet.
func (s *srcIndex) offset(pkg *packages.Package, pos token.Pos) (string, int) {
	p := pkg.Fset.Position(pos)
	if pkg.Fset.PositionFor(pos, false).Filename == p.Filename {
		return p.Filename, p.Offset
	}
	if p.Line < 1 || p.Column < 1 || !slices.Contains(pkg.GoFiles, p.Filename) {
		return p.Filename, -1
	}
	b := s.read(p.Filename)
	start := 0
	for line := 1; line < p.Line; line++ {
		i := bytes.IndexByte(b[start:], '\n')
		if i < 0 {
			return p.Filename, -1
		}
		start += i + 1
	}
	end := len(b)
	if i := bytes.IndexByte(b[start:], '\n'); i >= 0 {
		end = start + i
	}
	if off := start + p.Column - 1; off <= end {
		return p.Filename, off
	}
	return p.Filename, -1
}

type retFunc struct {
	id        string
	name      string
	file      string
	line      int
	pkg       *packages.Package
	decl      *ast.FuncDecl
	pkgName   string
	sig       string
	doc       string
	exported  bool
	refAsVal  int
	derivesDl bool
	takesCtx  bool
}

func (f *retFunc) root() RootFact {
	return RootFact{Symbol: f.name, Package: f.pkgName, Signature: f.sig,
		Doc: f.doc, Exported: f.exported, InPkgMain: f.pkgName == "main",
		RefAsValue: f.refAsVal}
}

// ctxArg returns the identifier passed in the context.Context position, if the
// argument is a plain variable. Anything more complex (a call result, a field
// selector) is not traced and reports false, which keeps the analysis sound in
// the direction that matters: unknown never becomes bounded.
func ctxArg(info *types.Info, call *ast.CallExpr) *ast.Ident {
	for _, a := range call.Args {
		t := info.TypeOf(a)
		if t == nil || !strings.HasSuffix(t.String(), "context.Context") {
			continue
		}
		if id, ok := a.(*ast.Ident); ok {
			return id
		}
		return nil
	}
	return nil
}

// assignedFromDeadline reports whether `name` was assigned from
// context.WithTimeout/WithDeadline anywhere in this body.
//
// Deliberately does not model shadowing or reassignment order: a name assigned
// from WithTimeout and later reassigned to something unbounded would read as
// bounded here. That is a known unsoundness, it is rare in practice, and the
// alternative is a full CFG. It is recorded rather than hidden.
func assignedFromDeadline(info *types.Info, body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		names := false
		for _, l := range as.Lhs {
			if id, ok := l.(*ast.Ident); ok && id.Name == name {
				names = true
			}
		}
		if !names {
			return true
		}
		for _, r := range as.Rhs {
			if c, ok := r.(*ast.CallExpr); ok && isContextDeadline(info, c) {
				found = true
			}
		}
		return true
	})
	return found
}

// passesBoundedCtx reports whether EVERY call from `caller` to `callee` passes a
// ctx traced to a deadline. Every, not any: one unbounded call path is real
// exposure, and reporting the caller as bounded would hide it.
func passesBoundedCtx(info *types.Info, caller *ast.FuncDecl, calleeID string,
	funcs map[string]*retFunc) bool {
	if caller.Body == nil {
		return false
	}
	sawCall, allBounded := false, true
	ast.Inspect(caller.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var fn *types.Func
		switch f := c.Fun.(type) {
		case *ast.Ident:
			fn, _ = info.Uses[f].(*types.Func)
		case *ast.SelectorExpr:
			fn, _ = info.Uses[f.Sel].(*types.Func)
		}
		if fn == nil || fn.FullName() != calleeID {
			return true
		}
		sawCall = true
		id := ctxArg(info, c)
		if id == nil || !assignedFromDeadline(info, caller.Body, id.Name) {
			allBounded = false
		}
		return true
	})
	return sawCall && allBounded
}

// libWrapper is a repository method that hands its call on to one library
// method of the same name. A call to it is emitted as that library call.
type libWrapper struct {
	inner      *types.Func
	clientType string // the inner call's receiver type
	name       string // the wrapper, as pkgpath.Type.Method
}

// localWrappers returns the methods declared in the scanned repository whose
// body makes exactly one call to a method of a type from outside it, that
// call has the method's own name, and its first argument is the method's own
// context.Context parameter. Keyed like localEmitters. One hop only: a method
// that reaches the library through another repository method makes no
// library call itself, so it is not listed.
func localWrappers(pkgs []*packages.Package, repoMods []string) map[string]libWrapper {
	out := map[string]libWrapper{}
	for _, p := range pkgs {
		if p.TypesInfo == nil {
			continue
		}
		info := p.TypesInfo
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil || fd.Recv == nil {
					continue
				}
				fn, ok := info.Defs[fd.Name].(*types.Func)
				if !ok {
					continue
				}
				recv := fn.Type().(*types.Signature).Recv().Type()
				if ptr, isPtr := recv.(*types.Pointer); isPtr {
					recv = ptr.Elem()
				}
				named, ok := recv.(*types.Named)
				if !ok || named.Obj().Pkg() == nil || !inRepo(repoMods, named.Obj().Pkg().Path()) {
					continue
				}
				ctx := ctxParam(info, fd)
				if ctx == nil {
					continue
				}
				var only *ast.CallExpr
				var inner *types.Func
				calls := 0
				ast.Inspect(fd.Body, func(x ast.Node) bool {
					c, isCall := x.(*ast.CallExpr)
					if !isCall {
						return true
					}
					sel, isSel := c.Fun.(*ast.SelectorExpr)
					if !isSel {
						return true
					}
					m, _ := info.Uses[sel.Sel].(*types.Func)
					if m == nil || m.Pkg() == nil || inRepo(repoMods, m.Pkg().Path()) ||
						m.Type().(*types.Signature).Recv() == nil {
						return true
					}
					calls++
					only, inner = c, m
					return true
				})
				if calls != 1 || inner.Name() != fn.Name() || len(only.Args) == 0 {
					continue
				}
				if arg, isID := only.Args[0].(*ast.Ident); !isID || info.Uses[arg] != ctx {
					continue
				}
				t := info.TypeOf(only.Fun.(*ast.SelectorExpr).X)
				if t == nil {
					continue
				}
				out[emitterKey(fn)] = libWrapper{
					inner:      inner,
					clientType: strings.TrimPrefix(t.String(), "*"),
					name: named.Obj().Pkg().Path() + "." + named.Obj().Name() +
						"." + fn.Name(),
				}
			}
		}
	}
	return out
}

// ctxParam returns the first context.Context parameter of fd, or nil.
func ctxParam(info *types.Info, fd *ast.FuncDecl) *types.Var {
	for _, fld := range fd.Type.Params.List {
		for _, n := range fld.Names {
			v, _ := info.Defs[n].(*types.Var)
			if v != nil && v.Type().String() == "context.Context" {
				return v
			}
		}
	}
	return nil
}

// constArgs reports the arguments of `call` whose values the type checker
// folds to constants, for free (schema v2). A literal token reports as
// "literal"; a resolved constant reference or folded constant expression
// (maxRetries, 2*time.Second) reports as "named_constant". Retrieval only:
// no deep constant propagation, no opinion about what a value means.
func constArgs(info *types.Info, call *ast.CallExpr) []ConstArg {
	out := []ConstArg{}
	for i, a := range call.Args {
		tv, ok := info.Types[a]
		if !ok || tv.Value == nil {
			continue
		}
		how := "named_constant"
		if _, isLit := a.(*ast.BasicLit); isLit {
			how = "literal"
		}
		out = append(out, ConstArg{Index: i, Value: tv.Value.ExactString(), How: how})
	}
	return out
}

// loadMode is what every goindex load asks go/packages for. NeedDeps stays:
// without it dependencies come from compiler export data, which means
// `go list -export` compiling the whole graph on a cold build cache -- a fresh
// CI runner, a new HOME -- and that blows the pre-commit hook's 10s cap.
const loadMode = packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
	packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps

// loadConfig is the one packages.Config every goindex load uses.
//
// DEPENDENCY BODIES ARE DROPPED AT PARSE TIME. This is how gopls type-checks
// dependencies.
//
// The failure to avoid is the inverse: a module file mistaken for a dependency
// loses its bodies and its call sites vanish without a word. So the module is
// recognised by its path as given AND as symlinks resolve it, and anything
// under that directory keeps its bodies -- including an in-tree module pulled
// in by a `replace`, which costs memory, never sites.
func loadConfig(dir string) *packages.Config {
	sep := string(filepath.Separator)
	// go/packages reports absolute filenames; a relative dir would match none
	// of them and strip every module body.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	prefixes := []string{filepath.Clean(dir) + sep}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		prefixes = append(prefixes, filepath.Clean(real)+sep)
	}
	inModule := func(filename string) bool {
		for _, p := range prefixes {
			if rest, ok := strings.CutPrefix(filename, p); ok {
				// A vendored copy is a dependency that happens to live here.
				return !strings.HasPrefix(rest, "vendor"+sep)
			}
		}
		return false
	}
	return &packages.Config{
		Mode: loadMode, Dir: dir, Tests: false,
		ParseFile: func(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
			if inModule(filename) {
				// go/packages' own default for a file it will hand back.
				return parser.ParseFile(fset, filename, src, parser.AllErrors|parser.ParseComments)
			}
			f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
			// A module file that imports "C" reaches us as cgo's copy in the
			// build cache, whose //line directives name the original file. It
			// is the module's code, not a dependency's, so it keeps its bodies.
			if f != nil && inModule(fset.Position(f.Package).Filename) {
				return parser.ParseFile(fset, filename, src, parser.AllErrors|parser.ParseComments)
			}
			if f != nil {
				for _, d := range f.Decls {
					if fd, ok := d.(*ast.FuncDecl); ok {
						fd.Body = nil
					}
				}
			}
			return f, err
		},
	}
}

// runRetrieve builds the index and emits retrieved source per I/O call site.
var lastRepoConfig RepoConfig

// filesRead is every repo-relative Go file, tests and vendor aside, that a
// loaded package of this run held: the files the run read. Reset by
// runRetrieveFrom.
var filesRead = map[string]bool{}

// filesUnbuilt is every repo-relative Go file, tests and vendor aside, that
// imports "C" and that the build left out only because cgo is off: files the
// run did not read. Reset with filesRead.
var filesUnbuilt = map[string]bool{}

// noteUnbuilt records the files of p that the build left out only because cgo
// is off. A file left out for another reason (another GOOS, a build tag) is
// not part of this build either way and is not counted.
func noteUnbuilt(root string, p *packages.Package) {
	ctxt := build.Default
	ctxt.CgoEnabled = true
	for _, name := range p.IgnoredFiles {
		r, err := filepath.Rel(root, name)
		r = filepath.ToSlash(r)
		if err != nil || !strings.HasSuffix(r, ".go") || strings.HasSuffix(r, "_test.go") ||
			strings.HasPrefix(r, "vendor/") || strings.HasPrefix(r, "../") {
			continue
		}
		if ok, err := ctxt.MatchFile(filepath.Dir(name), filepath.Base(name)); err != nil || !ok {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			continue
		}
		for _, im := range f.Imports {
			if im.Path.Value == `"C"` {
				filesUnbuilt[r] = true
			}
		}
	}
}

// runRetrieveModule loads ONE module. `moduleDir` is where packages are loaded
// from; `root` stays the REPO root so every emitted file_path is repo-relative
// regardless of which module produced it -- downstream (--changed-only, the
// packet index) keys on repo-relative paths.
//
// The `loaded` result separates a module that HELD no Go from one that could
// not be READ. False with a nil error means the module matched no packages --
// it is EMPTY, and the caller must carry on to the next module.
//
// The census is this module's retrieval denominator (see RetrievalCensus),
// counted in the same walk that emits the sites so the two cannot disagree
// about which functions were visited.
//
// `given` is the module's files from a --file-list (absolute paths), or nil to
// load every package of the module. Given files, only the packages of their
// directories load, and no directory is walked.
func runRetrieveModule(moduleDir, root, name string, repoMods []string, given []string) (sites []RetrievedSite, census RetrievalCensus, loaded bool, err error) {
	patterns := []string{"./..."}
	if given != nil {
		patterns = packagePatterns(moduleDir, given)
		if len(patterns) == 0 {
			return nil, census, false, nil
		}
	}
	pkgs, err := packages.Load(loadConfig(moduleDir), patterns...)
	// A LOAD THAT FAILED IS NOT A SCAN THAT FOUND NOTHING.
	// This arm used to print "load failed:" and return nil, and main then
	// exited 0 -- so on a machine with no Go toolchain rvl recorded a
	// SUCCESSFUL retrieval of zero sites, byte-identical to a genuinely empty
	// repo. Every honesty mechanism downstream (the coverage note, the NOT
	// CLEAN verdict, --strict) keys on a lane that FAILED, so all of them
	// stayed silent over code nothing had read. The loader errored, or it
	// returned packages that carry no type information: in both of those Go
	// source EXISTS and was not read, so both stay errors.
	if err != nil {
		return nil, census, false, fmt.Errorf("go/packages could not load %s: %w", moduleDir, err)
	}
	// ...BUT NEITHER IS AN EMPTY MODULE A LOAD THAT FAILED. This arm used to
	// error too, on the reasoning that it was the same fact one depth down. It is
	// not.
	if len(pkgs) == 0 {
		return nil, census, false, nil
	}
	usable := 0
	for _, p := range pkgs {
		if p.TypesInfo != nil {
			usable++
		}
	}
	if usable == 0 {
		return nil, census, false, fmt.Errorf(
			"go/packages returned %d package(s) under %s but none carried type information, "+
				"so no Go source was analysed", len(pkgs), moduleDir)
	}
	src := &srcIndex{files: map[string][]byte{}}
	var configFacts []ConfigFact
	funcs := map[string]*retFunc{}
	callers := map[string][]*retFunc{}
	ctorsByType := map[string][]*retFunc{}   // type -> functions returning it
	litsByType := map[string][]Snippet{}     // type -> composite literal sites
	// Assignments whose RHS produces the type, keyed by type AND by the field or
	// variable assigned. This is what reaches third-party clients: the
	// constructor lives in the dependency (redis.NewClient, stripe.New) so it is
	// absent from ctorsByType, but the CALL to it is in this repo along with the
	// options literal carrying the timeouts. What those options MEAN is library
	// knowledge and belongs to the spec layer.
	assignsByType := map[string][]Snippet{}
	assignsByName := map[string][]Snippet{}
	reach := newReachIndex(pkgs)

	rel := func(p *packages.Package, n ast.Node) (string, int) {
		pos := p.Fset.Position(n.Pos())
		r, _ := filepath.Rel(root, pos.Filename)
		return filepath.ToSlash(r), pos.Line
	}

	// pass 1: declarations, constructors, composite literals
	for _, p := range pkgs {
		noteUnbuilt(root, p)
		if p.TypesInfo == nil {
			continue
		}
		for _, f := range p.Syntax {
			fp, _ := rel(p, f)
			// "../": cgo's generated glue, which lives in the build cache.
			if strings.HasSuffix(fp, "_test.go") || strings.HasPrefix(fp, "vendor/") ||
				strings.HasPrefix(fp, "../") {
				continue
			}
			filesRead[fp] = true
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				obj, ok := p.TypesInfo.Defs[fd.Name].(*types.Func)
				if !ok {
					continue
				}
				file, line := rel(p, fd)
				doc := ""
				if fd.Doc != nil && len(fd.Doc.List) > 0 {
					doc = strings.TrimPrefix(fd.Doc.List[0].Text, "// ")
				}
				rf := &retFunc{id: obj.FullName(), name: fd.Name.Name, file: file,
					line: line, pkg: p, decl: fd, pkgName: p.Name,
					sig: obj.Type().String(), doc: doc, exported: obj.Exported(),
					takesCtx: typedHasCtxParam(p.TypesInfo, fd)}
				ast.Inspect(fd.Body, func(x ast.Node) bool {
					if c, ok := x.(*ast.CallExpr); ok && isContextDeadline(p.TypesInfo, c) {
						rf.derivesDl = true
					}
					return true
				})
				funcs[rf.id] = rf

				// a function returning type T is a plausible construction site for T
				if sig, ok := obj.Type().(*types.Signature); ok && sig.Results() != nil {
					for i := 0; i < sig.Results().Len(); i++ {
						t := strings.TrimPrefix(sig.Results().At(i).Type().String(), "*")
						ctorsByType[t] = append(ctorsByType[t], rf)
					}
				}
			}
			ast.Inspect(f, func(x ast.Node) bool {
				if as, ok := x.(*ast.AssignStmt); ok {
					for i, rhs := range as.Rhs {
						call, isCall := rhs.(*ast.CallExpr)
						if !isCall || i >= len(as.Lhs) {
							continue
						}
						t := p.TypesInfo.TypeOf(call)
						if t == nil {
							continue
						}
						key := strings.TrimPrefix(t.String(), "*")
						file, line := rel(p, as)
						// Whole statement, so the options literal and its
						// timeout fields come with it.
						sn := Snippet{File: file, Line: line, Symbol: key,
							Source: src.text(p, as, as)}
						assignsByType[key] = append(assignsByType[key], sn)
						switch l := as.Lhs[i].(type) {
						case *ast.SelectorExpr:
							assignsByName[l.Sel.Name] = append(assignsByName[l.Sel.Name], sn)
						case *ast.Ident:
							assignsByName[l.Name] = append(assignsByName[l.Name], sn)
						}
					}
					return true
				}
				cl, ok := x.(*ast.CompositeLit)
				if !ok {
					return true
				}
				t := p.TypesInfo.TypeOf(cl)
				if t == nil {
					return true
				}
				key := strings.TrimPrefix(t.String(), "*")
				file, line := rel(p, cl)
				litsByType[key] = append(litsByType[key],
					Snippet{File: file, Line: line, Symbol: key, Source: src.text(p, cl, cl)})
				var fields, zeroFields []string
				for _, el := range cl.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							fields = append(fields, id.Name)
							if isConstantZero(p.TypesInfo, kv.Value) {
								zeroFields = append(zeroFields, id.Name)
							}
						}
					}
				}
				if len(fields) > 0 {
					configFacts = append(configFacts, ConfigFact{Type: key, Fields: fields,
						ZeroFields: zeroFields,
						File: file, Line: line, Source: src.text(p, cl, cl)})
				}
				return true
			})
			reach.collect(p, f, src, rel)
		}
	}
	reach.finish()

	callees := map[string][]*retFunc{}

	// pass 2: caller edges by resolved identity
	for _, p := range pkgs {
		if p.TypesInfo == nil {
			continue
		}
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				obj, ok := p.TypesInfo.Defs[fd.Name].(*types.Func)
				if !ok {
					continue
				}
				me := funcs[obj.FullName()]
				if me == nil {
					continue
				}
				inCallPos := map[ast.Node]bool{}
				ast.Inspect(fd.Body, func(x ast.Node) bool {
					c, ok := x.(*ast.CallExpr)
					if !ok {
						return true
					}
					var callee *types.Func
					switch fun := c.Fun.(type) {
					case *ast.Ident:
						callee, _ = p.TypesInfo.Uses[fun].(*types.Func)
						inCallPos[fun] = true
					case *ast.SelectorExpr:
						callee, _ = p.TypesInfo.Uses[fun.Sel].(*types.Func)
						inCallPos[fun.Sel] = true
					}
					if callee != nil {
						if target, known := funcs[callee.FullName()]; known {
							callers[callee.FullName()] = append(callers[callee.FullName()], me)
							callees[me.id] = append(callees[me.id], target)
						}
					}
					return true
				})
				// A func named but NOT called is handed somewhere -- a router, a
				// struct field, a goroutine. That is mechanical evidence it may be
				// invoked indirectly, which is exactly what the consumer needs to
				// judge whether "no in-repo callers" means "unreachable root".
				ast.Inspect(fd.Body, func(x ast.Node) bool {
					id, ok := x.(*ast.Ident)
					if !ok || inCallPos[id] {
						return true
					}
					if fn, ok := p.TypesInfo.Uses[id].(*types.Func); ok {
						if rf := funcs[fn.FullName()]; rf != nil {
							rf.refAsVal++
						}
					}
					return true
				})
			}
		}
	}

	// ancestors walks upward by proximity only. No content inspection.
	// ancestors walks upward by proximity only, and REPORTS the functions it
	// stopped at rather than classifying them. No content inspection, no name
	// matching -- the roots go to the consumer with their structural facts.
	ancestors := func(start *retFunc) ([]*retFunc, int, []RootFact, bool) {
		seen := map[string]bool{start.id: true}
		frontier := []*retFunc{start}
		var ordered []*retFunc
		var roots []RootFact
		rootSeen := map[string]bool{}
		depth := 0
		for ; depth < maxChainDepth && len(frontier) > 0; depth++ {
			var next []*retFunc
			for _, cur := range frontier {
				cs := callers[cur.id]
				if len(cs) == 0 {
					if !rootSeen[cur.id] {
						rootSeen[cur.id] = true
						roots = append(roots, cur.root())
					}
					continue
				}
				for _, c := range cs {
					if seen[c.id] {
						continue
					}
					seen[c.id] = true
					ordered = append(ordered, c)
					next = append(next, c)
				}
			}
			frontier = next
		}
		return ordered, depth, roots, len(frontier) > 0
	}

	pools := newPoolIndex(pkgs, reach, funcs, rel, repoMods)
	wrappers := localWrappers(pkgs, repoMods)

	lastRepoConfig = RepoConfig{Kind: "repo_config", Snapshot: name, Constructions: append(lastRepoConfig.Constructions, configFacts...)}

	var out []RetrievedSite
	census = newRetrievalCensus()
	for _, p := range pkgs {
		if p.TypesInfo == nil {
			continue
		}
		info := p.TypesInfo
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				obj, ok := info.Defs[fd.Name].(*types.Func)
				if !ok {
					continue
				}
				me := funcs[obj.FullName()]
				if me == nil {
					continue
				}
				// The function literals open around the node being visited,
				// innermost last.
				var lits []*ast.FuncLit
				var stack []ast.Node
				ast.Inspect(fd.Body, func(x ast.Node) bool {
					if x == nil {
						if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
							lits = lits[:len(lits)-1]
						}
						stack = stack[:len(stack)-1]
						return true
					}
					stack = append(stack, x)
					if fl, ok := x.(*ast.FuncLit); ok {
						lits = append(lits, fl)
					}
					c, ok := x.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := c.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					callee, _ := info.Uses[sel.Sel].(*types.Func)
					if callee != nil {
						census.CallsResolved++
					}
					// G2 server-entry registrations are checked FIRST: chi's
					// r.Get would otherwise collide with the G1 ioMethods
					// gate and emit a route registration as a client call. A
					// matched registration emits one server_entry record and
					// never a G1 site.
					if ct, isServer := serverEntryClientType(info, sel, callee, repoMods); isServer {
						file, line := rel(p, c)
						out = append(out, RetrievedSite{
							Snapshot: name, File: file, Line: line,
							Symbol: fd.Name.Name, Method: callee.Name(),
							Receiver:   exprString(sel.X),
							ClientType: ct,
							CallSite:   src.text(p, c, c),
							Enclosing:  src.text(p, fd, fd),
							ConstArgs:  constArgs(info, c),
							SiteKind:   siteKindServerEntry,
							Prov:       Provenance{ClientTypeKnown: true},
						})
						census.Candidates++
						return true
					}
					if callee == nil {
						return true
					}
					// A call through the repository's own thin wrapper is
					// the library call the wrapper makes.
					wrap, wrapped := wrappers[emitterKey(callee)]
					if wrapped {
						callee = wrap.inner
					}
					// A background-job registration surface (G3), a classic
					// I/O call (G1) or a construction whose arguments are the
					// security setting; anything else is not a site.
					jobType := jobFrameworkType(callee)
					isReader := jobType == "" && len(c.Args) > 0 && isReaderCall(callee)
					if jobType == "" && !isReader && !ioMethods[callee.Name()] && !isConstructionCall(callee) {
						if surface, known := knownUnretrieved(callee); known {
							census.Unretrieved[surface]++
						}
						return true
					}
					if jobType == "" && len(c.Args) == 0 && (callee.Name() == "Query" ||
						callee.Name() == "QueryRow" || callee.Name() == "Exec") {
						return true
					}
					file, line := rel(p, c)
					// The enclosing function is the declaration, so a
					// deadline derived before a closure is in scope of a call
					// inside it. A declaration over the snippet budget is cut
					// from the top, though, and a call in a handler literal
					// at the bottom of a long main() then loses the literal
					// it sits in, deadline included. The innermost literal is
					// the function that call is in, so it is sent instead.
					var enclosing ast.Node = fd
					if len(lits) > 0 && src.span(p, fd) > maxSnippetBytes {
						enclosing = lits[len(lits)-1]
					}
					rs := RetrievedSite{
						Snapshot: name, File: file, Line: line,
						Symbol: fd.Name.Name, Method: callee.Name(),
						Receiver:  exprString(sel.X),
						CallSite:  src.text(p, c, c),
						Enclosing: src.text(p, enclosing, enclosing),
						ConstArgs: constArgs(info, c),
					}
					pkgPath, pkgRecv := packageReceiver(info, sel)
					if pkgRecv {
						rs.ClientType = pkgPath
						rs.Prov.ClientTypeKnown = true
					} else if t := info.TypeOf(sel.X); t != nil {
						rs.ClientType = strings.TrimPrefix(t.String(), "*")
						rs.Prov.ClientTypeKnown = true
					}
					if wrapped {
						rs.ClientType = wrap.clientType
					}
					// A reader call has no receiver value. The reader it is
					// given stands in: its text, where it comes from, and
					// (below) the values that reach it.
					var readerRoot *types.Var
					if isReader {
						rs.Receiver = types.ExprString(c.Args[0])
						rs.FrameworkType, readerRoot = readerOrigin(info, fd.Body, c.Args[0])
					}
					if jobType != "" {
						rs.SiteKind = "background_job"
						// A package-function registration (time.NewTicker,
						// river.AddWorker) has no typed receiver value; carry
						// the canonical framework identity instead.
						if rs.ClientType == "" || rs.ClientType == "invalid type" || pkgRecv {
							rs.ClientType = jobType
							rs.Prov.ClientTypeKnown = true
						}
					}

					anc, depth, roots, hitDepth := ancestors(me)
					rs.Prov = Provenance{
						CallersTotal: len(anc), AncestryDepth: depth,
						ChainRoots: roots, HitDepthCap: hitDepth,
						ClientTypeKnown: rs.Prov.ClientTypeKnown,
						APIInRepo: jobType == "" && callee.Pkg() != nil &&
							inRepo(repoMods, callee.Pkg().Path()),
					}
					if wrapped {
						rs.Prov.Wrapper = wrap.name
					}
					// Count the WHOLE traced ancestry, not just the emitted
					// slice: how many callers were shown is a budget artefact,
					// how many establish a deadline is the evidence.
					rs.Prov.AncestorsTraced = len(anc)
					for _, a := range anc {
						if a.derivesDl {
							rs.Prov.AncestorsWithDeadline++
						}
					}
					rs.Prov.EnclosingTakesCtx = me.takesCtx
					// Dataflow over DIRECT callers only. Tracing a ctx through
					// many frames needs interprocedural summaries; one hop is
					// where the evidence actually is and is sound to compute.
					for _, c := range callers[me.id] {
						rs.Prov.DirectCallers++
						if passesBoundedCtx(c.pkg.TypesInfo, c.decl, me.id, funcs) {
							rs.Prov.DirectPassingBounded++
						}
					}
					for _, a := range anc {
						if len(rs.Callers) >= maxCallersEmitted {
							rs.Prov.HitCallerBudget = true
							break
						}
						rs.Callers = append(rs.Callers, Snippet{
							File: a.file, Line: a.line, Symbol: a.name,
							Source: src.text(a.pkg, a.decl, a.decl),
							DerivesDeadline: a.derivesDl,
							PassesBoundedCtx: passesBoundedCtx(a.pkg.TypesInfo, a.decl, me.id, funcs)})
					}
					rs.Prov.CallersIncluded = len(rs.Callers)

					seenCallee := map[string]bool{me.id: true}
					down := callees[me.id]
					rs.Prov.CalleesTotal = len(down)
					for _, d := range down {
						if len(rs.Callees) >= maxCalleesEmitted {
							break
						}
						if seenCallee[d.id] {
							continue
						}
						seenCallee[d.id] = true
						rs.Callees = append(rs.Callees, Snippet{
							File: d.file, Line: d.line, Symbol: d.name,
							Source: src.text(d.pkg, d.decl, d.decl),
							DerivesDeadline: d.derivesDl})
					}
					rs.Prov.CalleesIncluded = len(rs.Callees)

					// The values that reach this receiver, when the type checker
					// can say which: see trace.go.
					traced := readerRoot
					if !pkgRecv {
						traced = varOf(info, sel.X)
					}
					if traced != nil {
						switch got, st := reach.trace(traced, funcs, src, 0); st {
						case traceOK:
							rs.ConstructionScope = "receiver"
							if len(got) > maxCtorsEmitted {
								got = got[:maxCtorsEmitted]
							}
							rs.Construction = got
						case traceOpaque:
							rs.ConstructionScope = "unresolved"
						}
					}
					if jobType == "" && !isReader && !pkgRecv {
						rs.PoolReach = pools.at(info, sel.X)
					}
					if rs.ConstructionScope == "" && rs.ClientType != "" {
						// Assignments first: they carry the options literal a
						// third-party constructor was called with, which is
						// where a dependency's timeouts are actually set.
						for _, s := range assignsByType[rs.ClientType] {
							if len(rs.Construction) >= maxCtorsEmitted {
								break
							}
							rs.Construction = append(rs.Construction, s)
						}
						for _, s := range litsByType[rs.ClientType] {
							if len(rs.Construction) >= maxCtorsEmitted {
								break
							}
							rs.Construction = append(rs.Construction, s)
						}
						for _, cf := range ctorsByType[rs.ClientType] {
							if len(rs.Construction) >= maxCtorsEmitted {
								break
							}
							rs.Construction = append(rs.Construction, Snippet{
								File: cf.file, Line: cf.line, Symbol: cf.name,
								Source: src.text(cf.pkg, cf.decl, cf.decl)})
						}
					}
					// Last resort: match on the receiver's field name. Weaker
					// than a type match and marked as such by leaving
					// ClientTypeKnown false, but it reaches `c.client` when the
					// type could not be resolved at all.
					if rs.ConstructionScope == "" && len(rs.Construction) == 0 {
						seg := rs.Receiver
						if i := strings.LastIndex(seg, "."); i >= 0 {
							seg = seg[i+1:]
						}
						for _, s := range assignsByName[seg] {
							if len(rs.Construction) >= maxCtorsEmitted {
								break
							}
							rs.Construction = append(rs.Construction, s)
						}
					}
					if rs.ConstructionScope == "" {
						rs.ConstructionScope = "type"
					}
					out = append(out, rs)
					census.Candidates++
					return true
				})
			}
		}
	}
	// TLS settings in struct literals and assignments are call sites too
	// (construction.go).
	fields := collectConstructionFields(pkgs, src, root, name)
	census.Candidates += len(fields)
	out = append(out, fields...)
	// G4 emission inventory: aggregate emission-point packets
	// ride the same stream, stamped site_kind: "emission_point".
	out = append(out, collectEmissions(pkgs, src, root, name)...)
	// Misuse-shape inventory: discarded error values, stamped
	// site_kind: "misuse_shape".
	out = append(out, collectMisuse(pkgs, src, root, name)...)
	// Unsized-construction inventory: pools, caches and whole-body reads,
	// stamped site_kind: "unsized_construction".
	out = append(out, collectUnsized(pkgs, src, root, name)...)
	// Protective-site inventory: rate limiter calls, stamped
	// site_kind: "protective_site", from the module's files and from the test
	// files that can reach a limiter (protective.go). A test load that fails
	// costs the test sites only, and says so.
	protective := collectProtective(pkgs, src, root, name, false)
	if tpkgs, terr := loadProtectiveTests(moduleDir, pkgs, given); terr != nil {
		fmt.Fprintf(os.Stderr, "goindex: protective sites in the tests of %s not read: %v\n", moduleDir, terr)
	} else {
		protective = append(protective, collectProtective(tpkgs, src, root, name, true)...)
	}
	census.ProtectiveSites = len(protective)
	out = append(out, protective...)
	return out, census, true, nil
}

// RepoConfig is repo-scoped, not site-scoped, and that is the point. An
// http.Server's WriteTimeout bounds a handler but appears nowhere in that
// handler's caller chain, so upward retrieval can never reach it. Emitted once
// per repository, it lets propagation carry the bound FORWARD to every site the
// server governs, instead of trying to drag it backward into a packet.
type RepoConfig struct {
	Kind          string        `json:"kind"`
	Snapshot      string        `json:"snapshot_id"`
	Constructions []ConfigFact  `json:"constructions"`
	// The retrieval denominator, whole-repo: computed before
	// any --files filter, because goindex loads every module either way.
	Retrieval []RetrievalCensus `json:"retrieval"`
}

type ConfigFact struct {
	Type   string   `json:"type"`
	Fields []string `json:"fields"`
	// ZeroFields is the subset of Fields set to a constant zero.
	// `http.Client{Timeout: 0}` names Timeout and sets no timeout, so the
	// name alone is not evidence of a bound.
	ZeroFields []string `json:"zero_fields,omitempty"`
	File   string   `json:"file"`
	Line   int      `json:"line"`
	Source string   `json:"source"`
}

// isConstantZero reports whether the type checker folded e to a numeric
// zero: `0`, `0 * time.Second`, a named zero constant. A value it could not
// fold is unknown, and unknown is never reported as zero.
func isConstantZero(info *types.Info, e ast.Expr) bool {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil {
		return false
	}
	switch tv.Value.Kind() {
	case constant.Int, constant.Float:
		return constant.Sign(tv.Value) == 0
	}
	return false
}

// filterToFiles keeps only sites from the named files (exact path match,
// relative to the repo root). The incremental scan path re-retrieves just
// the files whose content hash changed; a prefix match here would quietly
// re-scan neighbours like db_extra.go alongside db.go.
func filterToFiles(sites []RetrievedSite, files []string) []RetrievedSite {
	if len(files) == 0 {
		return sites
	}
	want := make(map[string]bool, len(files))
	for _, f := range files {
		want[filepath.Clean(f)] = true
	}
	out := make([]RetrievedSite, 0, len(sites))
	for _, s := range sites {
		if want[filepath.Clean(s.File)] {
			out = append(out, s)
		}
	}
	return out
}

// siteKey mirrors rvl_index::site_key on the Rust side. Both must agree:
// the index and the retriever disagreeing about site identity is how a site
// silently disappears between passes.
func siteKey(s RetrievedSite) string {
	return fmt.Sprintf("%s:%d:%s:%s", s.File, s.Line, s.ClientType, s.Method)
}

// encodeRetrieved stamps the schema, site key and language on every record and
// writes the stream. One choke point: a record that reaches a consumer
// unstamped is a record no index can key, and one whose language is missing is
// a record no consumer can tell apart from an unresolved one.
func encodeRetrieved(w io.Writer, sites []RetrievedSite) {
	enc := json.NewEncoder(w)
	for _, s := range sites {
		s.Schema = PacketSchema
		s.SiteKey = siteKey(s)
		s.Lang = Lang
		_ = enc.Encode(s)
	}
}

func emitRetrieved(sites []RetrievedSite) {
	encodeRetrieved(os.Stdout, sites)
}

func emitRepoConfig(rc RepoConfig) {
	_ = json.NewEncoder(os.Stdout).Encode(rc)
}

// RetrievalStats is the record every helper writes on every run: how many
// files it was given and how many of them it read. rvl fails the lane when
// it read none, so a run that loaded nothing is never a clean zero.
type RetrievalStats struct {
	Schema      int    `json:"packet_schema"`
	Kind        string `json:"kind"`
	Snapshot    string `json:"snapshot_id"`
	Lang        string `json:"lang"`
	FilesTotal  int    `json:"files_total"`
	FilesParsed int    `json:"files_parsed"`
	// FilesUnread names the counted files the build left out because cgo
	// is off.
	FilesUnread []string `json:"files_failed_paths,omitempty"`
}

// retrievalStatsFor counts the files whose packets this run emits: `wanted`
// (repo-relative; nil for every file the run read) that exist and are not
// tests, and how many of them a loaded package held.
func retrievalStatsFor(root, name string, wanted []string) RetrievalStats {
	st := RetrievalStats{Schema: PacketSchema, Kind: "retrieval_stats", Snapshot: name, Lang: Lang}
	if wanted == nil {
		st.FilesTotal, st.FilesParsed = len(filesRead), len(filesRead)
		for f := range filesUnbuilt {
			if !filesRead[f] {
				st.FilesTotal++
				st.FilesUnread = append(st.FilesUnread, f)
			}
		}
		sort.Strings(st.FilesUnread)
		return st
	}
	seen := map[string]bool{}
	for _, w := range wanted {
		f := filepath.ToSlash(filepath.Clean(w))
		if seen[f] || !strings.HasSuffix(f, ".go") || strings.HasSuffix(f, "_test.go") {
			continue
		}
		seen[f] = true
		// #nosec G304 G703 -- a repo-relative path the caller named, only stat'ed.
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(f))); err != nil || info.IsDir() {
			continue
		}
		st.FilesTotal++
		if filesRead[f] {
			st.FilesParsed++
		} else if filesUnbuilt[f] {
			st.FilesUnread = append(st.FilesUnread, f)
		}
	}
	return st
}

func emitRetrievalStats(st RetrievalStats) {
	_ = json.NewEncoder(os.Stdout).Encode(st)
}

// discoverModules returns the module roots to load under `root`.
//
// goindex used to assume a module lived AT the scan root and load "./..." from
// there. On a monorepo whose services each carry their own go.mod that finds
// nothing, and the old code returned an empty stream with exit 0 -- so a scan
// reported "Go was scanned and is clean" when Go had never been looked at.
//
// A go.mod AT the root means one module and no descent: a single-module repo
// must not fan out into its vendored copies. Otherwise walk for per-service
// modules, and do NOT descend into a module once found -- its own nested
// go.mod files are its dependencies' business, not ours.
//
// An empty result is NOT a scan of zero sites. The caller must turn it into an
// ABSTENTION, the same charter rustindex follows for an unloadable cargo
// workspace: no heuristic tier, abstain rather than guess.
func discoverModules(root string) []string {
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
		return []string{root}
	}
	var mods []string
	skip := map[string]bool{
		"vendor": true, "node_modules": true, ".git": true,
		"target": true, "dist": true, "build": true,
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if p != root && skip[d.Name()] {
			return filepath.SkipDir
		}
		if _, e := os.Stat(filepath.Join(p, "go.mod")); e == nil {
			mods = append(mods, p)
			// Stop here: nested go.mod files below a module are its
			// dependencies, not additional services to scan.
			return filepath.SkipDir
		}
		return nil
	})
	return mods
}

// modulePaths returns the module path each discovered go.mod declares. These
// are the import-path prefixes of the scanned repository's own packages, taken
// over EVERY module so that a call from one service of a monorepo into another
// is still a call into the repository. A go.mod that cannot be read
// contributes nothing: its packages are then not marked, which leaves their
// packets as they were before the mark existed.
func modulePaths(moduleDirs []string) []string {
	var paths []string
	for _, dir := range moduleDirs {
		// #nosec G304 -- dir is a module of the repository being scanned, and
		// reading that repository is what this helper is for.
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			continue
		}
		if p := modfile.ModulePath(b); p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

// inRepo reports whether the package at pkgPath belongs to one of the
// repository's modules: the module path itself or a path below it.
func inRepo(repoMods []string, pkgPath string) bool {
	for _, m := range repoMods {
		if pkgPath == m || strings.HasPrefix(pkgPath, m+"/") {
			return true
		}
	}
	return false
}

// runRetrieve loads every module under `root` and concatenates their sites.
//
// The moduleScan travels alongside the sites so the caller can tell an HONEST
// ZERO ("modules loaded, no client calls found") from an ABSTENTION ("no
// module to load"). Collapsing those two is the bug this replaces: the old
// code returned an empty slice for both and exited 0, so a monorepo scan
// reported Go as scanned and clean when Go was never looked at.
func runRetrieve(root, name string) []RetrievedSite {
	sites, _ := runRetrieveAll(root, name)
	return sites
}

// moduleScan is what a retrieval run can HONESTLY say about the modules it
// met. Three outcomes, deliberately not two:
//
// 	Loaded  -- the module held Go and it was read.
// 	Empty   -- the module held no Go at all. Nothing to read, nothing at risk.
// 	Err     -- the module held Go that could NOT be read. The dangerous one.
//
// Folding Empty into Loaded would be worse: it would let "nothing was
// examined" share an encoding with "examined and fine", which is the collapse
// the whole goindex exit contract exists to prevent.
type moduleScan struct {
	Discovered []string // every module root discoverModules found
	Loaded     []string // modules that yielded at least one usable package
	Empty      []string // modules that matched no packages at all
	FailedDir  string   // the module behind Err, named so the operator can go there
	Err        error    // the FIRST genuine load failure, if any
	Census     RetrievalCensus // summed over the Loaded modules
}

// repoConfigFor is the repo-scoped record for one run: the construction facts
// every module contributed, and the run's retrieval census.
func repoConfigFor(scan moduleScan, name string) RepoConfig {
	rc := lastRepoConfig
	rc.Kind, rc.Snapshot = "repo_config", name
	rc.Retrieval = []RetrievalCensus{scan.Census}
	return rc
}

// runRetrieveAll loads every discovered module and returns their sites with
// the scan that describes them.
//
// One failing module of several is still fatal at the call site:
// emitting the modules that did load, as a success, would
// report the failed module's code as scanned and clean -- the same "nothing
// was scanned looks like nothing was wrong" collapse, just at monorepo
// granularity. Failing the LANE is not failing the developer: rvl is fail-open
// per language, so the commit still goes through, loudly marked NOT CLEAN.
//
// An EMPTY module is not that, and the loop carries on past it. The run keeps
// going after a genuine error too, but only to finish counting: the error is
// retained and main still treats it as fatal.
func runRetrieveAll(root, name string) ([]RetrievedSite, moduleScan) {
	return runRetrieveFrom(root, name, nil)
}

// runRetrieveFrom is runRetrieveAll over the modules of `given` (a
// --file-list) when it is not nil: only the given files' packages load, and
// only the given files' records are kept.
func runRetrieveFrom(root, name string, given *givenFiles) ([]RetrievedSite, moduleScan) {
	filesRead = map[string]bool{}
	filesUnbuilt = map[string]bool{}
	scan := moduleScan{Census: newRetrievalCensus()}
	if given == nil {
		scan.Discovered = discoverModules(root)
	} else {
		scan.Discovered = given.modules
	}
	repoMods := modulePaths(scan.Discovered)
	var all []RetrievedSite
	for _, m := range scan.Discovered {
		var files []string
		if given != nil {
			files = given.byModule[m]
		}
		sites, census, loaded, err := runRetrieveModule(m, root, name, repoMods, files)
		switch {
		case err != nil:
			if scan.Err == nil {
				scan.Err, scan.FailedDir = err, m
			}
		case !loaded:
			scan.Empty = append(scan.Empty, m)
		default:
			scan.Loaded = append(scan.Loaded, m)
			all = append(all, sites...)
			scan.Census.add(census)
		}
	}
	if given != nil {
		all = filterToFiles(all, given.rel)
	}
	return all, scan
}

// givenFiles is a --file-list: the Go files the caller chose, by module.
type givenFiles struct {
	modules  []string            // module roots that hold a given file, sorted
	byModule map[string][]string // module root -> its given files, absolute
	rel      []string            // every given file, repo-relative
}

// readFileList reads a --file-list: repo-relative paths, each ended by a NUL.
func readFileList(root, path string) (*givenFiles, error) {
	// #nosec G304 -- the caller names the list it wrote for this run.
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rel []string
	for _, p := range strings.Split(string(b), "\x00") {
		if !strings.HasSuffix(p, ".go") {
			continue
		}
		c := filepath.ToSlash(filepath.Clean(p))
		// rvl writes this list itself, so an entry outside root is a bug in
		// rvl: fail on it rather than read a file the scan does not cover.
		if filepath.IsAbs(p) || strings.HasPrefix(c, "/") || c == ".." || strings.HasPrefix(c, "../") {
			return nil, fmt.Errorf("file list %s: entry %q is not inside the scan root", path, p)
		}
		rel = append(rel, c)
	}
	return groupByModule(root, rel), nil
}

// groupByModule assigns each given file to the module discoverModules would
// load it from: the OUTERMOST directory from root down that holds a go.mod.
// A file under a go.mod nested below that one belongs to no module here, as
// "./..." never reaches it. Only the go.mod files on each file's own path are
// read; nothing is walked.
func groupByModule(root string, rel []string) *givenFiles {
	g := &givenFiles{byModule: map[string][]string{}, rel: rel}
	hasMod := map[string]bool{}
	modAt := func(dir string) bool {
		has, ok := hasMod[dir]
		if !ok {
			// #nosec G703 -- dir is root joined with segments of a repo-relative
			// entry, and readFileList refuses an entry that leaves root.
			_, err := os.Stat(filepath.Join(dir, "go.mod"))
			has = err == nil
			hasMod[dir] = has
		}
		return has
	}
	for _, r := range rel {
		dir := root
		outer, nearest := "", ""
		if modAt(dir) {
			outer, nearest = dir, dir
		}
		parts := strings.Split(r, "/")
		for _, seg := range parts[:len(parts)-1] {
			dir = filepath.Join(dir, seg)
			if modAt(dir) {
				if outer == "" {
					outer = dir
				}
				nearest = dir
			}
		}
		if outer == "" || outer != nearest {
			continue
		}
		if _, seen := g.byModule[outer]; !seen {
			g.modules = append(g.modules, outer)
		}
		g.byModule[outer] = append(g.byModule[outer], filepath.Join(root, filepath.FromSlash(r)))
	}
	sort.Strings(g.modules)
	return g
}

// packagePatterns names the package directories of the given files that are
// not tests, relative to the module root: the packages to load.
func packagePatterns(moduleDir string, given []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range given {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		r, err := filepath.Rel(moduleDir, filepath.Dir(f))
		if err != nil {
			continue
		}
		p := "./" + filepath.ToSlash(r)
		if r == "." {
			p = "."
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// packageReceiver reports the import path when sel.X names an imported package,
// as http does in http.Get. go/types gives a package name the invalid type, so
// reading TypeOf alone put the client type "invalid type" on the wire and no
// spec could match the site. The path, not the spelling, is the identity: an
// aliased import reads the same.
func packageReceiver(info *types.Info, sel *ast.SelectorExpr) (string, bool) {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	pn, ok := info.Uses[id].(*types.PkgName)
	if !ok {
		return "", false
	}
	return pn.Imported().Path(), true
}
