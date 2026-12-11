# goindex — Go retriever helper

Emits the versioned packet stream rvl consumes. Retrieval only: this
helper decides nothing about reliability, it only says what the code is.

    goindex -root <repo> -retrieve -name <snapshot>     # full load
    goindex -root <repo> -retrieve -files a.go,b.go     # incremental reload
    goindex -packet-schema                              # negotiate before loading

`-packet-schema` prints two lines: the contract version, then
`content-version <12 hex digits>`, the start of a sha256 of the helper's Go sources, which the binary embeds. The first
line is what a consumer negotiates on. The second identifies this build of the
helper: rvl compares it with the copy it ships and warns in `COVERAGE` when
the two differ (see "Helper drift" in `docs/retrievers.md`).

Every emitted record carries:

- `packet_schema` — the contract version (currently `2`). rvl absorbs
  helper churn behind this number; a consumer that does not know a version
  refuses the stream rather than guessing at its shape. It agrees with
  pyindex's and tsindex's `PACKET_SCHEMA` and `rvl_core::PACKET_SCHEMA`.
- `site_key` — `file:line:client_type:method`. A file:line is **not** unique:
  one location can resolve to several sites with different client types and
  different verdicts. Downstream indexes and joins key on `site_key`, and
  `rvl_index::site_key` must agree with `siteKey` here.
- `lang` — always `"go"`. Named the same way the sibling helpers name theirs
  (`"python"`, `"typescript"`, `"csharp"`, `"java"`, `"rust"`, `"c_cpp"`), and
  stamped in `encodeRetrieved` next to `packet_schema` and `site_key` so every
  record kind carries it. Go emitted nothing here until an earlier change, which made
  a Go site indistinguishable from one whose language could not be resolved —
  and a consumer that cannot tell those apart has to treat both as unknown.
- `const_args` (v2) — constant-valued arguments at the call site, as
  `{index, name, value, how}`. Literal tokens report `how: "literal"`;
  constants the Go type checker folds for free (a named `const`, a folded
  constant expression like `2*time.Second`) report `how: "named_constant"`.
  Go calls are purely positional, so `name` is always absent. Evidence, never
  a verdict — what a value MEANS is spec-layer knowledge, and there is no deep
  constant propagation.
- `macro_expansion` (v2) — whether the site sits inside a macro expansion.
  Always `false` for Go (no macros); mechanical for C/C++ retrievers.

The candidate-extractor tables -- the G1 I/O method names and the G4 emission
framework list -- are corpus data in `extractor_corpus.json`, embedded at build
time, not code constants. Its `known_unretrieved` list names I/O
the tables do not retrieve yet (it is empty now), and every `-retrieve`
run counts those calls on the `repo_config` record's `retrieval` census beside
`candidates` (call sites emitted) and `calls_resolved` (every call whose callee
type-resolved). That census is the retrieval denominator: coverage is
resolution over what these tables retrieve, and the census is how much they
retrieve. It is computed before any `-files` filter, so it is always whole-repo.

`reader_calls` in the same file lists package functions that read from the
reader they are given: `io.ReadAll` and `io/ioutil.ReadAll`. Each call is a
call site with `client_type` the package path (`io`), `func` `ReadAll`, and
`receiver` the reader expression (`resp.Body`). The call names no client, and
the reader is what bounds the read, so the record also carries
`framework_type`: where the reader comes from. A reader is followed back
through a local that is assigned once and through a call that takes one reader
(`bufio.NewReader(resp.Body)`, `io.LimitReader(resp.Body, n)`). The origin is
then the concrete type (`os.File`), or the owner type and field for an
interface held in a struct field (`net/http.Response.Body`,
`net/http.Request.Body`). The field is absent when the origin is not known,
for example an `io.Reader` parameter. rvl looks an API spec up by
`framework_type` first and then by `client_type`, so a spec keyed on
`net/http.Response.Body` and `ReadAll` covers a response body read and does
not cover a file read. `client_construction` holds the values that reach the
variable the reader comes from, such as the call that returned the response.
`framework_type` is not part of `site_key`.

`construction_calls` and `construction_fields` in the same file select the
constructions emitted as call sites: a cipher, a hash or a database opened
from a DSN (a package function; the package is the `client_type`), and a
`crypto/tls.Config` field set in a composite literal or an assignment (the
struct is the `client_type`, the field is `func`, and its value is the one
`const_args` entry). See "Constructions that are call sites" in
`docs/retrievers.md`.

The same file holds `bound_constructors`: the functions whose calls are
emitted as `site_kind: "unsized_construction"` packets (a connection pool, a
cache, a read of a whole body). The packet lists the setters and options seen
in the constructing function. It does not say which one is a bound. See
"Unsized constructions" in `docs/retrievers.md`.

A discarded error (`_ = f.Close()`, `n, _ := strconv.Atoi(s)`) rides the same
stream as an aggregate with `site_kind: "misuse_shape"`: one packet per
function and callee, with `misuse_class: discarded_error` and `misuse_count`
in `const_args` (`misuse.go`). It is not a call site and is not in the census.
Whether a discard is legitimate is spec knowledge, so every one is emitted.
Four more classes ride the same kind (`misuse_shapes.go`): `retry_shape` (a
wait on the failure path of an attempt loop, keyed by the shape of its delay),
`sql_concat_in_call` (SQL text built in the argument of a query call),
`print_logging` (`fmt.Print*`, the print builtins, `fmt.Fprint*` to a standard
stream; never the `log` package) and `latency_scalar_metric` (a Prometheus
gauge or counter with a latency name). Each is named for the shape, not for a
defect. See "Misuse shapes" in `docs/retrievers.md`.

`protective_calls` in the same file selects the protective sites: a method
of a type whose call decides whether work proceeds (`golang.org/x/time/rate`
`Limiter.Allow`), with its mechanism (`rate_limit`). Each type-resolved call
is emitted with `site_kind: "protective_site"`, the mechanism in `const_args`
as `protective_mechanism`, and its enclosing function (`protective.go`). No
spec judges it. Test files are read for these sites: the packages that reach
a listed package are loaded a second time with their tests. The census counts
them as `protective_sites`, apart from `candidates`. See "Protective sites"
in `docs/retrievers.md`.

A cold full load is paid at explicit init, never on the hook path; the
incremental path (`-files`) reloads only what changed.

`-file-list` names a file of repo-relative paths, each ended by a NUL. Only
the packages of the listed files load (no `./...`, no walk for `go.mod`: each
file's module is read off the `go.mod` files on its own path), only the
listed test files are read for protective sites, and only the listed files'
records are emitted. rvl passes one on every scan.

## Retrieval budgets

These flags bound how much of the search reaches a packet:

| Flag | Default | What it caps |
| --- | --- | --- |
| `-max-callers` | 4 | ancestors emitted per site (`provenance.hit_caller_budget`) |
| `-max-callees` | 4 | in-repo callees emitted per site |
| `-max-snippet` | 2400 | bytes per snippet (`// ... truncated`) |
| `-max-depth` | 12 | levels of the upward walk (`provenance.hit_depth_cap`) |
| `-max-ctors` | 2 | constructions emitted per site |
