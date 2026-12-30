# Scanning your repo with rvl

`rvl` is a deterministic reliability scanner. Per-language retrievers read
your code, the results are matched against signed rulesets (the "spec
cache"), and the scanner reports where reliability problems live: missing
timeouts and deadlines, unbounded calls, secrets in the tree, risky CI and
infrastructure configuration. No account is required, nothing about your
code leaves your machine, and a scan makes zero model calls, so the same
input produces the same output.

This page covers install, scanning without an account, reading the output,
wiring the git hooks, and using a coding agent with the scanner. Reference
detail lives in the pages linked throughout; see [docs/README.md](README.md)
for the map.

## Install

```sh
brew tap revelara-ai/tap
brew trust revelara-ai/tap
brew install --cask rvl
```

`rvl` ships as a Homebrew cask, not a formula, so the `--cask` flag is
required. The cask installs `rvl` plus the three compiled retriever helpers
(`goindex`, `cindex`, `rustindex`). Alternatively, download a release
archive for your platform from the
[releases page](https://github.com/revelara-ai/rvl-cli/releases) and put its
contents on your `PATH`, keeping the helper binaries next to `rvl`.

The Python, TypeScript, and Java retrievers are embedded in the `rvl` binary
and need nothing beyond their runtimes (`python3`, `node` plus a TypeScript
5.x compiler, a JDK 11+). The C#/.NET retriever (`csindex`) is not shipped:
it pulls about 9 MB of Roslyn behind a roughly 39 KB assembly, so you build
it yourself, and only if you scan C#. One command from a clone of this repo
installs it where `rvl` already looks:

```sh
dotnet build helpers/csindex -c Release -o ~/.revelara/helpers/csindex
```

Verify and diagnose:

```sh
rvl version
rvl doctor        # what is missing on THIS machine, for THIS repo
rvl doctor --fix  # perform the safe local repairs; print the rest
```

`doctor` is repo-aware: it reports only on the languages your tree actually
contains. One caveat: it reports the compiled helpers (`goindex`, `cindex`,
`rustindex`) as resolvable without probing the toolchains they drive (`go`,
`libclang`, `rust-analyzer`), so a green `doctor` on a fresh machine does
not prove those lanes can read code. See
[How a scan finds your code](retrievers.md).

## Quickstart

A scan without a key checks configuration and infrastructure, secrets, and
the other lanes that carry their own severity (see
[What the free tier contains](#what-the-free-tier-contains)); checking API
calls such as HTTP clients needs an API key (`rvl login` or `RVL_API_KEY`).

```sh
rvl sync          # pull the free OSS ruleset - no API key needed
rvl scan          # deterministic scan of the current directory
```

`rvl sync` with no credentials installs the OSS tier and says so:

```
oss tier: installed spec cache 2026-08-17.1
note: no API key; the commercial judgment lanes were not synced.
      Set RVL_API_KEY (or `api_key` in ~/.revelara/config.yaml) to layer them.
```

Everything local works without credentials: `rvl scan`, `rvl doctor`,
`rvl explain`, `rvl suppress`, `rvl report`, `rvl index`, `rvl hook`. Once
synced, a scan works offline; `RVL_OFFLINE=1` disables all network fetches
if you want to guarantee it. A scan that finds no cache installed syncs one
first. After that first sync the cache keeps itself current: `rvl init`
syncs, and a scan starts a background check at most every six hours that
applies from the next scan (see
[Keeping the cache current](configuration.md#keeping-the-cache-current)).

To set a repo up properly, run `rvl init` once. It writes `.revelara.yaml`
(project name, and the committed home for waivers and declared bounds) and
installs the coding-agent skills covered in [the agent loop](#the-agent-loop)
below.

### What the free tier contains

The free tier is the open spec tier: the rules and frames the scanner runs
on, everything except the decision model and private data. `rvl sync` installs
it with no API key. It carries:

- server entry patterns and emission patterns (logging, tracing, error
  handling);
- config keys, each with its expectation, the control it maps to, and its
  severity, for the config/IaC lane (Kubernetes, Terraform, GitHub Actions,
  GitLab CI, Prometheus rules, Argo/Flux, dependency manifests);
- config frames and conformance frames;
- the mappings from each control to its causal factors.

An API key adds the commercial tier, which holds two things:

- the per-API verdict corpus: the APIs, their configs, and the judgments
  about blocking behavior, boundedness, and severity that grade API-surface
  findings;
- the decision model.

In practice, a scan without a key reports findings from the configuration
and infrastructure lane, the secret lane, and the other lanes that carry
their own severity, and a high-severity finding from any of them blocks a
commit. An API call site the free tier has no spec for, such as an HTTP
client call, gets no finding: COVERAGE counts it as `no spec` and the footer
names it as not checked. With a key, the commercial tier adds the per-API
judgments, so those call sites get findings, and a high-severity one blocks
a commit.

The free ruleset is licensed
[CDLA-Permissive-2.0](https://cdla.dev/permissive-2-0/), embedded in the
artifact so every copy self-describes. Your scan results carry no
obligations under it, and redistribution only requires retaining the
license text. Both tiers are signed with the same pinned keyset, and `rvl`
verifies signatures on every fetch and every load regardless of whether a
key is configured.

### Adding a key later

```sh
rvl login       # or: export RVL_API_KEY=...
rvl sync        # now syncs both tiers
```

The commercial tier layers over the free baseline at load time. Same
binary, nothing to uninstall, no migration. The OSS store lives in an
`oss/` subdirectory beside the commercial one under the cache root, so the
two never conflict.

### Without a key, nothing commercial loads

A run with no key (no `RVL_API_KEY`, and no `api_key` in
`~/.revelara/config.yaml`) loads the OSS tier alone. A commercial tier or
decision model that an earlier keyed install cached is not read, even though
it is still on disk: not the commercial tier in `current/`, not the one in
`last-good/`, and not the model bundle. This holds for `rvl scan`,
`rvl report`, `rvl explain`, `rvl suppress` and `rvl cache keys`.

The cached files are not deleted, so adding the key back loads them again
with no re-sync. Each keyless scan says once on stderr what it did not load:

```text
note: no API key: the commercial spec tier and its judgments were not loaded, so API calls with no open spec are not checked; run `rvl login` or set RVL_API_KEY to load them
```

When `.revelara.yaml` turns the decision model on, a keyless scan prints
`note: no API key: the decision model was not loaded` and COVERAGE names the
model lane as not run. If the OSS tier is not installed either, a keyless
scan syncs it first. If it still does not load, the scan fails and tells you
to run `rvl sync` or set the key. It never falls back to the commercial
tier.

### Scanning with the free tier only

To see what the free tier reports on an install that also has the commercial
tier, add `--oss-only`:

```sh
rvl scan --oss-only
rvl report --oss-only
```

The flag skips the commercial tier and the decision model at load time, so
the scan behaves exactly like a no-key install: the open rules and frames
only, no per-API judgments, and every finding advisory except lanes that carry their own
severity (secret detection). Use
it to demo the free tier, to compare the two tiers on the same repo, or to
check the free experience before you publish.

`--oss-only` is a load filter. `rvl sync` still syncs both tiers and nothing
is uninstalled, so the next scan without the flag uses both tiers again. Each
run prints a note on stderr that the commercial tier was not loaded. If the
OSS tier is not installed the scan syncs first, and if it still does not
load, fails and tells you to run `rvl sync`; it does not fall back to the
commercial tier. The flag cannot be combined with
`--specs-file` or `--judgments`, which bypass the tiers.

`rvl explain` and `rvl suppress` resolve an id from the last scan, so they
work on the findings of an `--oss-only` scan without a flag of their own.

## Reading the output

A scan report is a ladder with three printed sections and a footer:

```
■ BLOCKING
■ ADVISORY
■ COVERAGE
✗ blocked — fix or suppress 1 blocking finding to commit
```

Each finding looks like:

```
  app.py:4 — requests.get has no timeout or deadline — it can hang indefinitely
    severity: high
    control RC-019 · explain: rvl explain bfyx
```

That is: the site (`file:line`, or a repo-level site), a description, the
severity, the mapped reliability control (`RC-XXX`), and a short finding
id. Feed the id to `rvl explain <id>` for the full evidence block (every
site, the control, the fix) or to `rvl suppress <id>` to waive it.

A `WOULD BLOCK` section can follow ADVISORY. It repeats the advisory
findings that a pending severity grade would make blocking. They stay in
ADVISORY and count as advisory: `WOULD BLOCK` never changes the footer or
the exit code. A severity marked `(computed)` was graded rather than
written by hand.

Three things about severity:

- Severity is a property of the ruleset's judgment about the API, not a
  guess about your code, which is why it is consistent across languages.
  The rules themselves are authored against a corpus of public incident
  disclosures, so a rule exists because the failure mode has taken down
  real systems. (The renderer can also show per-finding incident counts
  and elevate on them, but nothing populates those counts today, so you
  will not see them.)
- A finding marked `severity: not yet graded (advisory)` means the surface
  is recognized but not yet judged. It ranks by exposure (site count, the
  one signal available without a judge) and never blocks. Un-triaged never
  gates a commit.
- Waived findings are not deleted. The footer counts them
  (`… · 2 suppressed`) and the machine-readable `--out` document carries
  them flagged.

When an API call site has no spec, the footer does not say `commit clean`. It
says how many were not checked, for example
`✓ 0 advisory · 3 API call sites not checked (no spec)`, and without an API
key adds that a key loads more specs. The exit code is the same.

### The COVERAGE section

```
  47/91 API surfaces resolved (51%)
  12 abstain — 8 no spec · 2 unresolved bounds · 1 need per-site judge · 1 other
  3 sites block by design — uvicorn.run (server main loop) — waiting is the contract, so no deadline is expected
  by language: Go 47/51 resolved (0 no spec) · Python 0/40 resolved (8 no spec)
```

The scanner reports what it did not decide, and why. Exit 0 means "nothing
blocking was found", not "your code was scanned"; COVERAGE is where the
difference shows up. Each abstain names what would close it:

- `no spec`: no ruleset entry for that API yet. These are what the Revelara
  spec factory mints next (see [Privacy](#privacy) for what a shape-only
  report is).
  The `by language` line splits the resolved and `no spec` counts by the
  language of the file each site is in, and it prints when sites came from
  two or more languages. When a language resolves almost nothing (under 5%
  of at least 20 sites) and `no spec` is the cause of most of it, a further
  line says so: `Python: 0/7184 resolved — the spec corpus carries no specs
  matching this language's ecosystem`. That is a statement about the
  ruleset, not about your code or the scanner. It is a hint and never
  changes the verdict.
- `unresolved bounds`: the call may be bounded in a way no retrieval can
  see, or its client's config spec names no field the scan can check
  (see [Client constructions and config specs](retrievers.md#client-constructions-and-config-specs)).
  [Declare the bound](#suppressing-bounding-waiving) in `.revelara.yaml`.
- `need per-site judge`: the API sometimes blocks and only the call site
  settles it. Closable by the
  [hook-time agent lane](#hook-time-agent-adjudication-opt-in).

Sites that resolved correctly to no finding, like a server main loop that
blocks by design, are named so you can challenge the call if you disagree.

The resolved percentage is measured over the call sites the retriever chose
to look at, not over every call in the repo. For Go, COVERAGE prints the
second denominator next to it:

```
  go retrieval: 118 candidate call sites of 25263 resolved calls (0.5%) · known I/O not retrieved: none
```

`resolved calls` is every call in non-test code whose target the type checker
resolved, and most of those calls are not I/O. `known I/O not retrieved`
counts calls that are I/O but that the retriever's tables do not collect yet,
so they are in no other number in the report. It prints each such function with
its count, or `none`. The line is yellow when that
count is not zero. `--out` carries the same numbers as `coverage.retrieval`.

Test code is not scanned for API surfaces. A scan reads no test file,
test-data file, fixture or mock of Go, Python, TypeScript, Java or C#,
because a Playwright `page.goto` inside an E2E test is not a production call
and a wall of advisory rows about your tests hides the rows about your
product. Nor does it read a file your `.gitignore` excludes.
The skip is never silent: COVERAGE prints one line per language,

```
  TypeScript: 12 test files skipped (tests are not scanned for API surfaces)
```

and `--out` carries the total as `coverage.test_files_skipped`. The count
is repository-wide on a warm scan too: the packet index remembers which
files were skipped, so a hook scan that re-parses nothing still reports
them. To scan test code anyway, run a full scan with `rvl scan
--include-tests`. The flag is refused together with `--incremental`
(which the git hooks use), because the packet index is built with the
skip in place and a warm scan could only honor it for the files it
re-parsed. Hook scans therefore never include test code; there is no
`--include-tests` on `rvl index reindex` either.

A whole language is skipped on the same principle. A full scan does not
run a retriever for a language that is found only in test material while
another language is really present: one Rust fixture under `testdata/` in a
Go repository does not start `rustindex`. A language is really present
when one source file or one project file (`go.mod`, `Cargo.toml`,
`pyproject.toml`, `package.json`, `tsconfig.json`, a `.csproj` or `.sln`,
`pom.xml`, `build.gradle`, `compile_commands.json`) is outside the test,
`testdata`, `fixtures`, `examples` and `docs` paths. One file is enough;
there is no minimum file count. The skip is named in the COVERAGE roll-call:

```
  languages: Go 412 sites · Rust skipped (1 file, test material only; --include-tests scans it)
```

`--out` carries it as a `coverage.lang_status` row with `state: "skipped"`,
and `rvl doctor` reports the language as skipped instead of asking for its
helper. If your test paths hold real sources, `rvl scan --include-tests`
turns the skip off. A repository that is only test material is scanned as
before, because there the test material is the repository. The skip applies
to the full scan; an `--incremental` scan retrieves per changed file and
does not apply it.

The TypeScript retriever scans a workspace whose dependencies are not
installed, but it resolves client types from import syntax instead of from
the packages. That is a weaker scan: medium tier, no client versions, and
coarser keys for module objects. The roll-call prints the same site count
for both, so COVERAGE names the difference,

```
  TypeScript: 2 workspaces without installed dependencies (client types resolved from import syntax: medium tier, no client versions)
```

and `--out` carries the total as `coverage.dependency_trees_uninstalled`.
Install the dependencies and scan again to get the full resolution. A warm
scan prints the line when it re-parses TypeScript in this pass; packets it
reuses from the index keep the resolution they were retrieved with.

A file rvl cannot read, such as a Python file with a syntax error, is named in
COVERAGE and the scan is reported `NOT CLEAN`; `--strict` fails it.

```
  Python: 1 file NOT READ (could not be parsed); its calls are not scanned: svc/broken.py
```

Check the per-language roll-call: a lane that ran and read nothing is
different from a lane with nothing to find. A helper that exits cleanly
having emitted nothing is reported as a failed lane, the report prints
`NOT CLEAN` when no code was read at all (an `--incremental` scan, which the
hooks run, also exits 4), and `--strict` turns a degraded lane into exit 1.
A scan that read no code site because there was none to read prints
`0 code sites scanned (none in scope)`, never `commit clean`. Details, and the CI
assertion that closes the remaining gap, are in
[Gating commits and CI](gating.md).

A language whose helper, or the tool its helper runs on (`node`, `java`,
`python3`), is not installed is not a failed scan. The verdict line names it
and says neither `commit clean` nor `NOT CLEAN`, and COVERAGE gives the
command that installs it:

```
⚠ 0 advisory · C# not checked: helper not installed (install command under COVERAGE)
```

A commit or push hook never blocks on a missing tool, for any language: it
exits `0` unless a finding blocks, even when every changed file went unread.
A full scan that reads some code does the same. A full scan that can read no
code at all, because every language with production sources is missing its
tool, is a setup failure: it exits `1`, names each missing tool with its
install command, and prints no verdict. `RVL_ALLOW_MISSING_HELPERS=1` runs
that scan anyway over the lanes that need no helper, and it exits `0`.
`--strict` exits `1` over any missing tool. A helper that is installed and
fails is still reported `NOT CLEAN`, as above.

### Time limits

A helper that hangs cannot hang the scan. Two wall-clock limits bound every
helper and agent process a scan starts:

| Limit | Flag | `.revelara.yaml` | Default |
|---|---|---|---|
| The whole scan's helpers and agent calls | `--scan-budget` | `scanner.timeout` | `30m`; `10s` under `--hook pre-commit`, `2m` under `--hook pre-push` |
| Any one helper run | `--helper-timeout` | `scanner.helper_timeout` | `20m` |

Values are seconds (`90`) or one unit (`90s`, `15m`, `1h`); `0` turns a limit
off. The flag beats the config, which beats the default. The hook defaults
keep a commit or push from waiting on a slow scan; set `scanner.timeout` to
give a hook scan longer.

Each helper and agent runs in its own process group. When a limit runs out,
the whole group (the helper and anything it started) is killed and reaped,
and the language is reported degraded in COVERAGE:

```
  Go: retriever failed — timed out: …/goindex was still running when the scan budget of 30m (--scan-budget) ran out, so its process group was killed and this language is degraded
```

A helper not yet started when the budget runs out is not started, and is
reported the same way. A scan the budget cut never reports clean: the verdict
line says `NOT CLEAN`, and `--out` sets `coverage.scan_budget_spent`. A full
scan still exits `0`. Under `--hook`, a cut scan lets the commit or push go
on: it exits `0`, or `3` when what it did read has blocking findings, and
reads the files it missed in the background, so the next commit over them is
faster. Any other incremental scan exits `4`, because part of the change went
unread. `--strict` turns each of these into exit `1`. An incremental scan
reads its changed files under the same limits. The in-process lanes (config,
secrets, structure) read files and are not bounded.

Under `--hook`, the scan budget bounds the whole scan, not only reading the
code. The agent and decision-model lanes get only the time left and do not
start once it is spent. A hook scan that still ends past its budget counts as
cut by it, exactly as above: `NOT CLEAN`, naming the part of the scan that ran
over, `coverage.scan_budget_spent` in `--out`, and the same exit codes.
Without `--hook`, the budget bounds the helpers and agent calls only.

The decision-model lane has its own limit, inside the scan budget:
`scanner.decision_model_budget` (default `60s`, at most `60s` under a hook
and `--changed-only`). Its questions are asked site by site in scan order;
the ones it does not reach abstain, and COVERAGE says how many, in how many
files, from which file on.

The flag is not `--timeout`: on `rvl scan` that is the submission-mode HTTP
timeout.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed; nothing blocking remains after waivers |
| 1 | Scan could not complete; your code was never judged |
| 2 | Usage error |
| 3 | Scan completed; blocking findings remain |

`3` is deliberately distinct from `1` so a hook can tell "your code has a
problem" from "the scanner is broken." Advisory findings never affect the
exit code. Do not write a gate that only checks for non-zero.

## The commit and push gates

```sh
rvl hook install               # pre-commit (the default; lefthook-aware)
rvl hook install --pre-push    # and/or the pre-push hook
rvl hook doctor                # read-only preflight of the wiring
```

The installed shim runs
`rvl scan . --incremental --changed-only --hook <name>`:

- pre-commit scans exactly your staged changes. It reuses the incremental
  packet index while nothing in the repository has changed, and otherwise
  re-reads the staged files, under the scan's time limits.
- pre-push scans the pushed range against a base ref. The base resolves
  through a chain (`--base`, `RVL_BASE_REF`, `GITHUB_BASE_REF`,
  `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, then `scanner.base_ref` in
  `.revelara.yaml`), so a GitHub PR job usually needs no flag at all.

The hooks are the fast path, not the guard. `git commit --no-verify` and a
squash-merge both produce commits no hook saw, so the authoritative gate is
a required CI check on the merge ref:
[Gating commits and CI](gating.md) ships the job. For the same reason the
pre-commit scan refuses, with exit `1`, a staged file that also has unstaged
edits: it reads the working tree, and that is not what the commit contains.

The index needs no setup step. A full `rvl scan .` seeds it with every file
it read, and an `--incremental` scan reads whatever the index has not seen
and records it, so the first hook run on a large repository can take as
long as a full scan, once. Later runs read only files whose content
changed. A language helper loads the whole program even for one changed
file, so a commit that changes code takes at least that load time.

`rvl index init/reindex/status` manages the incremental index directly.
`rvl index reindex --detach` rebuilds it in the background, which is useful
from your own post-commit hook to keep the next pre-commit scan warm.
One reindex runs per index at a time. A reindex started while another is
running hands its files to that one and returns at once.

With lefthook present, `hook install` prints a snippet to paste into
`lefthook.yml` instead of writing `.git/hooks`, so it never fights lefthook
for the hook file.

A blocked commit prints what to do:

```
✗ blocked — fix or suppress 1 blocking finding to commit
commit blocked; use RVL_FORCE=1 or 'rvl scan force-next' to override
```

Under the pre-push hook the same two lines name the push:

```
✗ blocked — fix or suppress 1 blocking finding to push
push blocked; use RVL_FORCE=1 or 'rvl scan force-next' to override
```

## Suppressing, bounding, waiving

- `rvl suppress <id> --reason "..." [--expires YYYY-MM-DD]` appends a
  waiver to `.revelara.yaml` under `scanner.waivers`. The waiver key is the
  finding's class (`client_type.method`), and because the file is
  committed, the waiver is reviewable and shared with the team rather than
  living on one laptop.
- Declared bounds close `unresolved bounds` abstains when you know a client
  is bounded in a way the scanner cannot see (a `statement_timeout` on the
  production database, an infra-level deadline):

  ```yaml
  scanner:
    bounds:
      - client_type: db.Pool
        bounds: whole_call
        reason: statement_timeout=30s enforced on every prod role
        expires: "2027-01-01"   # optional; empty is open-ended
  ```

  A declaration is the strongest possible claim, so it is deliberately
  narrow: exact `client_type`, `whole_call` only.
- Suppressed findings stay accounted for in the footer count and in
  `--out`, flagged rather than dropped.

## The escape hatch (audited)

When you must get a commit through:

```sh
RVL_FORCE=1 git commit ...     # env var, for shells and CI
rvl scan force-next            # arms a one-shot bypass for the next gate run
                               # (exists for GUI git clients that can't set env vars)
```

A force-through skips the scan entirely; it is the emergency path for
shipping a lesser risk to fix a greater one. Every force-through is
recorded in `.git/rvl-audit.jsonl` with a timestamp and the mechanism used
(the armed marker also records who armed it and when). This differs from
`git commit --no-verify`, which skips every hook and leaves no record. The
`force-next` marker is one-shot and per-worktree: the next gate run
consumes it, so it cannot silently apply to a later one.

## The agent loop

The scan engine never calls a model; your coding agent does. Used together,
reliability issues get found and fixed while you are still working, and the
commit hook rarely fires.

```sh
rvl init            # writes .revelara.yaml AND installs the agent skills
```

`rvl init` (or `rvl skills install` / `rvl plugin install`) installs the
Revelara skills into your coding-agent harness. Claude Code, Codex, Cursor,
Copilot, Gemini, and Windsurf are among the supported harnesses;
`rvl plugin editors` lists them all. It also maintains a managed block in
your repo's `AGENTS.md`/`CLAUDE.md` so harnesses without slash commands
discover the same capabilities. Asking naturally ("scan this codebase for
reliability risks") works too. See
[Coding-agent skills and lenses](agent-skills.md).

The loop is three skills:

1. `/rvl:scan` is engine-first: the deterministic scanner settles every
   surface it has rulesets for, and the agent's expert lenses work only on
   what the engine left undecided (the abstains and the classes with no
   ruleset yet). The machine contract between them is the
   [`--out` scan document](out-contract.md). Nothing is scanned twice, and
   agent time goes where determinism cannot reach.
2. `/rvl:fix` takes a finding (or a risk from the register, with a key),
   builds a codebase-specific remediation plan, applies it with your
   approval, and re-scans.
3. `/rvl:ask` routes a question ("should this retry have backoff?") to a
   reliability domain expert with your risk context. Guidance only, no
   file changes.

Beyond those three, the interview-driven `/rvl:assess-*` skills assess
process controls that code scanning cannot see (postmortem practice,
incident readiness, alert hygiene, recovery readiness, governance) and
record the evidence.

When the hook does fire, the finding id in the block message feeds straight
back into `rvl explain` / `/rvl:fix`.

There is also a compounding effect worth knowing about: the `no spec`
abstains from real scans are what the Revelara ruleset factory mints next,
so each `rvl sync` tends to resolve more of your codebase than the last
one.

### Hook-time agent adjudication (opt-in)

Some abstains say `need per-site judge`: the ruleset knows the API
sometimes blocks, and only looking at the call site settles it. If you opt
in, the hook can ask your own already-configured coding agent to make that
per-site call during the gate, under a time budget:

```yaml
# .revelara.yaml
scanner:
  use_agent: allow
  agent_hooks:
    pre-commit:
      enabled: true
      budget_seconds: 30    # optional; defaults: pre-commit 30s, pre-push 120s
```

The agent's budget is held inside what is left of the scan budget, so a hook
scan never waits on the agent past its own limit.

How this is built: rvl shells out to an agent you already approved (Claude
Code or Copilot on `PATH`, an `agent:` selection in
`~/.revelara/config.yaml`, or an explicit `RVL_AGENT_CMD`), so there are no
new endpoints, keys, or data flows. Consent is off by default at every
layer and every layer must say yes; `RVL_NO_AGENT=1` is a hard kill switch.
The hook makes one batched invocation per run, capped at 10 sites; a
timeout or malformed output fails open and the sites stay undecided.
When more than 10 sites are undecided, the batch takes runtime sites first,
then migration, backfill, dev-only, and test-support sites; inside a scope,
the API with the most call sites goes first.
Verdicts are asymmetric: `satisfies` clears a site, while `violates` is an
agent-tagged warning. Blocking stays deterministic-only unless the repo
commits `scanner.agent_verdicts: gate`. Agent verdicts never enter the eval
rows or the shape-only report.

### Blending the scan with your agent from the command line

`rvl scan --blend` does the same adjudication for a manual scan, in one
command, with no hook and no repo opt-in:

```sh
rvl scan --blend
rvl scan --blend --incremental --changed-only   # only the files you changed
```

The deterministic scan runs first and settles everything it can. Then the
undecided call sites in runtime code, and only those, go to your agent
(found the same way as above). Undecided sites in test, migration, dev-only
and backfill code are not sent; the report counts them. One run sends at
most 50 sites, in batches of 10, under a 5-minute total budget. The first
batch that fails, times out or replies off-contract stops the run.

The agent's verdicts print in a `BLEND` section after the ladder, with the
same asymmetric rules: `satisfies` clears a site, `violates` is an
agent-tagged advisory warning, and only `scanner.agent_verdicts: gate` lets
it block. The deterministic findings and the `--out` eval rows never change.

In gate mode, an agent row carries the control of the question the agent
answered: the control that the class judgment of the site names, which is
the control a deterministic row for the site would carry. A row whose class
maps to no control stays advisory, because it cannot be waived by control,
tracked on the coverage page, or tied to a causal factor. `COVERAGE` counts
these rows and says why. The hook adjudication follows the same rule.

Typing `--blend` is the consent for that run. These still refuse it:
`RVL_NO_AGENT=1`, the org kill switch, and an explicit
`scanner.use_agent: deny` in `.revelara.yaml`.

When the agent half does not answer (refused, not installed, failed,
timed out, or undecided sites over the cap), the scan fails open: the exit
code is the deterministic one. But the footer does not say "commit clean".
It says what happened:

```
⚠ 0 advisory · NOT A BLENDED RESULT — agent half unavailable: RVL_NO_AGENT=1 (env hard-off) (see BLEND); deterministic half only, rvl fails open
```

`--blend` is for manual scans. It is refused with `--hook` and with the
old CLI's `--staged` and `--pre-push`, so a hook never starts calling an
agent it was not configured for. `--agent` is unchanged: it is a
compatibility alias for the deterministic scan and never calls a model.

`--blend` covers adjudication only. The expert lenses that `/rvl:scan`
runs as a scanner in their own right are not part of it yet, and the
`BLEND` section says so on every run.

## Privacy

The deterministic scan runs entirely locally, and `rvl` never uploads your
repositories or source files. The scanner is open source, so you can verify
this in the code rather than take it on trust. The only thing a scan could
ever report to Revelara is the shape of unknown API surfaces: exactly four
fields per surface (client type, method name, language name, and a count of
sites).
No source snippets, no file paths, no line numbers, nothing that identifies
your repository. You can see the exact payload any time:

```sh
rvl report            # human-readable table
rvl report --json     # the exact JSON the wire would carry
```

Reporting is local-only today: `rvl report` shows or writes the payload, it
does not transmit it. `RVL_OFFLINE=1` disables every network fetch.
Submission mode (`rvl scan --service`, API key required) is the exception:
it sends findings whose text can quote short excerpts of code or
configuration; `--dry-run` prints that payload without sending it. See
[Privacy](privacy.md).

The report leaves out surfaces that your repository declares itself and
sites whose client type did not resolve. It gives a count for each. See
[Privacy](privacy.md#what-the-report-leaves-out).

Separately, `rvl scan --service <name>` is an explicit submission mode that
sends findings, including file paths and repo metadata, to your
organization's risk register. It is a deliberate, flag-gated operation on a
different channel with a different contract, and it only makes sense once
you have an account and choose to use it. [Privacy](privacy.md) scopes both
channels precisely.

## Everyday commands

| Command | What it does |
|---|---|
| `rvl scan [path]` | Full deterministic scan |
| `rvl scan --incremental` | Warm re-scan from the packet index |
| `rvl scan --include-tests` | Full scan that also reads test code |
| `rvl scan --verbose` | Also prints how many credential-shaped lines the secret scan judged safe, by kind |
| `rvl explain <id>` | Expand one finding: sites, control, fix |
| `rvl suppress <id>` | Waive a finding into `.revelara.yaml` |
| `rvl report [--json]` | Privacy preview: the exact shape-only payload |
| `rvl doctor [--fix]` | Machine/repo readiness |
| `rvl sync` | Refresh rulesets (both tiers if keyed) |
| `rvl cache status` | Installed ruleset versions and staleness |
| `rvl cache keys [--json]` | Every config key the retrievers emit: specced, awaiting a spec, or vocabulary only. A key that awaits a spec shows its computed quadrant and lane |
| `rvl index init\|reindex\|status` | The incremental packet index |
| `rvl hook install\|doctor` | The git-hook gates |
| `rvl completion bash\|zsh\|fish` | Shell completion |

The full surface, including the platform commands that need credentials, is
in the [command reference](commands.md).
