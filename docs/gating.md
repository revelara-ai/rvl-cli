# Gating commits and CI

rvl gates a change in two places, and they are not equal:

1. **The CI check is the guard.** A required status check runs `rvl scan` on
   the pull request's merge ref, and on the merge queue's candidate when you
   use one. It judges a commit: the content that lands. Nothing an author
   does locally can change what it reads.
2. **The hook is the fast path.** The pre-commit and pre-push hooks give the
   same verdict in seconds, before the code leaves the laptop. They are a
   convenience, not a control.

The order matters because a local hook checks first and git acts second.
`git commit --no-verify` skips the hook. A squash-merge creates a commit on
the default branch that no hook ever saw. A hook that is not installed does
not run. Only a check on the commit itself closes those paths, so make the
CI job below a required check before you rely on the gate.

## The hook: the fast path

```sh
rvl hook install --pre-commit    # gate `git commit`
rvl hook install --pre-push      # gate `git push`
rvl hook doctor                  # read-only preflight
```

`hook install` writes a shim into `.git/hooks`; with lefthook present it
prints a snippet to paste into `lefthook.yml` instead. The pre-commit shim is
four lines:

```sh
#!/bin/sh
# Installed by `rvl hook install`: Revelara deterministic scan gate.
# Exit 3 means BLOCKING findings remain; 4 that no code was read; 0 passes. No model calls.
exec rvl scan . --incremental --changed-only --hook pre-commit
```

`--changed-only` scopes both the report and the gate to the files this change
touched, so a one-file docs commit does not surface the whole repository.
It requires `--incremental`, and the changed set comes from git, never from
the packet index.

A construction rule published with `gate: introduced` (see "Construction
rules" in `docs/retrievers.md`) blocks only a violation on a line the change
adds. The same rule's violations already in the repository stay advisory, so
a TLS-verification disable blocks the commit that introduces it and not the
one that edits the file around an old one. Its row reads `introduced by this
change`, with the fix and the waiver:

```yaml
scanner:
  waivers:
    - matcher: "construction.crypto/tls.Config.InsecureSkipVerify(InsecureSkipVerify)"
      paths: ["internal/dial/loopback.go"]
      reason: "dials its own listener"
```

A construction rule published with `gate: service` blocks what
`gate: introduced` blocks and, in a repository rvl reads as a service (a
server entry point and a deployment manifest, and no README or directory that
marks it a security or diagnostic tool), every violation of the rule already
there, in any scan, outside its `cli/`, `tools/`, `scripts/`, tests, examples
and docs. Its row reads `in a service (...)` and names what the
repository was read as a service from.

The pre-commit scan reads working-tree files, not the staged blobs. When a
staged file also has unstaged edits (`git add -p`, or an edit after
`git add`), those two differ, and a verdict on one says nothing about the
other. The scan refuses that case with exit `1` and names the files:

```
error: pre-commit: 1 staged file(s) also have unstaged edits (half.py).
```

Stage the rest of the file, or set the unstaged edits aside for the commit
with `git stash --keep-index` and restore them with `git stash pop`.

## Exit codes

`rvl scan` sits on a hook or in a CI gate, so its exit code is the gate:

| Code | Meaning |
| ---- | ------- |
| `0` | Scan completed; nothing blocking remains after waivers (`commit clean`). |
| `1` | Scan could not complete: no verifiable spec cache, a retriever error or a helper past its time limit under `--strict`, an IO failure. The scanner broke; your code was never judged. |
| `2` | Usage error: unknown or invalid flag/argument. |
| `3` | Scan completed and BLOCKING findings remain (`✗ blocked`). Fix them, or waive them in `.revelara.yaml`. |
| `4` | An `--incremental` scan (the hooks run one) read no code site because the code it was asked about went unread: a helper failed, was killed, or emitted nothing. The verdict says `0 code sites scanned`; run `rvl scan .` to see which language and why. It also exits `4` when the scan budget ran out before it read all of the change; the verdict says the budget ran out. Under `--hook` a scan the budget cut does not exit `4`: it exits `0` (or `3` over what it read) and says `NOT CLEAN`. A change with no code to read exits `0`. |

Blocked has its own code so a hook can tell "your code has a problem" (`3`)
from "the scanner is broken" (`1`). A broken scanner must not be read as a
clean tree. Advisory findings never affect the exit code. Do not write a
gate that only checks for non-zero.

Exit `0` means nothing blocking was found, not that your code was scanned.
A scan whose retrievers produced nothing still exits `0`. Read the `COVERAGE`
block, which names the per-language site count and any lane that failed:
`languages: Go 0 sites` on a Go repository means the gate passed over
unread code. The next section covers how to catch that in CI.

To get past a blocked commit deliberately, `RVL_FORCE=1 git commit …` or arm
a one-shot override with `rvl scan force-next`.

## In CI: the guard

Ship this job and make `rvl-gate` a required check on your default branch.
It is [`docs/examples/rvl-gate.yml`](examples/rvl-gate.yml):

```yaml
# Reference job: rvl as the authoritative gate. Copy to
# .github/workflows/rvl-gate.yml and mark the `rvl-gate` check as required in
# the branch protection rule (or ruleset) for your default branch.
#
# A pre-commit hook judges the working tree and can be skipped with
# `git commit --no-verify`. This job judges a commit: the pull request's merge
# ref, and the merge queue's candidate when you use one. That is the content
# that lands, so this check is the guard and the hook is the fast path.
name: rvl-gate

on:
  pull_request:
  merge_group:

permissions:
  contents: read

jobs:
  rvl-gate:
    runs-on: ubuntu-latest
    env:
      # The rvl release this job installs. Bump it to upgrade.
      RVL_VERSION: v1.10.1
    steps:
      # On pull_request this checks out refs/pull/N/merge: the PR head merged
      # with the current base, not the PR head alone. Full history, so the
      # base ref that --changed-only diverges from is reachable.
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      # The release archive of RVL_VERSION, checked against the .sha256
      # published beside it. It carries rvl and every helper a lane needs
      # (goindex, cindex, rustindex, the vendored libclang/), so the
      # directory it unpacks to goes on PATH as it is.
      - name: Install rvl
        id: install
        run: |
          set -euo pipefail
          archive=rvl-x86_64-unknown-linux-gnu.tar.xz
          base=https://github.com/revelara-ai/rvl-cli/releases/download/$RVL_VERSION
          cd "$RUNNER_TEMP"
          curl -fsSLO --retry 3 "$base/$archive"
          curl -fsSLO --retry 3 "$base/$archive.sha256"
          echo "$(cut -d ' ' -f 1 "$archive.sha256")  $archive" | sha256sum -c -
          tar -xJf "$archive"
          echo "$RUNNER_TEMP/${archive%.tar.xz}" >> "$GITHUB_PATH"

      # The spec cache (rvl's default RVL_CACHE_DIR), kept between runs so
      # the sync below is a cheap "not modified" most of the time. A new key
      # each run saves the synced cache; the prefix restores the latest one.
      - uses: actions/cache@v5
        with:
          path: ~/.revelara/cache/specs
          key: rvl-spec-cache-${{ runner.os }}-${{ github.run_id }}
          restore-keys: rvl-spec-cache-${{ runner.os }}-

      # Fetch the signed spec cache, or confirm it is current. Without an
      # API key this is the OSS tier alone, and every finding is advisory.
      # A failed fetch is a warning: a restored cache still verifies and
      # scans, and with no cache the scan below tries the sync again and
      # exits 1 when it cannot.
      - name: Sync the spec cache
        id: sync
        env:
          RVL_API_KEY: ${{ secrets.REVELARA_API_KEY }}
        run: rvl sync || echo "::warning::rvl sync failed; scanning with the cached spec cache"

      # The verdict. Exit 3 is blocking findings; exit 1 under --strict is a
      # lane that could not read the code (exit 4 without --strict, when it
      # read none). All fail the job. A pull_request
      # event exports GITHUB_BASE_REF; a merge_group event does not, so the
      # base is passed in.
      - name: Gate the change
        id: gate
        env:
          RVL_API_KEY: ${{ secrets.REVELARA_API_KEY }}
          RVL_BASE_REF: ${{ github.event.merge_group.base_sha }}
        run: rvl scan . --incremental --changed-only --strict

      # The coverage assertion: every lane rvl claimed to scan read at least
      # one site. A full scan, because the incremental path has no roll-call.
      # Exit 3 is tolerated here: this step asks "was the code read", and the
      # step above already gave the verdict on the change.
      - name: Assert coverage
        id: coverage
        env:
          RVL_API_KEY: ${{ secrets.REVELARA_API_KEY }}
        run: |
          rvl scan . --strict --out findings.json || [ "$?" -eq 3 ]
          jq -e '.coverage.lang_status
                 | all(.state == "scanned" and ((.detail | tonumber?) // 0) > 0)' \
            findings.json
```

The rest of this section explains each line of it.

The job installs rvl from the release archive of the version in
`RVL_VERSION`, after checking it against the `.sha256` published beside it.
The archive carries what every lane needs (`goindex`, `cindex` and its
vendored `libclang/`, `rustindex`), and nothing is piped to a shell. To
upgrade, bump `RVL_VERSION`. The job names the Linux x86_64 archive. On an
arm64 runner, use `rvl-aarch64-unknown-linux-gnu.tar.xz`.

A scan needs a spec cache, and a fresh runner has none. The cache step keeps
`~/.revelara/cache/specs` between runs, and `rvl sync` then fetches the
signed cache or confirms it is current. When the cache is restored, the sync
costs one conditional request. A scan that finds no cache installed also
syncs before it scans, so a job without the sync step still runs. With
`RVL_OFFLINE` set it cannot sync, so it exits `1` with a message that names
`rvl sync` (a repository with nothing but content files still gets the
content lane's verdict, which needs no cache).

This repository runs the job on a fixture in its own CI
(`.github/workflows/reference-job.yml`): with each pull request's build when
the pull request changes the job, and with the pinned release on a schedule
and after each release.

Credentials come from the environment, so CI needs no `rvl login`:

```sh
export RVL_API_KEY="$REVELARA_API_KEY"
rvl scan . --incremental --changed-only --strict
```

`--base` sets the ref `--changed-only` diverges from, and it is the top of a
chain: `--base`, `RVL_BASE_REF`, `GITHUB_BASE_REF`,
`CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, then `.revelara.yaml`
`scanner.base_ref`. A GitHub pull-request event already exports
`GITHUB_BASE_REF`, so a PR job usually needs no flag at all.

`--strict` matters more than it looks. By default a scan fails open: when
a retriever errors, the scan degrades to whatever it did read and exits `0`
so a commit is not held hostage to a broken toolchain. The verdict line then
prints `NOT CLEAN` and names each language with production sources that went
unread, never `commit clean`. A commit or push scan does the same for the
languages of the code it was asked about, so a change in one language is not
marked by a helper of another that failed. That is the right
default on a laptop and the wrong one on a build runner, where an image
missing a language toolchain would otherwise produce a green gate forever.
`--strict` turns that case into exit `1`. A language whose helper, or the
tool its helper runs on (`node`, `java`, `python3`), is not installed is not
called `NOT CLEAN`: the verdict line says, for example,
`Java not checked: helper not installed`, and COVERAGE gives the install
command. A commit or push hook never blocks on a missing tool, for any
language, and a full scan that reads some code exits `0` over it too
(`--strict` still exits `1`). So exit `0` can mean that a language went
unread because its tool is not installed; a CI job that must fail on that
should pass `--strict`.

A full scan that can read no code at all, because every language with
production sources is missing its tool, is a setup failure rather than a
verdict: it exits `1`, names each missing tool with its install command, and
says rvl cannot check the repository until one of them is installed.
`RVL_ALLOW_MISSING_HELPERS=1` runs it anyway over the lanes that need no
helper.

One case does not fail open: when the retrievers read no code at all
because a helper that is installed failed. A full scan prints
`NOT CLEAN — nothing was scanned (Go not read; see COVERAGE)`, naming each
language that went unread, and exits `0`.
An `--incremental` scan, which is what the hooks run, prints
`NOT CLEAN — 0 code sites scanned` with the next step and exits `4`, so the
commit or push is refused rather than passed over code nobody read. The
exception is a hook scan the scan budget cut short, described below. A scan
whose change has no code site to read (docs, config, code with no call
sites) is not this case: it exits `0` and prints
`0 code sites scanned (none in scope)`. A scan prints `commit clean` only
when it read at least one code site.

A retriever that errors is not the only way a lane can read nothing. A
helper can also exit `0` having emitted no packets at all. The Go lane did
exactly this when the `go` tool was absent, and the scan printed
`✓ commit clean` over unread code. That hole is now guarded structurally: a
language that was detected, whose helper exited `0`, and whose stream carried
nothing rvl recognizes (not even the repo-scoped record every helper writes
on a successful run) is degraded as a failed lane, whatever the exit code
claimed. The guard lives at the one place every helper's output passes
through, so it does not depend on any individual helper's exit-code hygiene.
A degraded lane that leaves no code read renders `NOT CLEAN` (exit `4` on
an `--incremental` scan, `0` on a full one) and turns into exit `1` under
`--strict`.

A helper that hangs is a third way. Every helper and agent process runs
under a time limit: `--scan-budget` (default `30m`, `10s` under
`--hook pre-commit` and `2m` under `--hook pre-push`, or `scanner.timeout` in
`.revelara.yaml`) for the scan's helpers and agent calls together, and
`--helper-timeout` (default `20m`, or `scanner.helper_timeout`) for any one
helper. When a limit runs out, the helper's process group is killed, the
language is reported degraded in COVERAGE, and the verdict says `NOT CLEAN`.
A hook scan the budget cut lets the commit or push go on (exit `0`, or `3`
over blocking findings in what it read) and reads the files it missed in the
background, so the next commit over them is faster. Under `--strict` a cut
scan exits `1`, never `3`, so the `|| [ "$?" -eq 3 ]` recipe above still
fails the job. Set a budget shorter than the job's own timeout, so a
hung helper ends the job with an error naming it, instead of the runner
killing the job with nothing said:

```sh
rvl scan . --strict --scan-budget 15m --out findings.json || [ "$?" -eq 3 ]
```

A CI job that wants belt and braces can still assert on coverage as well as
on the exit code. `--out` writes a `coverage.lang_status` array (`state`, and
`detail` carrying the site count on a scanned lane or the reason otherwise),
which makes that one command:

```sh
rvl scan . --strict --out findings.json
jq -e '.coverage.lang_status
       | all(.state == "scanned" and ((.detail | tonumber?) // 0) > 0)' \
  findings.json
```

That fails the job on a lane that errored *and* on a lane that read zero
sites.

Two shapes produce `lang_status: []`, and `all` over an empty array is
`true`, so both pass the assertion rather than failing the job:

- A repository with no supported language (docs, Terraform, config). That is
  deliberate: the check asks "did every lane rvl claimed to scan actually
  read something", not "does this repo have code". Do not "fix" it into a
  false alarm on your docs repos.
- An `--incremental` scan that reused the index: the incremental path runs no
  helper roll-call, so it emits an empty `lang_status` (except in the
  no-supported-sources case). The coverage assertion above only bites on
  full scans: run it against a plain `rvl scan . --strict --out …`, not
  against the hook's incremental invocation.

## See also

- [The `--out` document contract](out-contract.md): the full schema behind
  `coverage.lang_status` and the rest of `--out`
- [How a scan finds your code](retrievers.md): why a lane reads nothing
- [Configuration](configuration.md): `scanner.waivers`, `scanner.base_ref`,
  and the environment variables named above
- [Local scanning](https://app.revelara.ai/help/local-scanning): the
  end-user walkthrough of the same hook workflow
