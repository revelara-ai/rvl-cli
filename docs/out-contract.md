# `rvl scan --out`: the structured scan document (v1)

The machine contract between the binary and any orchestrator, emitted by `rvl
scan --out <file>`. The implementation is `crates/rvl/src/out_doc.rs`; this
page is its external spec, and the two are updated in the same change.

## Why

The deep-scan orchestration skill (`/rvl:scan`) needs a machine contract
covering everything the human ladder and COVERAGE block already say: the
findings themselves, coverage with abstains by lever, the undecided sites,
and which classes the engine covers in this repo. All of it exists internally
(`render::Coverage`, `ConfigCoverage.no_spec_keys`, the persisted last-scan
ladder); the document is serialization work, not new analysis.

The orchestrator uses it to:

1. Scope the semantic (lens) pass away from what the engine resolved, so
   nothing is scanned twice and engine results are not crowded out.
2. Hand undecided sites to lens adjudication (report-only verdicts, same
   asymmetry rules as the hook lane: an agent verdict never mutates engine
   state).
3. Render the merged developer report with engine rows verbatim.

## Example
```json
{
  "schema": "rvl-scan/v1",
  "exit": 3,
  "findings": [
    {
      "id": "2ben",
      "class": "net/http.Client.Do",
      "subject": { "kind": "symbol", "value": "net/http.Client.Do" },
      "severity": "blocking",
      "base_severity": "high",
      "would_block": false,
      "site": "internal/x/y.go:45",
      "description": "http.Client.Do has no timeout or deadline — it can hang indefinitely",
      "control": "RC-019",
      "fix": "wrap in context.WithTimeout",
      "site_count": 3,
      "suppressed": false,
      "gate_exempt": false,
      "factors": ["CF-0007", "CF-0021"]
    }
  ],
  "coverage": {
    "resolved": 1614,
    "total": 1780,
    "abstain": { "no_spec": 90, "bounds": 40, "judge": 30, "other": 6 },
    "generated_skipped": 3,
    "proto_builders_skipped": 0,
    "test_files_skipped": 12,
    "parse_incomplete_files": 0,
    "dependency_trees_uninstalled": 0,
    "degraded_note": null,
    "scan_budget_spent": false,
    "lang_status": [ { "lang": "go", "state": "scanned", "detail": "1240" } ],
    "by_language": [
      { "lang": "Go", "resolved": 1614, "total": 1780, "no_spec": 90,
        "corpus_gap": false }
    ],
    "retrievers": [ { "lang": "go", "path": "...", "source": "bundled" } ],
    "degraded": [
      { "lang": "python", "abstained": false, "not_installed": true,
        "reason": "python3 not found on PATH" }
    ],
    "config": {
      "resolved": 120, "total": 140,
      "abstain": { "no_spec": 15, "outside_repo": 3, "other": 2,
                   "vocabulary_only": 4 },
      "no_spec_keys": ["github_actions permissions"],
      "by_key": [
        { "format": "github-actions", "key": "job.timeout-minutes",
          "violates": 4, "satisfies": 9, "abstain": 0, "not_applicable": 0 }
      ],
      "unparseable_files": 0
    },
    "retrieval": [
      { "lang": "go", "calls_resolved": 18233, "candidates": 412,
        "unretrieved": { "io.Copy": 3 }, "protective_sites": 2 }
    ],
    "structure": { "total": 8, "violates": 1, "satisfies": 3, "abstain": 3,
                   "not_applicable": 1 }
  },
  "sites": [
    { "site_id": "...", "snapshot_id": "...", "verdict": "violates",
      "reason": "no bound anywhere", "class": "net/http.Client.Do",
      "scope": "runtime" }
  ],
  "undecided": [
    { "site": "queue/worker.go:88", "class": "redis.pipeline",
      "lever": "judge", "scope": "runtime" }
  ],
  "covered_classes": ["net/http.Client.Do", "redis.pipeline"],
  "structure": [
    { "site_id": "repo", "snapshot_id": "...", "verdict": "violates",
      "reason": "no test files for go", "class": "repo_structure.RC-033" }
  ],
  "config_sites": [
    { "format": "kubernetes", "file": "k8s/api.yaml", "line": 0,
      "resource": "deployment:api", "key": "workload.replicas", "value": "1",
      "verdict": "violates", "control": "RC-001",
      "rule": "below the minimum of 2" }
  ],
  "config_sites_overflow": 0,
  "hook_agent": null,
  "blend": null,
  "decision_model": null,
  "protective_sites": [
    { "file": "api/limit.go", "line": 41,
      "site": "api/limit.go:41:golang.org/x/time/rate.Limiter:Allow",
      "class": "golang.org/x/time/rate.Limiter", "method": "Allow",
      "mechanism": "rate_limit", "scope": "runtime",
      "enclosing_function": "func (s *Server) limit(w http.ResponseWriter, ...) {...}" }
  ],
  "rules": { "oss_tier": "2026-12-01.1", "spec_cache": "2026-12-01.2",
             "override": false }
}
```

## Field semantics

- `findings` is the ladder, post-waiver: every row the human sees, including
  suppressed and gate-exempt rows (flagged, never dropped). `severity` is the
  section the row renders in (`blocking` | `advisory` | `suppressed`),
  derived by the same `classify` the exit code uses; `base_severity` carries
  the judgment's raw grade (`high` | `medium` | `low` | `""` for a
  not-yet-graded class). `description` is the human one-liner from the
  ladder, `site` the primary `path:line`, and `site_count` how many sites the
  finding rolls up. `detail`, present only on a row that has one, lists the
  paths, keys or names its `description` counts; `description` itself
  carries only the count and the problem. `id` is the stable finding id
  that `explain`/`suppress` resolve. A path waiver is judged for each site of a row: when it covers
  some sites and not others, the row keeps its `id` and only the sites the
  waiver does not cover, and the covered sites are a second row of the same
  `class` with `severity: suppressed` and an `id` of its own.
- `sites` is every per-site eval row (`site_id`, `snapshot_id`, `verdict`,
  `reason`, `class`): the pre-v1 top-level array verbatim, one level down.
  The eval harness' per-site (verdict, reason) contract lives here;
  `undecided` and `covered_classes` are precomputed projections of these rows
  so an orchestrator never needs to know which verdict strings count as
  resolved. Each row also has `scope` (`runtime` | `migration` |
  `test_support` | `dev_only` | `backfill`), the same value an `undecided`
  row has for the site. `undecided` has only the abstains, so `scope` on a
  `sites` row is how a consumer that samples resolved rows (a judge that
  replays `violates` rows, for example) tells a migration from request-path
  code. The scope is a fact about where the file is, not a verdict: the
  engine derives it from the path, and from the manifest when the manifest
  declares a build hook. A path that no rule matches is `runtime`. A Django
  `management/commands/` module is one of these. A document from a release
  that does not write the field has no `scope` key: read that as "not
  classified", not as `runtime`.
- `coverage` mirrors the COVERAGE block one-to-one, abstains broken out by
  the lever that closes each (no-spec = mint, bounds = retrieval
  depth/declared bounds, judge = per-site judge). The roll-calls are included
  so a consumer can report which lanes ran, failed, or read nothing without
  parsing stdout:
  - `lang_status[]`: one row per detected language. `state` is `scanned` |
    `partial` | `abstained` | `failed` | `unsupported` | `not_installed` |
    `skipped`; `detail` carries the site count on a scanned lane or the
    reason otherwise. `skipped` means the language was found only in test
    material and no retriever ran for it; `detail` is the file count
    (`1 file`), and the row has no `degraded[]` entry because nothing failed. `partial` means the helper ran but some units parsed only
    partly (for C/C++, usually a header that is not installed), so the site
    count is a floor: `detail` reads `<n> sites, INCOMPLETE: <why>`.
  - `parse_incomplete_files`: how many files a retriever parsed only partly
    or could not read, summed across languages. Non-zero
    means the site counts are a floor for those files. It is
    repository-wide on every path: a warm (`--incremental`) scan has no
    `lang_status` roll-call, so it counts the files its packet index flagged
    when they were first retrieved as well as the ones it re-parsed this
    pass, and COVERAGE prints `C/C++: <n> files INCOMPLETE: ...`. It never
    changes `exit`. Additive.
  - `unread_files`: the files in that count that a retriever could not read
    at all, repo-relative. Present only when there are any; the scan is then
    not clean, and under `--strict` it fails. Additive.
  - `by_language[]`: `resolved`, `total` and `no_spec` split by the language
    of the file each site is in (`other` when no retriever claims the
    extension). `corpus_gap` is true when the language resolves almost
    nothing and missing specs are the cause: the ruleset has no specs for
    that ecosystem. It is a hint, and it never changes `exit`.
  - `retrievers[]`: which helper served each lane and from which resolution
    slot.
  - `degraded[]`: one row per degraded lane (`lang`, `abstained`,
    `not_installed`, `reason`); empty on a fully healthy scan.
  - `scan_budget_spent`: true when the scan budget ran out while code was
    still being read, so some code in scope went unread. An `--incremental`
    scan then has `exit` `4` even when other sites were read, except under
    `--hook`, where it has `exit` `0`, or `3` over blocking findings in what
    was read. Additive.
  - `generated_skipped` and `test_files_skipped`: files the scan declined to
    read, so a consumer can tell "no sites in tests" from "tests were not
    looked at". The first counts banner-declared machine-generated files
    dropped after retrieval; the second counts test files the Python and
    TypeScript retrievers skipped by path convention, summed across
    languages (the per-language split is printed in COVERAGE). Both are
    repository-wide on every path: a warm (`--incremental`) scan counts the
    test files its packet index flagged when they were first retrieved as
    well as the ones it re-parsed this pass. `rvl scan --include-tests`
    makes the second zero by scanning them.
  - `proto_builders_skipped`: `newBuilder*` call sites on a protobuf
    message class that a `.proto` file in the repository declares, dropped
    after retrieval. Building a message is not a client call. One per
    builder chain: the chain's links are dropped with it, not counted.
    Counted on the full scan; a warm scan reports 0.
  - `retrieval[]`: the retrieval denominator, one row per language whose
    helper measures it (Go today). `resolved`/`total` is resolution over the
    sites the extractor RETRIEVED, and the extractor's tables decide what is
    retrieved, so never quote that percentage without this row.
    `candidates` is the call sites the extractor retrieved; `calls_resolved`
    is every call in non-test code whose callee the type checker resolved
    (crude by design: most are not I/O); `unretrieved` counts calls the
    helper's corpus knows are I/O and its tables do not retrieve, keyed by
    surface (`io.Copy` is an example), and is `{}` when there is none. The counts are whole-repo even under
    `--incremental`, but a warm pass that re-parsed no file of a language has
    no row for it: absent means not measured this run, never zero.
    `protective_sites` counts the rows of the top-level `protective_sites`
    list the helper retrieved, test files included; it is not part of
    `candidates`. Additive; `0` from a helper that retrieves none.
  - `dependency_trees_uninstalled`: workspaces that declare dependencies
    with no installed tree, summed across languages. Non-zero means the
    TypeScript retriever resolved those workspaces' client types from import
    syntax: the packets are tier `medium`, carry no `client_version`, and
    are not filtered by awaitability. `lang_status` still says `scanned`,
    so this is the field that tells such a scan from a fully resolved one.
    On a warm (`--incremental`) scan it counts what the retrievers that ran
    this pass reported; the packet index does not record the dependency
    state behind a reused packet.
  - `config.abstain.vocabulary_only`: config settings whose key is emitted
    as evidence and deliberately never judged. They have no spec by design,
    so they are counted apart from `no_spec` and never appear in
    `no_spec_keys`. `rvl cache keys` lists which keys carry the marker and
    why.
  - `config.by_key`: the config lane's verdict counts for each
    `(format, key)` it found a setting for, ordered by format, then key:
    `violates`, `satisfies`, `abstain`, `not_applicable`. A finding names
    only the violating sites of a class; this block also says how many
    settings of the same key satisfied, so the fire rate of the spec that
    judges a key is `violates / (violates + satisfies)`. `not_applicable`
    counts the settings a conditional spec did not apply to (its guard did
    not hold): they are resolved, and they are not part of that
    denominator. A key with no spec, or a vocabulary-only key, has a row
    with only `abstain`. The four counts of all rows sum to `config.total`;
    `violates + satisfies + not_applicable` sums to `config.resolved`, and
    `abstain` sums to the four `config.abstain` counts. The counts are
    pre-waiver engine truth, as `sites` is.
  - `structure`: the repo-structure lane's verdict counts (`total`,
    `violates`, `satisfies`, `abstain`, `not_applicable`), one control each.
    It mirrors the `structure:` line of the COVERAGE block. Null when the
    lane did not run.
- `structure` is the repo-structure lane: one eval row per control (RC-033,
  RC-057, RC-034, RC-070, RC-006, RC-027, RC-040, RC-052, RC-016, RC-049,
  RC-045, RC-002, RC-069) in that order, with
  the same five fields as a `sites` row and no `scope`: a row is about the
  repository, not about a file. `site_id` is always `repo`, because the lane
  judges the repository and not a location, so `class`
  (`repo_structure.RC-XXX`) is the key of a row. Every verdict is present,
  `satisfies`, `abstain` and `not_applicable` included, and the rows are
  pre-waiver engine truth. The violations among them are also ladder rows in
  `findings`, post-waiver. The rows are kept out of `sites` on purpose:
  `coverage.resolved`, `coverage.total`, `undecided` and `covered_classes`
  count call sites only. The array is empty when the lane did not run
  (`--changed-only`, or a `--retrieved` stream with no `repo_structure`
  record). An empty array never means that the repository satisfies the
  controls.
  The `RC-033` and `RC-057` rows abstain where they would violate when the
  repository has fewer than 5 production source files of its own: non-test
  files of the recognized ecosystems, after the walk leaves out vendored
  trees (`vendor/`, `third_party/`, `node_modules/`), the paths the config
  lane's non-production classifier names (tests, examples, docs, demos,
  labs, hack and the like, or a repository whose root directory names it
  sample material) and generated files. IaC, config, template, docs and
  shell files are no ecosystem's source.
  The `RC-006` row judges a repository with runbook files (markdown under a
  `runbooks/`, `runbook/` or `playbooks/` directory, or in `ops/` or
  `docs/ops/`, index and README files excepted). It violates when a runbook's
  YAML front matter names no `owner`, `owners` or `owner_slack`, or no
  `last_reviewed`, `last_reviewed_on` or `tested_on` date (YYYY-MM-DD); when
  the last matching pattern of the CODEOWNERS file in effect names no owner
  for its path; or when committed `.github/rulesets/*.json` files exist and
  none is an active branch ruleset on the default branch with a
  `pull_request` rule requiring code-owner review or at least one approval.
  A review date more than 365 days before the scan date is an advisory note
  on a `satisfies` row, never a violation. Branch protection kept in forge
  settings is out of scope, and the reason says so. A repository with a
  runbook directory and no runbook files keeps the weak presence-only
  `satisfies`.
  The `RC-027` row violates when non-test service code starts a listening
  server (a Go `package main` that calls `ListenAndServe`, `net.Listen` or a
  gRPC `Serve`; Python `uvicorn.run`, a gunicorn config or a Flask/FastAPI
  `app.run`; JS/TS `app.listen` or a `createServer(...).listen` chain) and
  the tree holds no error-tracker SDK (Sentry, Bugsnag, Rollbar,
  Honeybadger, Airbrake) in non-test source or dependency manifests and no
  log-shipping config (fluent-bit, fluentd, vector, promtail, an
  OpenTelemetry collector). It satisfies, partially, when service code
  initialises a tracker and an alert rule file is committed (a
  `PrometheusRule`, a Prometheus rule file with an `alert:` rule, or a
  Terraform Sentry alert). It abstains otherwise: no listener, a tracker or
  log shipping without alert rules, or a truncated walk.
  The `RC-040` row judges a repository with a server entry point from its
  GitHub Actions workflows and root `.gitlab-ci.yml`. It satisfies when a
  SAST step (`semgrep ci`, CodeQL analyze, `snyk code test`, gosec, bandit,
  or a remote reusable workflow named for sast, codeql or semgrep) runs on a
  `pull_request` or `merge_group` workflow and fails its job on a finding.
  golangci-lint is such a step when its root config enables gosec, run
  directly, by its action, or by a `make` target whose recipe, a
  prerequisite's or a `$(MAKE)` call's runs `golangci-lint run` (or a
  variable named or valued `golangci-lint`) in the root Makefile, followed 4
  steps deep.
  It violates when the CI files run no SAST step, when SAST runs only off the
  pull-request path, or when every SAST step on that path continues on
  error. It abstains otherwise: no server entry point, no CI file, or a read
  that could hide the gating step (an unparsed workflow, an opaque call, a
  CI system it does not read).
  The `RC-052` row reads the record's `golden_signals` facts, each a list
  of repo-relative paths (sorted, at most 5) or a token:
  - `deploy_k8s`: a Helm `Chart.yaml`, or a YAML manifest with a
    `Deployment`, `StatefulSet` or `DaemonSet`, in a path with no shared
    non-production token and no `bench/` directory. A Dockerfile or a
    Procfile is not one.
  - `metrics_sources`: service source files (not tests, examples, docs,
    tools or scripts; not a dependency manifest) that use a metrics
    library: a Prometheus client (Go, Python, Node, .NET, Rust), Micrometer,
    an OpenTelemetry metrics API or exporter, or a web-framework Prometheus
    exporter.
  - `alerting_files`: YAML, Helm template, Terraform, HCL, JSON, jsonnet,
    TOML, `.rules`, CUE, river or alloy files that mention, in any case, a
    `PrometheusRule`, an `alert:` line, Alertmanager, alert rules or alert
    policies, a Datadog monitor, a CloudWatch metric alarm, a metric alert,
    a New Relic NRQL alert, a Grafana rule group, a VictoriaMetrics rule, an
    `AlertingRule`, a Sentry alert, PagerDuty, Opsgenie or a burn rate.
  - `sample_repository`: the token of the root directory's name that marks
    the repository as sample material, or null.
  It violates when the repository reads as a service, `deploy_k8s` and
  `metrics_sources` are not empty, `alerting_files` is empty and the walk
  was complete. It never satisfies: any alerting file abstains, because
  which signals its alerts cover is not read. It abstains too in a
  repository that is not read as a service, with no chart or workload in a
  production path, with no metrics library in service source, or whose name
  marks it sample material.
  The `RC-049` row reports whether a repository that delivers Kubernetes
  workloads defines admission policy as code, and the `RC-045` row whether
  such a repository restricts the image registries its workloads may use.
  Both read the record's `policy` facts: each `k8s.` and `repo.` value is an
  integer count or a boolean, and `workload_paths` and `policy_paths` are
  lists of repo-relative paths.
  The `RC-002` row reports whether a repository that serves a public host
  runs a synthetic or uptime check against it. It reads the record's
  `synthetic_monitoring` facts: `sample_repository` is a string or null, and
  every other value is a list of repo-relative paths.
  The `RC-069` row reports whether a deployed service limits or sheds the
  traffic it accepts. It reads the record's `ingress_limits` facts:
  `unix_socket_only` is a boolean, `limiter_files` an integer count,
  `repository_token` a string or null, and every other value a list of
  repo-relative paths.
- `config_sites` is the config lane, one row per setting it read, whatever
  the verdict: the sites behind the `coverage.config.by_key` counts, so a
  consumer can sample them. The rows are pre-waiver engine truth. When no
  row overflowed the cap, the rows of one `(format, key)` have the same
  verdict counts as its `by_key` row. The fields:
  - `format` and `key`: the config format and the key, as in `by_key`.
  - `file`: the repo-relative file the setting is anchored to.
  - `line`: the line of the setting, or `0` when the retriever does not
    record one. Today only the Dockerfile retriever records lines; the YAML,
    HCL and TOML retrievers write `0`.
  - `resource`: the parsed unit the setting belongs to, `<kind>:<name>`
    (`deployment:api`, `job:build`, `container:deployment/api/app`), or a
    bare unit for a file-wide setting (`workflow`, `manifest`).
  - `value`: the effective value as the lane judged it, at most 200
    characters; a longer value is cut there and ends with `…`. Null when the
    value is set outside the repository.
  - `verdict`: `violates` | `satisfies` | `abstain` | `not_applicable`.
  - `control`: the control of the spec that judged the setting, empty when
    no spec did.
  - `rule`: the reason's rule phrase, the text before any `:` detail. For a
    violation it is the phrase the ladder row's `description` ends with; for
    an abstention it says why (`no config spec for kubernetes.pod.anti-affinity`).
    A satisfied reason can hold the value, so `rule` is cut at 200
    characters in the same way as `value`.
  The Argo CD and Flux rows (`argo-cd`, `flux`) carry the GitOps
  reconciliation facts: `application.syncPolicy.automated` and its
  `.prune`, `.selfHeal` and `.enabled` knobs, `kustomization.prune`,
  `kustomization.interval`, `helmrelease.interval`, and
  `helmrelease.driftDetection.mode` (`absent` when the HelmRelease has no
  `driftDetection` block, `disabled` for a block without a mode). An
  Application, ApplicationSet, Kustomization or HelmRelease row abstains,
  its `value` `undecided: ` and the reason
  (`undecided: non-production path: staging`), when the object is not whole or not deployed
  to production: a non-production path, repository name or target (its
  name, namespace, destination, source path or value files, Flux path or
  target namespace), a chart template, a file that does not parse, a patch
  or component fragment, an object declared in more than one file, a
  templated value, or an interval that is not a Go duration. The
  `helmrelease.driftDetection.mode` row alone also abstains when a YAML
  file of the repository holds both `driftDetection` and `patch`.
  The release rows say whether a rollout can be repeated and undone:
  - `kubernetes` `container.image.tag-mutable` (a Deployment or StatefulSet
    container): whether the container's image is on a tag that can move,
    `true` or `false`.
  - `kubernetes` `workload.revision-history-limit` (an `apps/*`
    Deployment): how many old revisions it keeps to roll back to, a
    number, else the default `10`.
  - `argo-cd` `application.revisionHistoryLimit` (an Application or an
    ApplicationSet template): how many old revisions it keeps, a number,
    else the default `10`.
  - `flux` `helmrelease.maxHistory`: how many old releases it keeps, a
    number, else the default `5`.
  A release row that could not be decided has a value that starts with
  `undecided: ` and gives the reason.
  The autoscaling rows say whether an autoscaler can scale and keep a
  served workload up:
  - `kubernetes` and `terraform` `autoscaler.bounds-equal` (a
    HorizontalPodAutoscaler, a KEDA ScaledObject, or an AWS autoscaling
    group or target that a scaling policy uses): whether the minimum and
    maximum replica counts are equal, `true` or `false`.
  - `kubernetes` and `terraform` `autoscaler.floor-of-one`: whether a
    minimum of one copy fronts traffic, a word: `routed`, `budgeted`,
    `unexposed`, `load-balanced`, `no-load-balancer`, `above-one` or
    `zero`.
  - `kubernetes` `hpa.scale-down-stabilization`: the scale-down window in
    seconds, a number, else the default `300`.
  - `kubernetes` `scaledobject.cooldown-period`: the cooldown in seconds, a
    number, else the default `300`.
  - `kubernetes` `hpa.utilization-unrequested`: the resources the HPA
    targets by utilization that no container requests, a comma-separated
    list, else `none`.
  An autoscaling row that could not be decided has a value that starts
  with `undecided: ` and gives the reason.
  The rows are ordered by format, file, line, resource, then key. A scan
  lists at most 5000 of them; `config_sites_overflow` counts the settings
  past that cap, so `config_sites` plus `config_sites_overflow` equals
  `coverage.config.total`. Both are empty and `0` when the config lane did
  not run. Additive.
- `undecided` lists each site the engine reached and abstained on, with its
  lever and its path-derived scope (`runtime` | `migration` | `test_support`
  | `dev_only` | `backfill`). Scope exists so a consumer can rank runtime
  abstains above test scaffolding without re-deriving path heuristics. This plus `covered_classes` is the
  abstain manifest: an orchestrator points semantic lenses at runtime-scoped
  `undecided` rows and away from `covered_classes`.
- `covered_classes` is the class-key list the loaded spec cache judges in
  this repo (classes with at least one matched site). Consumers must treat
  classes absent from this list as "not the engine's problem", never as
  "clean".
- `hook_agent` is the hook-adjudication block as rendered text, present when
  `--hook` ran with the agent lane enabled and verdicts to show (verdicts are
  provenance-tagged and separate, exactly as rendered). Null otherwise.
- `blend` is present when `rvl scan --blend` ran, null otherwise. It is a
  status report, not findings: `complete` (bool), `reason` (why the blend
  is incomplete, else null), `agent` (the agent consulted, else null), the
  counts `in_scope`, `sent`, `cleared`, `warned`, `undecided` and
  `out_of_scope`, and `block`, the BLEND section as rendered text.
  `complete: false` means the report is the deterministic half alone.
  Nothing in `findings`, `sites` or `undecided` changes because of it.
- `protective_sites` lists each call where an in-code protective mechanism
  decides whether work proceeds: today a Go rate limiter's `Allow`, `Wait`
  or `Reserve` (the table is `protective_calls` in
  `helpers/goindex/extractor_corpus.json`). One row per call: `file`,
  `line`, `site` (the site key, `file:line:class:method`), `class` (the
  limiter type, `golang.org/x/time/rate.Limiter`), `method`, `mechanism`
  (`rate_limit`), `scope` (the same path-derived scope as `undecided`) and
  `enclosing_function` (the source of the function that holds the call,
  where the branch that refuses the work is). These are retrieval output:
  the scan decides nothing about them, so they are never a finding, a
  `sites` row or part of `coverage`. Empty when there is none. Additive.
- `rules` names the rules the scan used: `oss_tier` and `spec_cache` are
  the versions the scan header prints on its `oss tier` and `spec cache`
  lines, each absent when that tier did not load. `override` is `true` when
  `--specs-file` replaced the signed cache; such a scan loads no tier, so
  neither version is present. Two documents with different `rules` may
  differ because the rules changed, not the code. Additive.
- `decision_model` is present when the repository turns the decision-model
  lane on (`scanner.decision_model: on`), null otherwise. `model_id` and
  `weights_digest` (`sha256:<hex>` of the model file) name the model;
  `not_run` says why the lane did not run (no verified bundle cached, no
  ONNX Runtime), else null. `served_controls` and `withheld_controls` are
  the manifest's lists. `sites` has one row per undecided call site and
  served frame the model was asked: `site_id`, `class`, `control`,
  `frame` (the frame's id within its control, present only for a named
  frame: a control's main frame has none), `frame_version`, `verdict` (`violates` | `satisfies` | `not_applicable` |
  `abstain`), `confidence` (null on an abstain), `cell` (the frame cell
  given as the reason, null when the model has no cell head or its top cell
  is not of the verdict's kind), `reason`, `model_id` and `weights_digest`.
  When the model says `violates` but its top cell is not a manifestation
  cell of the frame, the row is an `abstain` (no `cell`, no `confidence`,
  and the `reason` says so), and a COVERAGE line counts these per control.
  `unserved` counts the site questions of controls the model does not
  serve, per control (`{"control", "sites"}`); they abstain.
  `out_of_distribution` counts, in the same shape, the site questions of a
  served control whose manifest entry lists `served_classes` and whose
  class family (its package: `net/http` for `net/http.Client.Do`) is not
  listed; they abstain too. `not_runtime` counts the undecided sites not
  asked at all because they are outside runtime code (dev_only,
  test_support, migration, backfill). `coverage` is
  the lane's COVERAGE lines. A `violates` row is also an advisory row in
  `findings`, class `model.<control>`. Nothing in `sites` or `undecided`
  changes because of it.
- `exit` duplicates the process exit code so a consumer holding only the file
  knows whether the gate fired (`0` clean, `3` blocking, `4` an
  `--incremental` scan that read no code because its code went unread, or
  whose scan budget ran out before it read all of it).

## Compatibility

- No separate eval-rows output: the eval rows ride inside the document at
  `.sites`, field-for-field identical to the pre-v1 format; harness consumers
  migrate by indexing one level deeper.
- Additive evolution only within v1: new fields may appear, existing fields
  never change meaning. Breaking changes bump `schema`.
- `findings[].class` is a contract field with lane-dependent meaning: for
  spec-lane findings it is the producing spec's identity
  (`client_type.method`, the waiver key, e.g. `net/http.Client.Do`); for
  vocabulary/structure lanes it keeps a fixed prefix (`server_entry.`,
  `emission.`, `unsized.`, `repo_structure.`, `config.`, `model.`). The server's precision arm
  (fleet FP evidence) attributes findings to specs through this field.
  The misuse lane has the prefix `misuse.` (`misuse.discarded_error`), and
  the construction rules the prefix `construction.`
  (`construction.database/sql.Open(arg1)`).
- `findings[].control` is the control the row checks (`RC-019`). A
  call-site row that says the call has no timeout or deadline names
  `RC-019` whether or not a judgment covers its API; a judgment that names
  another control sets it instead. `control` is empty only when the
  judgment or spec behind the row names no control, and for an agent row
  whose API maps to no control, which is advisory.
- `findings[].factors` is the list of causal factor codes (`CF-0007`) of
  the row's `control`, read from the spec cache's `control_factors`
  section. It is `[]` when the row has no control, when the cache names
  no factor for the control, and when the cache predates the section. A
  document from a release that does not write the field has no `factors`
  key: read that as "not reported", not as "no factors".
- `findings[].source_kind`, `findings[].source_refs` and
  `findings[].source_note` say what the row's judgment was authored from:
  the kind (`pattern` | `incident` | `documentation` | `computed`), the
  public pattern UUIDs or incident short names, and a note, as the spec
  cache's judgment gives them. Each is absent when empty, which includes every row with no
  judgment. They are display only: `severity`, the gate and `exit` never
  read them.
- `findings[].shadow_severity` is the severity a pending grade gives the
  row's judgment (`low` | `medium` | `high` | `critical`), absent when it
  has none. `findings[].would_block` is true when the row is advisory and
  that severity would make it blocking. Neither changes `severity`, the
  gate or `exit`.
- `findings[].subject` is what the row is about, in the shape the server's
  scan submission reads (`{"kind", "value"}`). An orchestrator that submits
  an engine row copies it to the finding unchanged, so that the identity of
  the risk is control, service and subject, not the title. `value` is `class`
  for a row that rolls up more than one site (`site_count > 1`), and
  `class@path` for a row on one site, where `path` is the `site` without its
  `:line` suffix or its config unit. Thus two rows of one class at two files
  are two risks, and an edit above a site does not make a new one. `kind` is
  `symbol` for every engine row: the server keeps the case of a `symbol`
  value, and a class and a path are case-sensitive. Two rows of one class
  that each roll up more than one site (one class in two scopes, for
  example) have the same subject.
- Consumers MUST ignore unknown fields.

## What this contract deliberately excludes

- No source content, no secret values: sites are `path:line` references. The
  document stays within the same privacy posture as the ladder itself. The
  one value it carries is `config_sites[].value`, the effective value of a
  setting a config retriever emits (a timeout, a replica count, an image
  pin), cut to 200 characters. The retrievers emit no environment variable,
  secret or credential setting. (The
  shape-only factory report remains a separate channel with a stricter
  contract; nothing here feeds it.)
- No agent/lens findings: this document is deterministic-engine truth only.
  Merging with semantic findings happens in the orchestrator,
  provenance-tagged, and engine rows are authoritative there (dedup key:
  `(control, file)` or same `class` at same site; a duplicate lens finding is
  dropped and recorded as lens corroboration of the engine row).
