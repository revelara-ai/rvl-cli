### A service that emits metrics with no alert rule is a structure finding

- New: the repo-structure lane's `RC-052` row (golden signals monitoring),
  after `RC-040`. The lane judges eight controls. It violates in a
  repository read as a service, with a Helm chart or a Kubernetes workload
  in a production path and a metrics library in service source, where no
  config file declares or mentions alerting; it abstains otherwise, and
  never satisfies.
- New: the record's `golden_signals` object, with the path lists
  `deploy_k8s`, `metrics_sources` and `alerting_files` and the
  `sample_repository` token. `docs/out-contract.md` lists what each holds.
