//! Whether a one-replica workload carries traffic or a disruption budget,
//! and the replica facts a workload's own files say are one instance on
//! purpose.
//!
//! "The workload" of a replica fact is, for `deployment:<name>` and
//! `statefulset:<name>`, the object of that kind and name; for
//! `hpa:<name>`, the workload its `spec.scaleTargetRef` names. Several
//! objects of one kind and name (a kustomization names a workload of its
//! base) resolve to the one in the unit's own file, else to the one whose
//! file shares the most leading directories with the unit's.
//!
//! Each workload and autoscaler unit with a replica fact gets the
//! [`ROUTED_OR_PROTECTED_KEY`] predicate, `true` when:
//!
//!   * a Service that selects the workload's pods (every selector label is
//!     a pod label, the namespaces agree) is of an [`EXPOSED_SERVICE_TYPES`]
//!     type, or a route object ([`ROUTE_KINDS`]) in an agreeing namespace
//!     sends traffic to such a Service by name; or
//!   * a PodDisruptionBudget's `spec.selector.matchLabels` selects them.
//!
//! and `false` otherwise. A workload that is not found, or a scan without
//! the repository, gets no predicate: the answer is unknown.
//!
//! The replica facts ([`REPLICA_KEYS`]) are carried undecided when:
//!
//!   * a comment of the workload's document or of its file's head, or a
//!     label or annotation value of the workload, says it runs as one
//!     instance ([`SINGLE_INSTANCE_PHRASES`]);
//!   * the unit's file or the workload's file lies under a CI directory
//!     ([`CI_DIRS`]) or names a local development tool
//!     ([`DEV_TOOL_PATH_PARTS`]);
//!   * the autoscaler's workload is teaching, tooling or test material
//!     ([`super::workload_abstain`] drops the workload units themselves).

use super::workload_abstain::{documents, head_comments, Workloads};
use crate::non_production as np;
use crate::{ConfigPredicate, Retrieved};
use serde_yaml::{Mapping, Value};
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::Path;

/// Whether traffic is routed to the workload or a PodDisruptionBudget
/// protects it: `true` or `false`.
pub(super) const ROUTED_OR_PROTECTED_KEY: &str = "workload.routed_or_protected";

/// The replica-count facts of a workload or an autoscaler.
pub const REPLICA_KEYS: &[&str] = &["workload.replicas", "hpa.min-replicas"];

/// Service types that take traffic from outside the cluster.
pub const EXPOSED_SERVICE_TYPES: &[&str] = &["LoadBalancer", "NodePort"];

/// Kinds that route traffic to a Service by name: Ingress, the Gateway API
/// routes, Istio, Traefik and OpenShift routes.
pub const ROUTE_KINDS: &[&str] = &[
    "Ingress",
    "HTTPRoute",
    "GRPCRoute",
    "TCPRoute",
    "TLSRoute",
    "VirtualService",
    "IngressRoute",
    "IngressRouteTCP",
    "Route",
];

/// Directories that hold a CI system's own configuration.
pub const CI_DIRS: &[&str] = &[".circleci", ".github", ".gitlab"];

/// Path parts, between `/`, `_`, `.` and `-`, that name a local
/// development, local cluster or debugging tool.
pub const DEV_TOOL_PATH_PARTS: &[&str] = &[
    "tilt",
    "skaffold",
    "k3d",
    "kind",
    "debug",
    "connectivity-check",
];

/// Statements that a workload runs as one instance by design, matched in
/// lower case as a head directly followed by one of its tails.
pub const SINGLE_INSTANCE_PHRASES: &[(&[&str], &[&str])] = &[
    (
        &["only one ", "exactly one "],
        &["instance", "replica", "pod"],
    ),
    (&["one replica", "singleton", "do not scale"], &[""]),
    (
        &["single-", "single "],
        &["instance", "replica", "node", "writer", "active", "pod"],
    ),
    (
        &[
            "leader-election ",
            "leader election ",
            "leader-election is ",
            "leader election is ",
        ],
        &["not", "disabled", "off"],
    ),
    (&["double-", "double "], &["sign"]),
    (
        &["must not ", "must not be ", "cannot ", "cannot be "],
        &["scale"],
    ),
];

/// A YAML file larger than this is not read.
const MAX_FILE_BYTES: u64 = 1536 << 10;

/// The workload kinds a replica fact is about, by unit prefix.
const WORKLOAD_KINDS: &[(&str, &str)] =
    &[("deployment", "Deployment"), ("statefulset", "StatefulSet")];

/// One Deployment or StatefulSet of the repository.
struct Workload {
    file: String,
    kind: String,
    name: String,
    namespace: Option<String>,
    pod_labels: Vec<(String, String)>,
    /// The label and annotation values of its metadata, lower-cased.
    meta_values: Vec<String>,
    /// The comments of its document and of its file's head, lower-cased.
    comments: Vec<String>,
}

/// One HorizontalPodAutoscaler of the repository.
struct Autoscaler {
    file: String,
    name: String,
    target_kind: Option<String>,
    target_name: String,
}

/// One Service of the repository.
struct Service {
    name: String,
    namespace: Option<String>,
    selector: Vec<(String, String)>,
    exposed: bool,
}

/// One route object or PodDisruptionBudget: its namespace and what it
/// names (Service names, or the labels it selects).
struct Ref<T> {
    namespace: Option<String>,
    target: T,
}

#[derive(Default)]
struct Index {
    workloads: Vec<Workload>,
    autoscalers: Vec<Autoscaler>,
    services: Vec<Service>,
    routes: Vec<Ref<Vec<String>>>,
    pdbs: Vec<Ref<Vec<(String, String)>>>,
}

/// The objects this module reads beyond one packet, indexed once per scan
/// on the first replica fact that asks.
pub(crate) struct Redundancy<'a> {
    root: Option<&'a Path>,
    index: OnceCell<Index>,
}

impl<'a> Redundancy<'a> {
    pub(crate) fn new(root: Option<&'a Path>) -> Self {
        Self {
            root,
            index: OnceCell::new(),
        }
    }

    /// Without a root only the file in hand is read.
    fn index(&self, rel_path: &str, contents: &str) -> &Index {
        self.index.get_or_init(|| {
            let mut index = Index::default();
            let Some(root) = self.root else {
                index.add(rel_path, contents);
                return index;
            };
            let mut files: Vec<(String, std::path::PathBuf)> = crate::walk(root)
                .flatten()
                .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
                .map(|e| {
                    let path = e.into_path();
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    (rel, path)
                })
                .filter(|(rel, _)| rel.ends_with(".yaml") || rel.ends_with(".yml"))
                .collect();
            // The shared-directory tie must not depend on directory order.
            files.sort();
            for (rel, path) in files {
                let small = std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_FILE_BYTES);
                if let Some(text) = small.then(|| std::fs::read_to_string(&path).ok()).flatten() {
                    index.add(&rel, &text);
                }
            }
            index
        })
    }

    /// Carry the replica facts undecided where the module says so, and add
    /// the [`ROUTED_OR_PROTECTED_KEY`] predicate of each unit that has one.
    pub(super) fn apply(
        &self,
        workloads: &Workloads,
        rel_path: &str,
        contents: &str,
        got: &mut Retrieved,
    ) {
        let mut seen = BTreeSet::new();
        for p in &mut got.packets {
            if !REPLICA_KEYS.contains(&p.key.as_str()) {
                continue;
            }
            let index = self.index(rel_path, contents);
            let workload = index.workload_of(&p.file_path, &p.unit);
            // The workload units are dropped by the shared abstain; an
            // autoscaler unit asks it about its workload here.
            let why = undecided_why(&p.file_path, workload).or_else(|| {
                let w = workload.filter(|_| p.unit.starts_with("hpa:"))?;
                let lower = WORKLOAD_KINDS.iter().find(|(_, k)| *k == w.kind)?.0;
                workloads.abstains(rel_path, contents, &w.file, lower, &w.name)
            });
            if let Some(why) = why {
                np::undecide(p, &why);
            }
            let at = (p.file_path.clone(), p.unit.clone());
            if self.root.is_none() || !seen.insert(at.clone()) {
                continue;
            }
            if let Some(w) = workload {
                got.predicates.push(ConfigPredicate {
                    file_path: at.0,
                    unit: at.1,
                    key: crate::key_ledger::declared("kubernetes", ROUTED_OR_PROTECTED_KEY),
                    values: vec![index.routed_or_protected(w).to_string()],
                });
            }
        }
    }
}

/// Why the replica fact of a unit at `file` whose workload is `w` is not
/// decided here, or `None`.
fn undecided_why(file: &str, w: Option<&Workload>) -> Option<String> {
    let paths = std::iter::once(file).chain(w.map(|w| w.file.as_str()));
    for path in paths {
        if let Some(part) = ci_dev_path(path) {
            return Some(format!("a CI or local development tool path: {part}"));
        }
    }
    let w = w?;
    let phrase = w
        .comments
        .iter()
        .chain(&w.meta_values)
        .find_map(|text| single_instance(text))?;
    Some(format!(
        "the workload states it runs as one instance: {phrase}"
    ))
}

impl Index {
    /// Index the objects this module reads in the YAML file `rel`.
    fn add(&mut self, rel: &str, text: &str) {
        let head = head_comments(text);
        for chunk in documents(text) {
            let Ok(value) = serde_yaml::from_str::<Value>(chunk) else {
                continue;
            };
            let items = match value.get("kind").and_then(Value::as_str) {
                Some("List") => value
                    .get("items")
                    .and_then(Value::as_sequence)
                    .cloned()
                    .unwrap_or_default(),
                _ => vec![value],
            };
            for item in &items {
                self.add_object(rel, item, || {
                    let mut comments = head.clone();
                    comments.extend(comments_of(chunk));
                    comments
                });
            }
        }
    }

    fn add_object(&mut self, rel: &str, v: &Value, comments: impl FnOnce() -> Vec<String>) {
        let Some(kind) = v.get("kind").and_then(Value::as_str) else {
            return;
        };
        let meta = v.get("metadata");
        let name = meta.and_then(|m| m.get("name")).and_then(Value::as_str);
        let namespace = meta
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let spec = v.get("spec");
        match kind {
            "Deployment" | "StatefulSet" => {
                let Some(name) = name else { return };
                let pod_labels = spec
                    .and_then(|s| s.get("template"))
                    .and_then(|t| t.get("metadata"))
                    .and_then(|m| m.get("labels"))
                    .and_then(Value::as_mapping)
                    .map(pairs)
                    .unwrap_or_default();
                let meta_values = ["labels", "annotations"]
                    .into_iter()
                    .filter_map(|k| meta?.get(k)?.as_mapping())
                    .flat_map(pairs)
                    .map(|(_, v)| v.to_lowercase())
                    .collect();
                self.workloads.push(Workload {
                    file: rel.to_string(),
                    kind: kind.to_string(),
                    name: name.to_string(),
                    namespace,
                    pod_labels,
                    meta_values,
                    comments: comments(),
                });
            }
            "HorizontalPodAutoscaler" => {
                let target = spec.and_then(|s| s.get("scaleTargetRef"));
                let field = |f: &str| target?.get(f)?.as_str().map(str::to_string);
                if let (Some(name), Some(target_name)) = (name, field("name")) {
                    self.autoscalers.push(Autoscaler {
                        file: rel.to_string(),
                        name: name.to_string(),
                        target_kind: field("kind"),
                        target_name,
                    });
                }
            }
            "Service" => {
                let Some(name) = name else { return };
                let selector = spec
                    .and_then(|s| s.get("selector"))
                    .and_then(Value::as_mapping)
                    .map(pairs)
                    .unwrap_or_default();
                let stype = spec.and_then(|s| s.get("type")).and_then(Value::as_str);
                self.services.push(Service {
                    name: name.to_string(),
                    namespace,
                    selector,
                    exposed: stype.is_some_and(|t| EXPOSED_SERVICE_TYPES.contains(&t)),
                });
            }
            "PodDisruptionBudget" => {
                let target = spec
                    .and_then(|s| s.get("selector"))
                    .and_then(|s| s.get("matchLabels"))
                    .and_then(Value::as_mapping)
                    .map(pairs)
                    .unwrap_or_default();
                self.pdbs.push(Ref { namespace, target });
            }
            _ if ROUTE_KINDS.contains(&kind) => {
                let mut target = Vec::new();
                if let Some(spec) = spec {
                    route_services(kind, spec, &mut target);
                }
                self.routes.push(Ref { namespace, target });
            }
            _ => {}
        }
    }

    /// The workload of the replica fact of `unit` at `file`.
    fn workload_of(&self, file: &str, unit: &str) -> Option<&Workload> {
        let (prefix, name) = unit.split_once(':')?;
        if prefix == "hpa" {
            let hpa = closest(&self.autoscalers, file, |a| a.name == name, |a| &a.file)?;
            return closest(
                &self.workloads,
                file,
                |w| {
                    w.name == hpa.target_name
                        && hpa.target_kind.as_ref().is_none_or(|k| *k == w.kind)
                },
                |w| &w.file,
            );
        }
        let kind = WORKLOAD_KINDS.iter().find(|(p, _)| *p == prefix)?.1;
        closest(
            &self.workloads,
            file,
            |w| w.kind == kind && w.name == name,
            |w| &w.file,
        )
    }

    /// Whether a Service of an exposed type or a route object sends
    /// traffic to `w`, or a PodDisruptionBudget selects its pods.
    fn routed_or_protected(&self, w: &Workload) -> bool {
        let agrees = |ns: &Option<String>| match (ns, &w.namespace) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        let selects = |selector: &[(String, String)]| {
            !selector.is_empty() && selector.iter().all(|pair| w.pod_labels.contains(pair))
        };
        let services: Vec<&Service> = self
            .services
            .iter()
            .filter(|s| agrees(&s.namespace) && selects(&s.selector))
            .collect();
        let exposed = services.iter().any(|s| s.exposed);
        let routed = || {
            self.routes.iter().any(|r| {
                agrees(&r.namespace) && services.iter().any(|s| r.target.contains(&s.name))
            })
        };
        let protected = || {
            self.pdbs
                .iter()
                .any(|p| agrees(&p.namespace) && selects(&p.target))
        };
        exposed || routed() || protected()
    }
}

/// Of the `items` that `matches`, the one in `file`, else the one whose
/// file shares the most leading directories with it (the first of a tie).
fn closest<'i, T>(
    items: &'i [T],
    file: &str,
    matches: impl Fn(&T) -> bool,
    file_of: impl Fn(&T) -> &String,
) -> Option<&'i T> {
    let dirs = |f: &str| -> Vec<String> {
        f.rsplit_once('/').map_or(Vec::new(), |(d, _)| {
            d.split('/').map(str::to_string).collect()
        })
    };
    let mine = dirs(file);
    let shared = |t: &T| {
        dirs(file_of(t))
            .iter()
            .zip(&mine)
            .take_while(|(a, b)| a == b)
            .count()
    };
    let candidates = || items.iter().filter(|t| matches(t));
    candidates().find(|t| file_of(t) == file).or_else(|| {
        candidates().fold(None::<&T>, |best, t| match best {
            Some(b) if shared(b) >= shared(t) => Some(b),
            _ => Some(t),
        })
    })
}

/// The scalar entries of a label-style mapping, as strings.
fn pairs(m: &Mapping) -> Vec<(String, String)> {
    m.iter()
        .filter_map(|(k, v)| Some((k.as_str()?.to_string(), scalar(v)?)))
        .collect()
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Collect the Service names a route object's `spec` sends traffic to.
fn route_services(kind: &str, v: &Value, out: &mut Vec<String>) {
    let name_of = |v: &Value| v.get("name").and_then(Value::as_str).map(str::to_string);
    match v {
        Value::Mapping(m) => {
            for (k, val) in m {
                match k.as_str() {
                    Some("serviceName") => out.extend(val.as_str().map(str::to_string)),
                    Some("service" | "backendRef") => out.extend(name_of(val)),
                    Some("backendRefs" | "services") => {
                        let items = val.as_sequence().map(Vec::as_slice).unwrap_or_default();
                        out.extend(items.iter().filter_map(name_of));
                    }
                    Some("destination") => {
                        let host = val.get("host").and_then(Value::as_str);
                        out.extend(host.and_then(|h| h.split('.').next()).map(str::to_string));
                    }
                    Some("to") if kind == "Route" => out.extend(name_of(val)),
                    _ => {}
                }
                route_services(kind, val, out);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                route_services(kind, item, out);
            }
        }
        _ => {}
    }
}

/// The text after a `#` on each line of a document, lower-cased.
fn comments_of(chunk: &str) -> Vec<String> {
    chunk
        .lines()
        .filter_map(|line| line.split_once('#'))
        .map(|(_, comment)| comment.to_lowercase())
        .collect()
}

/// The [`SINGLE_INSTANCE_PHRASES`] phrase a lower-cased text holds.
fn single_instance(text: &str) -> Option<String> {
    SINGLE_INSTANCE_PHRASES.iter().find_map(|(heads, tails)| {
        heads.iter().find_map(|h| {
            tails
                .iter()
                .map(|t| format!("{h}{t}"))
                .find(|phrase| text.contains(phrase.as_str()))
        })
    })
}

/// The CI directory or [`DEV_TOOL_PATH_PARTS`] part of `rel_path`, if any.
fn ci_dev_path(rel_path: &str) -> Option<String> {
    let lower = rel_path.to_ascii_lowercase();
    if let Some(dir) = lower.split('/').find(|s| CI_DIRS.contains(s)) {
        return Some(dir.to_string());
    }
    let sep = |c: Option<char>| c.is_none_or(|c| matches!(c, '/' | '_' | '.' | '-'));
    DEV_TOOL_PATH_PARTS
        .iter()
        .find(|part| {
            lower.match_indices(*part).any(|(at, _)| {
                sep(lower[..at].chars().next_back()) && sep(lower[at + part.len()..].chars().next())
            })
        })
        .map(|part| part.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::Kubernetes;
    use super::*;
    use crate::{ConfigPacket, ConfigRetriever};

    const DEPLOY: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 1\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/acme/web:v1\n          ports:\n            - containerPort: 8080\n";

    const SERVICE: &str = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  selector:\n    app: web\n  ports:\n    - port: 80\n";

    const INGRESS: &str = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  rules:\n    - http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 80\n";

    const PDB: &str = "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: web\nspec:\n  minAvailable: 1\n  selector:\n    matchLabels:\n      app: web\n";

    const HPA: &str = "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: web\nspec:\n  scaleTargetRef:\n    apiVersion: apps/v1\n    kind: Deployment\n    name: web\n  minReplicas: 1\n  maxReplicas: 3\n";

    /// Write `files` under a repository and retrieve them as the walk
    /// would.
    fn scan(files: &[(&str, &str)]) -> Retrieved {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("platform");
        let mut claimed = Vec::new();
        for (rel, contents) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
            if Kubernetes.matches(rel) || Kubernetes.matches_head(rel, contents) {
                claimed.push((rel.to_string(), contents.to_string()));
            }
        }
        claimed.sort();
        Kubernetes.retrieve_all(&root, &claimed, "snap")
    }

    fn packet<'g>(got: &'g Retrieved, unit: &str, key: &str) -> Option<&'g ConfigPacket> {
        got.packets.iter().find(|p| p.unit == unit && p.key == key)
    }

    fn undecided(p: Option<&ConfigPacket>) -> bool {
        p.and_then(|p| p.resolved_value.as_deref())
            .is_some_and(|v| v.starts_with(crate::UNDECIDED_PREFIX))
    }

    fn predicate(got: &Retrieved, unit: &str) -> Option<Vec<String>> {
        got.predicates
            .iter()
            .find(|f| f.key == ROUTED_OR_PROTECTED_KEY && f.unit == unit)
            .map(|f| f.values.clone())
    }

    fn yes() -> Option<Vec<String>> {
        Some(vec!["true".to_string()])
    }

    fn no() -> Option<Vec<String>> {
        Some(vec!["false".to_string()])
    }

    #[test]
    fn a_workload_behind_a_service_and_an_ingress_is_routed() {
        let got = scan(&[
            ("k8s/web.yaml", DEPLOY),
            ("k8s/service.yaml", SERVICE),
            ("k8s/ingress.yaml", INGRESS),
        ]);
        let replicas = packet(&got, "deployment:web", "workload.replicas");
        assert_eq!(
            replicas.and_then(|p| p.resolved_value.as_deref()),
            Some("1")
        );
        assert_eq!(predicate(&got, "deployment:web"), yes());
    }

    #[test]
    fn a_workload_with_no_route_and_no_budget_is_not() {
        let got = scan(&[("k8s/web.yaml", DEPLOY)]);
        assert_eq!(predicate(&got, "deployment:web"), no());
        // A cluster-internal Service with no route object routes nothing in.
        let got = scan(&[("k8s/web.yaml", DEPLOY), ("k8s/service.yaml", SERVICE)]);
        assert_eq!(predicate(&got, "deployment:web"), no());
        // A route to a Service that selects other pods.
        let other = SERVICE.replace("app: web", "app: api");
        let got = scan(&[
            ("k8s/web.yaml", DEPLOY),
            ("k8s/service.yaml", &other),
            ("k8s/ingress.yaml", INGRESS),
        ]);
        assert_eq!(predicate(&got, "deployment:web"), no());
        // Namespaces that disagree.
        let elsewhere = INGRESS.replace("  name: web\nspec", "  name: web\n  namespace: b\nspec");
        let deploy = DEPLOY.replace("  name: web\nspec", "  name: web\n  namespace: a\nspec");
        let got = scan(&[
            ("k8s/web.yaml", &deploy),
            ("k8s/service.yaml", SERVICE),
            ("k8s/ingress.yaml", &elsewhere),
        ]);
        assert_eq!(predicate(&got, "deployment:web"), no());
    }

    #[test]
    fn an_exposed_service_type_or_a_budget_counts() {
        let lb = SERVICE.replace("spec:\n", "spec:\n  type: LoadBalancer\n");
        let got = scan(&[("k8s/web.yaml", DEPLOY), ("k8s/service.yaml", &lb)]);
        assert_eq!(predicate(&got, "deployment:web"), yes());
        let got = scan(&[("k8s/web.yaml", DEPLOY), ("other/pdb.yaml", PDB)]);
        assert_eq!(predicate(&got, "deployment:web"), yes());
    }

    #[test]
    fn route_objects_name_their_services_in_each_form() {
        for route in [
            "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: r\nspec:\n  rules:\n    - backendRefs:\n        - name: web\n          port: 80\n",
            "apiVersion: networking.istio.io/v1\nkind: VirtualService\nmetadata:\n  name: r\nspec:\n  http:\n    - route:\n        - destination:\n            host: web.prod.svc\n",
            "apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nmetadata:\n  name: r\nspec:\n  routes:\n    - match: Host(`a`)\n      services:\n        - name: web\n",
            "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata:\n  name: r\nspec:\n  to:\n    kind: Service\n    name: web\n",
            "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata:\n  name: r\nspec:\n  backend:\n    serviceName: web\n    servicePort: 80\n",
        ] {
            let got = scan(&[
                ("k8s/web.yaml", DEPLOY),
                ("k8s/service.yaml", SERVICE),
                ("k8s/route.yaml", route),
            ]);
            assert_eq!(predicate(&got, "deployment:web"), yes(), "{route}");
        }
    }

    #[test]
    fn a_single_instance_statement_leaves_the_replica_fact_undecided() {
        let files = |deploy: &str| {
            scan(&[
                ("k8s/web.yaml", deploy),
                ("k8s/service.yaml", SERVICE),
                ("k8s/ingress.yaml", INGRESS),
            ])
        };
        for deploy in [
            format!("# Runs as a singleton.\n{DEPLOY}"),
            DEPLOY.replace("replicas: 1", "replicas: 1 # Do NOT scale: one writer"),
            DEPLOY.replace(
                "  name: web\n",
                "  name: web\n  annotations:\n    note: Single-instance scheduler\n",
            ),
        ] {
            let got = files(&deploy);
            assert!(
                undecided(packet(&got, "deployment:web", "workload.replicas")),
                "{deploy}"
            );
        }
        let got = files(&format!("# The web tier.\n{DEPLOY}"));
        assert!(!undecided(packet(
            &got,
            "deployment:web",
            "workload.replicas"
        )));
    }

    #[test]
    fn a_ci_or_dev_tool_path_leaves_the_replica_fact_undecided() {
        assert_eq!(
            ci_dev_path(".circleci/k8s/web.yaml").as_deref(),
            Some(".circleci")
        );
        assert_eq!(ci_dev_path("deploy/tilt/web.yaml").as_deref(), Some("tilt"));
        assert_eq!(ci_dev_path("k8s/kind-config.yaml").as_deref(), Some("kind"));
        assert_eq!(
            ci_dev_path("k8s/connectivity-check/web.yaml").as_deref(),
            Some("connectivity-check")
        );
        assert_eq!(ci_dev_path("k8s/kindergarten/web.yaml"), None);
        assert_eq!(ci_dev_path("deploy/github/web.yaml"), None);

        for dir in [".circleci/k8s", "deploy/skaffold"] {
            let got = scan(&[
                (&format!("{dir}/web.yaml"), DEPLOY),
                (&format!("{dir}/service.yaml"), SERVICE),
                (&format!("{dir}/ingress.yaml"), INGRESS),
            ]);
            let p = packet(&got, "deployment:web", "workload.replicas");
            assert!(undecided(p), "{dir}: {p:?}");
        }
    }

    #[test]
    fn an_autoscaler_answers_for_its_target_workload() {
        let deploy = DEPLOY.replace("  replicas: 1\n", "");
        let got = scan(&[
            ("k8s/web.yaml", &deploy),
            ("k8s/hpa.yaml", HPA),
            ("k8s/pdb.yaml", PDB),
        ]);
        assert!(packet(&got, "hpa:web", "hpa.min-replicas").is_some());
        assert_eq!(predicate(&got, "hpa:web"), yes());
        // The autoscaler of a workload that is teaching material.
        let got = scan(&[("lesson/web.yaml", &deploy), ("k8s/hpa.yaml", HPA)]);
        assert!(undecided(packet(&got, "hpa:web", "hpa.min-replicas")));
        // An autoscaler whose workload is not in the repository.
        let got = scan(&[("k8s/hpa.yaml", HPA)]);
        assert_eq!(predicate(&got, "hpa:web"), None);
    }

    #[test]
    fn list_items_and_the_closest_workload_are_read() {
        let list = format!(
            "apiVersion: v1\nkind: List\nitems:\n{}",
            PDB.lines()
                .enumerate()
                .map(|(i, l)| if i == 0 {
                    format!("  - {l}\n")
                } else {
                    format!("    {l}\n")
                })
                .collect::<String>()
        );
        let got = scan(&[("k8s/web.yaml", DEPLOY), ("k8s/list.yaml", &list)]);
        assert_eq!(predicate(&got, "deployment:web"), yes());
        // Rootless, the rest of the repository is out of reach: no claim.
        let got = Kubernetes.retrieve("k8s/web.yaml", DEPLOY, "snap");
        assert_eq!(predicate(&got, "deployment:web"), None);
    }
}
