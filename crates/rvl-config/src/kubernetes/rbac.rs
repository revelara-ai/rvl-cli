//! Least-privilege facts: who a Kubernetes RBAC object grants what to, and
//! the guards the Terraform least-privilege facts need beyond one resource.
//!
//! Kubernetes ([`retrieve`], over every bare manifest of the scan):
//!
//!   * a ClusterRoleBinding or RoleBinding (unit `<Kind>:<name>`) carries
//!     `rbac.binding.subject-kinds`, the sorted set of its subjects' kinds
//!     joined by `,` (`none` without subjects), beside the guard predicate
//!     `rbac.binding.role-ref` (`<kind>/<name>` of its `roleRef`);
//!   * a ClusterRole or Role (unit `<Kind>:<name>`) carries
//!     `rbac.role.wildcard`: `all` when one rule holds `*` in its verbs,
//!     resources and API groups, `group` when one rule holds `*` in its
//!     verbs and resources over named API groups, else `none`; beside the
//!     guard predicate `rbac.role.bound-to-service-account` (`true` when a
//!     binding of the repository refers to a role of that kind and name and
//!     names a ServiceAccount among its subjects).
//!
//! A manifest that is not deployed to production emits nothing, as for the
//! rest of the family; neither does one in a retired, library or asset
//! directory, one in a vendored tree ([`VENDORED_SEGMENTS`]), nor a file
//! holding template syntax. Its bindings do not count toward the join. A
//! fact is carried [`crate::UNDECIDED_PREFIX`] and the reason when the
//! object is a patch fragment or its name a placeholder; a binding when its
//! manifest deletes it, or when it binds `cluster-admin` to a dashboard
//! login account alone ([`DASHBOARD_LOGIN_ACCOUNTS`]); a role when it is the
//! built-in `cluster-admin`, when its rules are aggregated from other roles,
//! or when it lies in a manifest a tool generated from an upstream release
//! ([`GENERATED_MANIFESTS`], [`INSTALL_MANIFESTS`]).
//!
//! Terraform ([`terraform_guards`], over the Terraform retriever's packets
//! and the files it claimed):
//!
//!   * `resource.google_iam.member-kind`, a guard predicate beside each
//!     `resource.google_iam.role-class`: `service-account` when every member
//!     is a service account, `human` when one is a user, group or domain,
//!     else `other`. A member that needs evaluation states nothing.
//!   * `resource.aws_iam.policy-use`, a guard predicate beside each
//!     `resource.aws_iam.statement-wildcard`: `workload` for a managed or
//!     role policy, or a policy document one of those (or a role's inline
//!     policy) in the same module refers to; `human` for a user or group
//!     policy; `organization` for a document only an Organizations policy
//!     refers to; `other` when only anything else does; `unreferenced`.
//!   * `resource.google_container_node_pool.workload-identity`, a guard
//!     predicate beside each node identity fact: `configured` when a file of
//!     the module sets up Workload Identity ([`WORKLOAD_IDENTITY_MARKERS`]),
//!     else `absent`. A node pool whose cluster is not declared in its own
//!     module carries its node identity undecided instead: the cluster's
//!     settings, which decide what the nodes' account is used for, are out
//!     of reach.
//!   * every least-privilege fact of a retired, library or asset directory,
//!     or of a vendored tree, is undecided.
//!
//! The Terraform part reads the claimed text with a small scanner of HCL
//! blocks and attributes ([`hcl`]): the references these guards follow
//! (`google_service_account.x.email`, `data.aws_iam_policy_document.x.json`)
//! are expressions the Terraform retriever's literal subset does not keep.

use crate::non_production as np;
use crate::{ConfigPacket, ConfigPredicate, ProvenanceStep, Resolution, Retrieved};
use serde_yaml::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Path segments of a tree another project wrote or a tool fetched: a
/// vendored or upstream copy, a package or module cache. Matched as whole
/// segments, case-insensitively.
pub const VENDORED_SEGMENTS: &[&str] = &[
    "vendor",
    "vendors",
    "third_party",
    "third-party",
    "thirdparty",
    "node_modules",
    "upstream",
    ".terraform",
];

/// File names a tool writes from an upstream release: `flux install
/// --export` writes the Flux components here. Their roles are the
/// project's own, not the repository's choice.
pub const GENERATED_MANIFESTS: &[&str] = &["gotk-components.yaml", "gotk-components.yml"];

/// File names a project publishes its whole install as. Generated when the
/// file opens with the project's own CustomResourceDefinitions.
pub const INSTALL_MANIFESTS: &[&str] = &["install.yaml", "install.yml"];

/// ServiceAccount names the Kubernetes Dashboard guides create for a person
/// to sign in with: a binding to them is a human login, not a workload's
/// grant.
pub const DASHBOARD_LOGIN_ACCOUNTS: &[&str] =
    &["admin-user", "dashboard-admin", "kubernetes-dashboard"];

/// The annotation with which a release payload removes an object it
/// shipped before: the manifest deletes the binding and grants nothing.
const DELETE_ANNOTATION: &str = "release.openshift.io/delete";

/// The built-in superuser ClusterRole.
const CLUSTER_ADMIN: &str = "cluster-admin";

const FORMAT: &str = "kubernetes";
const SUBJECT_KINDS_KEY: &str = "rbac.binding.subject-kinds";
const ROLE_REF_KEY: &str = "rbac.binding.role-ref";
const WILDCARD_KEY: &str = "rbac.role.wildcard";
const BOUND_KEY: &str = "rbac.role.bound-to-service-account";

/// Whether no RBAC fact is read from the file at `rel_path`: it is not
/// deployed to production, lies in a retired, library, asset or vendored
/// tree, or holds template syntax another tool renders.
fn excluded(root: Option<&Path>, rel_path: &str, contents: &str) -> bool {
    np::reason(root.and_then(np::root_token), rel_path).is_some()
        || np::static_credential_dir_token(rel_path).is_some()
        || vendored_segment(rel_path).is_some()
        || contents.contains("{{")
}

/// The [`VENDORED_SEGMENTS`] entry among `rel_path`'s directories, if any.
fn vendored_segment(rel_path: &str) -> Option<&'static str> {
    let dir = rel_path.rsplit_once('/').map_or("", |(d, _)| d);
    dir.split('/').find_map(|seg| {
        VENDORED_SEGMENTS
            .iter()
            .copied()
            .find(|v| v.eq_ignore_ascii_case(seg))
    })
}

fn base_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

/// Why the roles of a file are an upstream project's, if they are.
fn generated(rel_path: &str, docs: &[Value]) -> Option<String> {
    let name = base_name(rel_path);
    if GENERATED_MANIFESTS.contains(&name) {
        return Some(format!("generated upstream manifest: {name}"));
    }
    let opens_with_crd = docs
        .first()
        .and_then(|d| d.get("kind"))
        .and_then(Value::as_str)
        == Some("CustomResourceDefinition");
    (INSTALL_MANIFESTS.contains(&name) && opens_with_crd)
        .then(|| format!("upstream install manifest: {name}"))
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
}

fn strings(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_sequence)
        .map(|s| s.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Whether `doc` is an RBAC API object of one of `kinds`.
fn rbac_object(doc: &Value, kinds: &[&str]) -> bool {
    str_at(doc, &["apiVersion"]).is_some_and(|v| v.starts_with("rbac.authorization.k8s.io/"))
        && str_at(doc, &["kind"]).is_some_and(|k| kinds.contains(&k))
}

/// One binding: its role reference and its subjects (kind, name).
struct Binding<'a> {
    role_kind: &'a str,
    role_name: &'a str,
    subjects: Vec<(&'a str, &'a str)>,
}

fn binding(doc: &Value) -> Option<Binding<'_>> {
    if !rbac_object(doc, &["ClusterRoleBinding", "RoleBinding"]) {
        return None;
    }
    let subjects = doc
        .get("subjects")
        .and_then(Value::as_sequence)
        .map(|s| {
            s.iter()
                .filter_map(|s| Some((str_at(s, &["kind"])?, str_at(s, &["name"]).unwrap_or(""))))
                .collect()
        })
        .unwrap_or_default();
    Some(Binding {
        role_kind: str_at(doc, &["roleRef", "kind"])?,
        role_name: str_at(doc, &["roleRef", "name"])?,
        subjects,
    })
}

/// Whether the manifest deletes the object rather than applying it.
fn deleted(doc: &Value) -> bool {
    doc.get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(DELETE_ANNOTATION))
        .is_some_and(|v| v.as_str() == Some("true") || v.as_bool() == Some(true))
}

/// The widest wildcard of a role's rules.
fn wildcard(doc: &Value) -> &'static str {
    let rules = doc
        .get("rules")
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut widest = "none";
    for rule in rules {
        let star = |field: &str| strings(rule.get(field)).contains(&"*");
        if !(star("verbs") && star("resources")) {
            continue;
        }
        let groups = strings(rule.get("apiGroups"));
        if groups.contains(&"*") {
            return "all";
        }
        if !groups.is_empty() {
            widest = "group";
        }
    }
    widest
}

/// The roles the repository binds to a ServiceAccount: (kind, name) to the
/// first binding that does, as `file` and unit.
type BoundRoles = BTreeMap<(String, String), (String, String)>;

/// Emit the RBAC facts of every manifest in `files` into `out`.
pub(super) fn retrieve(
    root: Option<&Path>,
    files: &[(String, String)],
    snapshot_id: &str,
    out: &mut Retrieved,
) {
    let mut read: Vec<(&str, Vec<Value>)> = Vec::new();
    for (rel, contents) in files {
        let yaml = rel.ends_with(".yaml") || rel.ends_with(".yml");
        if !yaml || excluded(root, rel, contents) {
            continue;
        }
        // A parse failure is counted by the manifest pass of the same file.
        let (docs, _) = super::manifest::parse_docs(contents);
        read.push((rel, docs));
    }

    let mut bound = BoundRoles::new();
    for (rel, docs) in &read {
        for doc in docs {
            let Some(b) = binding(doc) else { continue };
            if deleted(doc) || !b.subjects.iter().any(|(k, _)| *k == "ServiceAccount") {
                continue;
            }
            let unit = unit_of(doc).unwrap_or_default();
            bound
                .entry((b.role_kind.to_string(), b.role_name.to_string()))
                .or_insert_with(|| (rel.to_string(), unit));
        }
    }

    for (rel, docs) in &read {
        let fragment = np::patch_fragment(root, rel);
        let generated = generated(rel, docs);
        for doc in docs {
            let Some(unit) = unit_of(doc) else { continue };
            let emit = Emit {
                rel,
                unit: &unit,
                snapshot_id,
            };
            let name = str_at(doc, &["metadata", "name"]).unwrap_or("");
            let shared = if fragment {
                Some(np::FRAGMENT_REASON.to_string())
            } else if np::placeholder_name(name) {
                Some(np::PLACEHOLDER_REASON.to_string())
            } else {
                None
            };
            if let Some(b) = binding(doc) {
                emit_binding(&emit, doc, &b, shared, out);
            } else if rbac_object(doc, &["ClusterRole", "Role"]) {
                let why = shared.or_else(|| role_undecided(doc, name, generated.as_deref()));
                emit_role(&emit, doc, &bound, why, out);
            }
        }
    }
}

/// `<Kind>:<name>` of a named RBAC object.
fn unit_of(doc: &Value) -> Option<String> {
    Some(format!(
        "{}:{}",
        str_at(doc, &["kind"])?,
        str_at(doc, &["metadata", "name"])?
    ))
}

/// Where one object's facts anchor.
struct Emit<'a> {
    rel: &'a str,
    unit: &'a str,
    snapshot_id: &'a str,
}

impl Emit<'_> {
    fn packet(&self, key: &str, value: String, path: &str, why: Option<&str>) -> ConfigPacket {
        let mut p = ConfigPacket {
            snapshot_id: self.snapshot_id.to_string(),
            format: FORMAT.to_string(),
            file_path: self.rel.to_string(),
            line: 0,
            unit: self.unit.to_string(),
            key: crate::key_ledger::declared(FORMAT, key),
            resolved_value: Some(value),
            resolution: Resolution::AsAuthored,
            provenance: vec![ProvenanceStep::new(self.rel, path, "explicit")],
        };
        if let Some(why) = why {
            np::undecide(&mut p, why);
        }
        p
    }

    fn predicate(&self, key: &str, value: String) -> ConfigPredicate {
        ConfigPredicate {
            file_path: self.rel.to_string(),
            unit: self.unit.to_string(),
            key: crate::key_ledger::declared(FORMAT, key),
            values: vec![value],
        }
    }
}

fn emit_binding(
    emit: &Emit,
    doc: &Value,
    b: &Binding,
    shared: Option<String>,
    out: &mut Retrieved,
) {
    let kinds: BTreeSet<&str> = b.subjects.iter().map(|(k, _)| *k).collect();
    let kinds = if kinds.is_empty() {
        "none".to_string()
    } else {
        kinds.into_iter().collect::<Vec<_>>().join(",")
    };
    let dashboard_login = b.role_name == CLUSTER_ADMIN
        && matches!(
            b.subjects[..],
            [("ServiceAccount", name)] if DASHBOARD_LOGIN_ACCOUNTS.contains(&name)
        );
    let why = shared.or_else(|| {
        if deleted(doc) {
            Some(format!("{DELETE_ANNOTATION} deletes the binding"))
        } else if dashboard_login {
            Some("a dashboard login account".to_string())
        } else {
            None
        }
    });
    out.packets
        .push(emit.packet(SUBJECT_KINDS_KEY, kinds, "subjects[].kind", why.as_deref()));
    out.predicates
        .push(emit.predicate(ROLE_REF_KEY, format!("{}/{}", b.role_kind, b.role_name)));
}

/// Why a role's wildcard is no fact about what the repository grants.
fn role_undecided(doc: &Value, name: &str, generated: Option<&str>) -> Option<String> {
    if name == CLUSTER_ADMIN {
        return Some("the built-in superuser role, judged at its bindings".to_string());
    }
    if doc.get("aggregationRule").is_some() {
        return Some("rules aggregated from other roles".to_string());
    }
    generated.map(str::to_string)
}

fn emit_role(
    emit: &Emit,
    doc: &Value,
    bound: &BoundRoles,
    why: Option<String>,
    out: &mut Retrieved,
) {
    let mut p = emit.packet(
        WILDCARD_KEY,
        wildcard(doc).to_string(),
        "rules",
        why.as_deref(),
    );
    let kind = str_at(doc, &["kind"]).unwrap_or("");
    let name = str_at(doc, &["metadata", "name"]).unwrap_or("");
    let by = bound.get(&(kind.to_string(), name.to_string()));
    if let Some((file, unit)) = by {
        p.provenance.push(ProvenanceStep::new(
            file,
            &format!("{unit}.roleRef"),
            "binding",
        ));
    }
    out.packets.push(p);
    out.predicates
        .push(emit.predicate(BOUND_KEY, by.is_some().to_string()));
}

// --- Terraform ---

const TF_FORMAT: &str = "terraform";
const ROLE_CLASS_KEY: &str = "resource.google_iam.role-class";
const MEMBER_KIND_KEY: &str = "resource.google_iam.member-kind";
const STATEMENT_WILDCARD_KEY: &str = "resource.aws_iam.statement-wildcard";
const POLICY_USE_KEY: &str = "resource.aws_iam.policy-use";
const NODE_IDENTITY_KEY: &str = "resource.google_container_node_pool.node-identity";
const WORKLOAD_IDENTITY_KEY: &str = "resource.google_container_node_pool.workload-identity";

/// The Terraform least-privilege facts the retired, library, asset and
/// vendored directories undecide.
const LEAST_PRIVILEGE_KEYS: &[&str] = &[
    "resource.google_service_account_key.declared",
    "resource.aws_iam_access_key.declared",
    ROLE_CLASS_KEY,
    STATEMENT_WILDCARD_KEY,
    NODE_IDENTITY_KEY,
];

/// Text that sets up GKE Workload Identity: the cluster's
/// `workload_identity_config` block or its `workload_pool`, or a node
/// pool's `GKE_METADATA` mode. Pods then act as their own accounts rather
/// than the nodes'.
pub const WORKLOAD_IDENTITY_MARKERS: &[&str] =
    &["workload_identity_config", "workload_pool", "GKE_METADATA"];

/// Member prefixes of a GCP IAM grant that name a person or a set of
/// people.
const HUMAN_MEMBER_PREFIXES: &[&str] = &["user:", "group:", "domain:"];

/// Resources whose policy grants a workload what it names: a managed
/// policy and a role's own policy.
const WORKLOAD_POLICIES: &[&str] = &["aws_iam_policy", "aws_iam_role_policy"];

/// Resources whose policy grants a user or a group.
const HUMAN_POLICIES: &[&str] = &["aws_iam_user_policy", "aws_iam_group_policy"];

/// Add the guard predicates and the undecided reasons of the Terraform
/// least-privilege facts in `out`, read against the `.tf` files the
/// retriever claimed. Called before the retriever's own non-production gate.
pub(crate) fn terraform_guards(files: &[(String, String)], out: &mut Retrieved) {
    let mut dirs: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (rel, contents) in files.iter().filter(|(rel, _)| rel.ends_with(".tf")) {
        let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
        dirs.entry(dir)
            .or_default()
            .push((rel.as_str(), contents.as_str()));
    }
    let modules: BTreeMap<&str, Module> = dirs
        .into_iter()
        .map(|(dir, files)| (dir, Module::read(&files)))
        .collect();

    let mut predicates = Vec::new();
    for p in &mut out.packets {
        if p.format != TF_FORMAT || !LEAST_PRIVILEGE_KEYS.contains(&p.key.as_str()) {
            continue;
        }
        if let Some(t) = np::static_credential_dir_token(&p.file_path) {
            np::undecide(p, &format!("retired, library or asset directory: {t}"));
        } else if let Some(seg) = vendored_segment(&p.file_path) {
            np::undecide(p, &format!("vendored tree: {seg}"));
        }
        let (file, unit, key) = (p.file_path.clone(), p.unit.clone(), p.key.clone());
        let dir = file.rsplit_once('/').map_or("", |(d, _)| d);
        let Some(module) = modules.get(dir) else {
            continue;
        };
        let Some((block_kind, ty, name)) = tf_unit(&unit) else {
            continue;
        };
        let guard = match key.as_str() {
            ROLE_CLASS_KEY => module
                .block(&file, block_kind, ty, name)
                .and_then(|body| member_kind(body))
                .map(|v| (MEMBER_KIND_KEY, v)),
            STATEMENT_WILDCARD_KEY => {
                Some((POLICY_USE_KEY, module.policy_use(block_kind, ty, name)))
            }
            NODE_IDENTITY_KEY => {
                if module.cluster_declared(&file, ty, name) {
                    Some((WORKLOAD_IDENTITY_KEY, module.workload_identity()))
                } else {
                    np::undecide(p, "the node pool's cluster is declared outside its module");
                    None
                }
            }
            _ => None,
        };
        if let Some((key, value)) = guard {
            predicates.push(ConfigPredicate {
                file_path: file,
                unit,
                key: crate::key_ledger::declared(TF_FORMAT, key),
                values: vec![value.to_string()],
            });
        }
    }
    out.predicates.extend(predicates);
}

/// (`resource` | `data`, type, name) of a Terraform packet unit.
fn tf_unit(unit: &str) -> Option<(&str, &str, &str)> {
    let (kind, rest) = unit.split_once(':')?;
    let (ty, name) = rest.split_once('.')?;
    Some((kind, ty, name))
}

/// The blocks of one module directory, in path order.
struct Module<'a> {
    /// (file, top-level block) for every block of every `.tf` file.
    blocks: Vec<(&'a str, hcl::Block<'a>)>,
    /// Whether any file of the module holds a [`WORKLOAD_IDENTITY_MARKERS`]
    /// entry.
    workload_identity: bool,
}

impl<'a> Module<'a> {
    fn read(files: &[(&'a str, &'a str)]) -> Self {
        Module {
            blocks: files
                .iter()
                .flat_map(|(rel, text)| hcl::blocks(text).into_iter().map(move |b| (*rel, b)))
                .collect(),
            workload_identity: files
                .iter()
                .any(|(_, text)| WORKLOAD_IDENTITY_MARKERS.iter().any(|m| text.contains(m))),
        }
    }

    fn block(&self, file: &str, kind: &str, ty: &str, name: &str) -> Option<&'a str> {
        self.blocks
            .iter()
            .find(|(f, b)| *f == file && b.is(kind, ty, name))
            .map(|(_, b)| b.body)
    }

    fn workload_identity(&self) -> &'static str {
        if self.workload_identity {
            "configured"
        } else {
            "absent"
        }
    }

    /// Whether the cluster of the node identity fact of `ty.name` is a
    /// resource of this module: the cluster itself, or the one a node
    /// pool's `cluster` refers to.
    fn cluster_declared(&self, file: &str, ty: &str, name: &str) -> bool {
        if ty == "google_container_cluster" {
            return true;
        }
        let Some(cluster) = self
            .block(file, "resource", ty, name)
            .and_then(|body| hcl::attr(body, "cluster"))
        else {
            return false;
        };
        let target = cluster
            .strip_prefix("google_container_cluster.")
            .and_then(|rest| rest.split_once('.'))
            .filter(|(_, field)| matches!(*field, "name" | "id" | "self_link"))
            .map(|(cluster, _)| cluster);
        target.is_some_and(|c| {
            self.blocks
                .iter()
                .any(|(_, b)| b.is("resource", "google_container_cluster", c))
        })
    }

    /// What the policy of `kind ty.name` is used for.
    fn policy_use(&self, kind: &str, ty: &str, name: &str) -> &'static str {
        if kind == "resource" {
            return if WORKLOAD_POLICIES.contains(&ty) {
                PolicyUse::Workload.as_str()
            } else if HUMAN_POLICIES.contains(&ty) {
                PolicyUse::Human.as_str()
            } else {
                PolicyUse::Other.as_str()
            };
        }
        let target = format!("data.{ty}.{name}");
        let uses: BTreeSet<PolicyUse> = self
            .blocks
            .iter()
            .filter(|(_, b)| hcl::refers(b.body, &target))
            .map(|(_, b)| {
                let resource = (b.kind == "resource").then(|| b.labels.first().copied());
                match resource.flatten() {
                    Some(t) if WORKLOAD_POLICIES.contains(&t) => PolicyUse::Workload,
                    Some("aws_iam_role")
                        if hcl::blocks(b.body).iter().any(|inner| {
                            inner.kind == "inline_policy" && hcl::refers(inner.body, &target)
                        }) =>
                    {
                        PolicyUse::Workload
                    }
                    Some(t) if HUMAN_POLICIES.contains(&t) => PolicyUse::Human,
                    Some("aws_organizations_policy") => PolicyUse::Organization,
                    _ => PolicyUse::Other,
                }
            })
            .collect();
        uses.first().map_or("unreferenced", |u| u.as_str())
    }
}

/// What refers to a policy, the widest grant first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PolicyUse {
    Workload,
    Human,
    Organization,
    Other,
}

impl PolicyUse {
    fn as_str(self) -> &'static str {
        match self {
            PolicyUse::Workload => "workload",
            PolicyUse::Human => "human",
            PolicyUse::Organization => "organization",
            PolicyUse::Other => "other",
        }
    }
}

/// The member kind of a GCP IAM grant's `member` or every entry of its
/// `members`, or `None` when one needs evaluation.
fn member_kind(body: &str) -> Option<&'static str> {
    let members: Vec<&str> = match hcl::attr(body, "member") {
        Some(m) => vec![m],
        None => hcl::list_items(hcl::attr(body, "members")?)?,
    };
    let kinds: Vec<Option<&str>> = members.iter().map(|m| one_member(m)).collect();
    if kinds.is_empty() {
        None
    } else if kinds.contains(&Some("human")) {
        Some("human")
    } else if kinds.contains(&None) {
        None
    } else if kinds.iter().all(|k| *k == Some("service-account")) {
        Some("service-account")
    } else {
        Some("other")
    }
}

fn one_member(member: &str) -> Option<&'static str> {
    if let Some(s) = member.strip_prefix('"') {
        return if s.starts_with("serviceAccount:") {
            Some("service-account")
        } else if HUMAN_MEMBER_PREFIXES.iter().any(|p| s.starts_with(p)) {
            Some("human")
        } else if s.starts_with("${") {
            None
        } else {
            Some("other")
        };
    }
    let account_ref = member
        .strip_prefix("google_service_account.")
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(_, field)| matches!(field, "email" | "member"));
    account_ref.then_some("service-account")
}

/// A scanner of HCL structure, enough to find a block's body, its
/// attributes and the references in it. Strings, heredocs and comments are
/// skipped whole, so a brace inside one never closes a block.
mod hcl {
    /// One block: `kind "label" ... { body }`.
    #[derive(Debug)]
    pub struct Block<'a> {
        pub kind: &'a str,
        pub labels: Vec<&'a str>,
        pub body: &'a str,
    }

    impl Block<'_> {
        pub fn is(&self, kind: &str, ty: &str, name: &str) -> bool {
            self.kind == kind
                && self.labels.len() >= 2
                && self.labels[0] == ty
                && self.labels[1] == name
        }
    }

    fn ident_byte(c: u8) -> bool {
        c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
    }

    /// The index after a string, heredoc or comment starting at `i`, or
    /// `None` when none starts there.
    fn skip_atom(b: &[u8], i: usize) -> Option<usize> {
        match b[i] {
            b'"' => Some(skip_string(b, i + 1)),
            b'#' => Some(line_end(b, i)),
            b'/' if b.get(i + 1) == Some(&b'/') => Some(line_end(b, i)),
            b'/' if b.get(i + 1) == Some(&b'*') => {
                Some(find(b, i + 2, b"*/").map_or(b.len(), |j| j + 2))
            }
            b'<' if b.get(i + 1) == Some(&b'<') => skip_heredoc(b, i + 2),
            _ => None,
        }
    }

    fn line_end(b: &[u8], i: usize) -> usize {
        b[i..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(b.len(), |p| i + p)
    }

    fn find(b: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
        b.get(from..)?
            .windows(pat.len())
            .position(|w| w == pat)
            .map(|p| from + p)
    }

    /// After a string's opening quote: the index after its closing one.
    /// An interpolation may hold strings of its own.
    fn skip_string(b: &[u8], mut i: usize) -> usize {
        while i < b.len() {
            match b[i] {
                b'\\' => i += 2,
                b'"' => return i + 1,
                b'$' | b'%' if b.get(i + 1) == Some(&b'{') => i = close(b, i + 1) + 1,
                b'\n' => return i,
                _ => i += 1,
            }
        }
        b.len()
    }

    fn skip_heredoc(b: &[u8], mut i: usize) -> Option<usize> {
        if b.get(i) == Some(&b'-') {
            i += 1;
        }
        let start = i;
        while i < b.len() && ident_byte(b[i]) {
            i += 1;
        }
        if i == start {
            return None;
        }
        let tag = &b[start..i];
        let mut line = line_end(b, i) + 1;
        while line < b.len() {
            let end = line_end(b, line);
            if b[line..end].trim_ascii() == tag {
                return Some(end);
            }
            line = end + 1;
        }
        Some(b.len())
    }

    /// The index of the bracket closing the one at `open`, or the end.
    fn close(b: &[u8], open: usize) -> usize {
        let mut depth = 0usize;
        let mut i = open;
        while i < b.len() {
            if let Some(j) = skip_atom(b, i) {
                i = j;
                continue;
            }
            match b[i] {
                b'{' | b'[' | b'(' => depth += 1,
                b'}' | b']' | b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        b.len()
    }

    /// The end of a value that starts at `i`: the newline at its own depth.
    fn value_end(b: &[u8], mut i: usize) -> usize {
        while i < b.len() {
            if let Some(j) = skip_atom(b, i) {
                if b[i] == b'#' || (b[i] == b'/' && b.get(i + 1) == Some(&b'/')) {
                    return i;
                }
                i = j;
                continue;
            }
            match b[i] {
                b'\n' | b'}' | b']' | b')' | b',' => return i,
                b'{' | b'[' | b'(' => i = close(b, i) + 1,
                _ => i += 1,
            }
        }
        b.len()
    }

    /// A statement at the top level of `text`.
    enum Stmt<'a> {
        Attr(&'a str, &'a str),
        Block(Block<'a>),
    }

    fn statements(text: &str) -> Vec<Stmt<'_>> {
        let b = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_whitespace() || b[i] == b',' {
                i += 1;
                continue;
            }
            if let Some(j) = skip_atom(b, i) {
                i = j;
                continue;
            }
            if !(b[i].is_ascii_alphabetic() || b[i] == b'_') {
                i = value_end(b, i).max(i + 1);
                continue;
            }
            let start = i;
            while i < b.len() && ident_byte(b[i]) {
                i += 1;
            }
            let word = &text[start..i];
            let mut labels = Vec::new();
            loop {
                while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                    i += 1;
                }
                match b.get(i) {
                    Some(b'=') if b.get(i + 1) != Some(&b'=') => {
                        let from = i + 1;
                        let end = value_end(b, from);
                        out.push(Stmt::Attr(word, text[from..end].trim()));
                        i = end;
                        break;
                    }
                    Some(b'"') => {
                        let end = skip_string(b, i + 1);
                        let label_end = end.saturating_sub(1).max(i + 1);
                        labels.push(&text[i + 1..label_end]);
                        i = end;
                    }
                    Some(b'{') => {
                        let end = close(b, i);
                        out.push(Stmt::Block(Block {
                            kind: word,
                            labels,
                            body: &text[(i + 1).min(end)..end],
                        }));
                        i = end + 1;
                        break;
                    }
                    Some(c) if c.is_ascii_alphabetic() || *c == b'_' => {
                        let s = i;
                        while i < b.len() && ident_byte(b[i]) {
                            i += 1;
                        }
                        labels.push(&text[s..i]);
                    }
                    _ => {
                        i = value_end(b, i).max(i + 1);
                        break;
                    }
                }
            }
        }
        out
    }

    /// The blocks at the top level of `text`.
    pub fn blocks(text: &str) -> Vec<Block<'_>> {
        statements(text)
            .into_iter()
            .filter_map(|s| match s {
                Stmt::Block(b) => Some(b),
                Stmt::Attr(..) => None,
            })
            .collect()
    }

    /// The text of the attribute `name` at the top level of a body.
    pub fn attr<'a>(body: &'a str, name: &str) -> Option<&'a str> {
        statements(body).into_iter().find_map(|s| match s {
            Stmt::Attr(k, v) if k == name => Some(v),
            _ => None,
        })
    }

    /// The items of a list literal, or `None` when the value is no list.
    pub fn list_items(value: &str) -> Option<Vec<&str>> {
        let inner = value.strip_prefix('[')?.strip_suffix(']')?;
        let b = inner.as_bytes();
        let mut items = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_whitespace() || b[i] == b',' {
                i += 1;
                continue;
            }
            if b[i] == b'#' || (b[i] == b'/' && b.get(i + 1) == Some(&b'/')) {
                i = skip_atom(b, i).unwrap_or(i + 1);
                continue;
            }
            let end = value_end(b, i).max(i + 1);
            items.push(inner[i..end].trim());
            i = end;
        }
        Some(items)
    }

    /// Whether `text` refers to `target` (`data.x.y`) as a whole name.
    pub fn refers(text: &str, target: &str) -> bool {
        let b = text.as_bytes();
        let mut from = 0;
        while let Some(at) = text[from..].find(target).map(|p| from + p) {
            let before = at.checked_sub(1).map(|j| b[j]);
            let after = b.get(at + target.len()).copied();
            let whole = !before.is_some_and(|c| ident_byte(c) || c == b'.')
                && !after.is_some_and(ident_byte);
            if whole {
                return true;
            }
            from = at + target.len();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigRetriever;
    use rvl_core::Verdict;
    use rvl_spec::{ConfigExpect, ConfigGuard};

    /// Judge `key` of `unit` in `got` with `expect` guarded by `guard`.
    fn verdict(
        got: &Retrieved,
        format: &str,
        unit: &str,
        key: &str,
        guard: (&str, &str),
        expect: ConfigExpect,
    ) -> Verdict {
        let specs = rvl_spec::SpecCache::from_file(rvl_spec::SpecFile {
            config_keys: vec![rvl_spec::ConfigKeySpec {
                format: format.into(),
                key: key.into(),
                expect: ConfigExpect::When {
                    guard: ConfigGuard {
                        key: guard.0.into(),
                        any_of: vec![guard.1.into()],
                    },
                    then: Box::new(expect),
                },
                confidence: 0.9,
                rationale: String::new(),
                control: "RC-044".into(),
                severity: "high".into(),
                fix: String::new(),
                gate: String::new(),
            }],
            ..Default::default()
        });
        let p = got
            .packets
            .iter()
            .find(|p| p.unit == unit && p.key == key)
            .unwrap_or_else(|| panic!("no {unit} {key} in {:#?}", got.packets));
        crate::eval::evaluate(p, &got.predicates, &specs).verdict
    }

    // --- Kubernetes ---

    fn k8s(files: &[(&str, &str)]) -> Retrieved {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("platform");
        let mut claimed = Vec::new();
        for (rel, contents) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
            claimed.push((rel.to_string(), contents.to_string()));
        }
        claimed.sort();
        super::super::Kubernetes.retrieve_all(&root, &claimed, "snap")
    }

    fn crb(name: &str, role: &str, subjects: &str) -> String {
        format!(
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: {name}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: {role}\nsubjects:\n{subjects}"
        )
    }

    fn sa(name: &str) -> String {
        format!("  - kind: ServiceAccount\n    name: {name}\n    namespace: ops\n")
    }

    const GROUP: &str =
        "  - kind: Group\n    name: platform-admins\n    apiGroup: rbac.authorization.k8s.io\n";

    fn cluster_admin(got: &Retrieved, unit: &str) -> Verdict {
        verdict(
            got,
            FORMAT,
            unit,
            SUBJECT_KINDS_KEY,
            (ROLE_REF_KEY, "ClusterRole/cluster-admin"),
            ConfigExpect::NotEquals {
                value: "ServiceAccount".into(),
            },
        )
    }

    #[test]
    fn cluster_admin_bound_to_service_accounts_only_violates() {
        let got = k8s(&[("deploy/rbac.yaml", &crb("ci", CLUSTER_ADMIN, &sa("ci")))]);
        assert_eq!(
            cluster_admin(&got, "ClusterRoleBinding:ci"),
            Verdict::Violates
        );
        // A person in the subjects makes it a human grant.
        let mixed = format!("{}{GROUP}", sa("ci"));
        let got = k8s(&[("deploy/rbac.yaml", &crb("ci", CLUSTER_ADMIN, &mixed))]);
        assert_eq!(
            cluster_admin(&got, "ClusterRoleBinding:ci"),
            Verdict::Satisfies
        );
        // Another role is outside the guard.
        let got = k8s(&[("deploy/rbac.yaml", &crb("ci", "view", &sa("ci")))]);
        assert_eq!(
            cluster_admin(&got, "ClusterRoleBinding:ci"),
            Verdict::NotApplicable
        );
    }

    #[test]
    fn a_deleted_or_dashboard_login_binding_is_undecided() {
        let deleted = crb("old", CLUSTER_ADMIN, &sa("old")).replacen(
            "  name: old\n",
            "  name: old\n  annotations:\n    release.openshift.io/delete: \"true\"\n",
            1,
        );
        let login = crb("dash", CLUSTER_ADMIN, &sa("admin-user"));
        let got = k8s(&[("deploy/a.yaml", &deleted), ("deploy/b.yaml", &login)]);
        for unit in ["ClusterRoleBinding:old", "ClusterRoleBinding:dash"] {
            assert_eq!(cluster_admin(&got, unit), Verdict::Abstain, "{unit}");
        }
        // The same account name with a second subject is not a lone login.
        let two = format!("{}{}", sa("admin-user"), sa("ci"));
        let got = k8s(&[("deploy/b.yaml", &crb("dash", CLUSTER_ADMIN, &two))]);
        assert_eq!(
            cluster_admin(&got, "ClusterRoleBinding:dash"),
            Verdict::Violates
        );
    }

    fn role(kind: &str, name: &str, groups: &str) -> String {
        format!(
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\nmetadata:\n  name: {name}\nrules:\n  - apiGroups: {groups}\n    resources: [\"*\"]\n    verbs: [\"*\"]\n"
        )
    }

    fn wildcard_verdict(got: &Retrieved, unit: &str) -> Verdict {
        verdict(
            got,
            FORMAT,
            unit,
            WILDCARD_KEY,
            (BOUND_KEY, "true"),
            ConfigExpect::Equals {
                value: "none".into(),
            },
        )
    }

    fn value<'a>(got: &'a Retrieved, unit: &str, key: &str) -> &'a str {
        got.packets
            .iter()
            .find(|p| p.unit == unit && p.key == key)
            .and_then(|p| p.resolved_value.as_deref())
            .unwrap_or_else(|| panic!("no {unit} {key} in {:#?}", got.packets))
    }

    #[test]
    fn a_wildcard_role_bound_to_a_service_account_violates() {
        let bound = crb("ops", "ops", &sa("ops"));
        let got = k8s(&[
            ("deploy/role.yaml", &role("ClusterRole", "ops", "[\"*\"]")),
            ("deploy/binding.yaml", &bound),
        ]);
        assert_eq!(value(&got, "ClusterRole:ops", WILDCARD_KEY), "all");
        assert_eq!(wildcard_verdict(&got, "ClusterRole:ops"), Verdict::Violates);
        // Bound to a group only, the role is outside the guard.
        let got = k8s(&[
            ("deploy/role.yaml", &role("ClusterRole", "ops", "[\"*\"]")),
            ("deploy/binding.yaml", &crb("ops", "ops", GROUP)),
        ]);
        assert_eq!(
            wildcard_verdict(&got, "ClusterRole:ops"),
            Verdict::NotApplicable
        );
    }

    #[test]
    fn a_wildcard_over_named_groups_is_group_and_a_narrow_role_none() {
        let binding = "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: app\nroleRef:\n  kind: Role\n  name: app\nsubjects:\n  - kind: ServiceAccount\n    name: app\n";
        let got = k8s(&[
            ("deploy/role.yaml", &role("Role", "app", "[\"apps\"]")),
            ("deploy/binding.yaml", binding),
        ]);
        assert_eq!(value(&got, "Role:app", WILDCARD_KEY), "group");
        assert_eq!(wildcard_verdict(&got, "Role:app"), Verdict::Violates);
        let narrow = role("Role", "app", "[\"apps\"]").replace("verbs: [\"*\"]", "verbs: [get]");
        let got = k8s(&[
            ("deploy/role.yaml", &narrow),
            ("deploy/binding.yaml", binding),
        ]);
        assert_eq!(value(&got, "Role:app", WILDCARD_KEY), "none");
        assert_eq!(wildcard_verdict(&got, "Role:app"), Verdict::Satisfies);
    }

    #[test]
    fn generated_upstream_roles_and_cluster_admin_itself_are_undecided() {
        let crd = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: apps.example.io\n---\n";
        let wide = role("ClusterRole", "ctl", "[\"*\"]");
        let bound = crb("ctl", "ctl", &sa("ctl"));
        let admin = role("ClusterRole", CLUSTER_ADMIN, "[\"*\"]");
        let admin_bound = crb("root", CLUSTER_ADMIN, &sa("root"));
        let got = k8s(&[
            (
                "flux-system/gotk-components.yaml",
                &format!("{wide}---\n{bound}"),
            ),
            (
                "argocd/install.yaml",
                &format!("{crd}{}", wide.replace("ctl", "argo")),
            ),
            ("argocd/binding.yaml", &bound.replace("ctl", "argo")),
            ("deploy/admin.yaml", &format!("{admin}---\n{admin_bound}")),
        ]);
        for unit in [
            "ClusterRole:ctl",
            "ClusterRole:argo",
            "ClusterRole:cluster-admin",
        ] {
            assert_eq!(wildcard_verdict(&got, unit), Verdict::Abstain, "{unit}");
        }
        // An install file that does not open with CRDs is the repository's.
        let got = k8s(&[("deploy/install.yaml", &format!("{wide}---\n{bound}"))]);
        assert_eq!(wildcard_verdict(&got, "ClusterRole:ctl"), Verdict::Violates);
    }

    #[test]
    fn excluded_trees_emit_nothing_and_do_not_bind() {
        let wide = role("ClusterRole", "ops", "[\"*\"]");
        let bound = crb("ops", "ops", &sa("ops"));
        for path in [
            "pkg/kapp/assets/rbac.yaml",
            "internal/rbac.yaml",
            "vendor/rbac.yaml",
            "third_party/rbac.yaml",
            "examples/rbac.yaml",
            "archived/rbac.yaml",
        ] {
            let got = k8s(&[(path, &format!("{wide}---\n{bound}"))]);
            assert!(
                !got.packets.iter().any(|p| p.key.starts_with("rbac.")),
                "{path}: {:?}",
                got.packets
            );
        }
        // A binding in an excluded tree does not bind a deployed role.
        let got = k8s(&[
            ("deploy/role.yaml", &wide),
            ("examples/binding.yaml", &bound),
        ]);
        assert_eq!(
            wildcard_verdict(&got, "ClusterRole:ops"),
            Verdict::NotApplicable
        );
        // Template syntax is never read.
        let templated = format!("{bound}  # {{{{ .Values.x }}}}\n");
        let got = k8s(&[("deploy/binding.yaml", &templated)]);
        assert!(!got.packets.iter().any(|p| p.key.starts_with("rbac.")));
    }

    #[test]
    fn a_role_in_a_sample_repository_emits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("k8s-talks");
        std::fs::create_dir_all(root.join("deploy")).unwrap();
        let files = vec![(
            "deploy/rbac.yaml".to_string(),
            crb("ci", CLUSTER_ADMIN, &sa("ci")),
        )];
        let got = super::super::Kubernetes.retrieve_all(&root, &files, "snap");
        assert!(!got.packets.iter().any(|p| p.key.starts_with("rbac.")));
    }

    // --- Terraform ---

    fn tf(files: &[(&str, &str)]) -> Retrieved {
        let files: Vec<(String, String)> = files
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        crate::terraform::Terraform.retrieve_all(Path::new(""), &files, "snap")
    }

    fn primitive(got: &Retrieved, unit: &str) -> Verdict {
        verdict(
            got,
            TF_FORMAT,
            unit,
            ROLE_CLASS_KEY,
            (MEMBER_KIND_KEY, "service-account"),
            ConfigExpect::NotEquals {
                value: "primitive".into(),
            },
        )
    }

    #[test]
    fn an_owner_grant_to_a_service_account_violates_and_to_a_person_does_not() {
        let got = tf(&[(
            "infra/iam.tf",
            r#"
resource "google_service_account" "ci" {
  account_id = "ci"
}
resource "google_project_iam_member" "ci" {
  project = "p"
  role    = "roles/owner"
  member  = "serviceAccount:${google_service_account.ci.email}"
}
resource "google_project_iam_member" "ref" {
  project = "p"
  role    = "roles/editor"
  member  = google_service_account.ci.member
}
resource "google_project_iam_binding" "people" {
  project = "p"
  role    = "roles/owner"
  members = [
    "serviceAccount:ci@p.iam.gserviceaccount.com", # the pipeline
    "user:alice@example.com",
  ]
}
resource "google_project_iam_member" "computed" {
  project = "p"
  role    = "roles/owner"
  member  = var.member
}
"#,
        )]);
        for unit in [
            "resource:google_project_iam_member.ci",
            "resource:google_project_iam_member.ref",
        ] {
            assert_eq!(primitive(&got, unit), Verdict::Violates, "{unit}");
        }
        assert_eq!(
            primitive(&got, "resource:google_project_iam_binding.people"),
            Verdict::NotApplicable
        );
        assert_eq!(
            primitive(&got, "resource:google_project_iam_member.computed"),
            Verdict::Abstain
        );
    }

    fn aws_wildcard(got: &Retrieved, unit: &str) -> Verdict {
        verdict(
            got,
            TF_FORMAT,
            unit,
            STATEMENT_WILDCARD_KEY,
            (POLICY_USE_KEY, "workload"),
            ConfigExpect::NotEquals {
                value: "action-and-resource".into(),
            },
        )
    }

    const WIDE_DOC: &str = r#"
data "aws_iam_policy_document" "NAME" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
"#;

    #[test]
    fn a_wide_document_violates_only_where_a_workload_policy_uses_it() {
        let docs: String = ["role", "inline", "scp", "user", "alone"]
            .iter()
            .map(|n| WIDE_DOC.replace("NAME", n))
            .collect();
        let uses = r#"
resource "aws_iam_role_policy" "app" {
  role   = "app"
  policy = data.aws_iam_policy_document.role.json
}
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = "{}"
  inline_policy {
    name   = "all"
    policy = data.aws_iam_policy_document.inline.json
  }
}
resource "aws_organizations_policy" "guard" {
  name    = "guard"
  content = data.aws_iam_policy_document.scp.json
}
resource "aws_iam_user_policy" "bob" {
  user   = "bob"
  policy = data.aws_iam_policy_document.user.json
}
"#;
        let got = tf(&[("infra/policies.tf", &docs), ("infra/uses.tf", uses)]);
        for name in ["role", "inline"] {
            let unit = format!("data:aws_iam_policy_document.{name}");
            assert_eq!(aws_wildcard(&got, &unit), Verdict::Violates, "{unit}");
        }
        for name in ["scp", "user", "alone"] {
            let unit = format!("data:aws_iam_policy_document.{name}");
            assert_eq!(aws_wildcard(&got, &unit), Verdict::NotApplicable, "{unit}");
        }
        assert_eq!(
            aws_wildcard(&got, "resource:aws_iam_user_policy.bob"),
            Verdict::NotApplicable
        );
    }

    #[test]
    fn an_inline_wide_policy_violates_on_a_role_and_not_on_a_group() {
        let policy = r#"jsonencode({
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })"#;
        let got = tf(&[(
            "infra/p.tf",
            &format!(
                "resource \"aws_iam_policy\" \"admin\" {{\n  policy = {policy}\n}}\nresource \"aws_iam_group_policy\" \"ops\" {{\n  group  = \"ops\"\n  policy = {policy}\n}}\n"
            ),
        )]);
        assert_eq!(
            aws_wildcard(&got, "resource:aws_iam_policy.admin"),
            Verdict::Violates
        );
        assert_eq!(
            aws_wildcard(&got, "resource:aws_iam_group_policy.ops"),
            Verdict::NotApplicable
        );
    }

    fn node_default(got: &Retrieved, unit: &str) -> Verdict {
        verdict(
            got,
            TF_FORMAT,
            unit,
            NODE_IDENTITY_KEY,
            (WORKLOAD_IDENTITY_KEY, "absent"),
            ConfigExpect::Equals {
                value: "dedicated".into(),
            },
        )
    }

    const POOL: &str = r#"
resource "google_container_node_pool" "main" {
  cluster = google_container_cluster.main.name
  node_config {
    machine_type = "e2-standard-4"
  }
}
"#;

    #[test]
    fn a_default_account_node_pool_is_judged_only_beside_its_cluster() {
        let cluster = "resource \"google_container_cluster\" \"main\" {\n  name = \"main\"\n}\n";
        let got = tf(&[("gke/pool.tf", POOL), ("gke/cluster.tf", cluster)]);
        let unit = "resource:google_container_node_pool.main";
        assert_eq!(node_default(&got, unit), Verdict::Violates);
        // Workload Identity anywhere in the module: the pods do not act as
        // the nodes.
        let wi = cluster.replace(
            "  name = \"main\"\n",
            "  name = \"main\"\n  workload_identity_config {\n    workload_pool = \"p.svc.id.goog\"\n  }\n",
        );
        let got = tf(&[("gke/pool.tf", POOL), ("gke/cluster.tf", &wi)]);
        assert_eq!(node_default(&got, unit), Verdict::NotApplicable);
        // The cluster lives in another module: undecided.
        let got = tf(&[("gke/pool.tf", POOL), ("cluster/cluster.tf", cluster)]);
        assert_eq!(node_default(&got, unit), Verdict::Abstain);
        assert!(value(&got, unit, NODE_IDENTITY_KEY).starts_with(crate::UNDECIDED_PREFIX));
    }

    #[test]
    fn static_keys_under_library_or_vendored_trees_are_undecided() {
        let keys = "resource \"aws_iam_access_key\" \"ci\" {\n  user = \"ci\"\n}\nresource \"google_service_account_key\" \"ci\" {\n  service_account_id = \"ci\"\n}\n";
        let deployed = tf(&[("infra/keys.tf", keys)]);
        for (unit, key) in [
            (
                "resource:aws_iam_access_key.ci",
                "resource.aws_iam_access_key.declared",
            ),
            (
                "resource:google_service_account_key.ci",
                "resource.google_service_account_key.declared",
            ),
        ] {
            assert_eq!(value(&deployed, unit, key), "true");
            for dir in ["pkg/tf", "assets", "third-party/mod", "upstream/infra"] {
                let got = tf(&[(&format!("{dir}/keys.tf"), keys)]);
                assert!(
                    value(&got, unit, key).starts_with(crate::UNDECIDED_PREFIX),
                    "{dir}: {unit}"
                );
            }
        }
    }

    #[test]
    fn the_scanner_skips_strings_heredocs_and_comments() {
        let text = r#"
# resource "x" "y" {
resource "a" "b" {
  s = "}{ ${lookup(m, "}")} "
  h = <<-EOT
    } not a close
  EOT
  /* } */
  inner {
    k = [1, 2]
  }
  last = true
}
data "c" "d" {}
"#;
        let got = hcl::blocks(text);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].is("resource", "a", "b"));
        assert_eq!(hcl::attr(got[0].body, "last"), Some("true"));
        assert_eq!(hcl::blocks(got[0].body)[0].kind, "inner");
        assert!(got[1].is("data", "c", "d"));
        assert!(hcl::refers("x = data.c.d.json", "data.c.d"));
        assert!(!hcl::refers("x = data.c.dd.json", "data.c.d"));
        assert!(!hcl::refers("x = mydata.c.d.json", "data.c.d"));
    }
}
