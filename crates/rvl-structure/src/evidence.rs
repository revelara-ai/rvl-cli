//! The one rule every structure check reads a file by: whether the file
//! may count as evidence that a control is in place.
//!
//! A file is not evidence when it documents, describes, tests or measures
//! the repository rather than configuring or running it: documentation, an
//! API description (OpenAPI, Swagger, AsyncAPI, JSON Schema), test
//! material, data, a dependency lock file, or a file in a non-production
//! path ([`non_production::path_token`]). [`not_evidence`] answers with the
//! first such reason, in that order. A check may narrow what it reads on
//! top of this rule; it does not restate it.

use crate::repo_kind::{is_source, is_test_source};
use rvl_config::non_production;

/// Why a file is not evidence that a control is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotEvidence {
    /// Prose, or a file in a documentation directory.
    Documentation,
    /// An API description or a JSON Schema: it describes data.
    ApiDescription,
    /// A test file, or a file in a test, fixture or mock directory.
    TestMaterial,
    /// A file in a data, analysis or report directory.
    Data,
    /// A dependency lock file: resolution data, not config.
    LockFile,
    /// A path the shared non-production classifier marks, with its token.
    NonProduction(&'static str),
}

/// Directory names, lowercased, of documentation.
const DOCUMENTATION_DIRS: &[&str] = &[
    "doc",
    "docs",
    "documentation",
    "wiki",
    "site",
    "website",
    "manual",
    "guide",
    "guides",
    "book",
];

/// Extensions, lowercased, of prose.
const DOCUMENTATION_EXTS: &[&str] = &["md", "markdown", "mdx", "rst", "adoc", "html", "htm"];

/// Directory names, lowercased, of data, analysis and reports.
const DATA_DIRS: &[&str] = &["data", "dataset", "datasets", "analysis", "reports"];

/// Directory names, lowercased, of tests, fixtures and mocks.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "testdata",
    "test-data",
    "test_data",
    "testing",
    "testutil",
    "testutils",
    "e2e",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "fake",
    "golden",
];

/// Tokens of a path segment, lowercased, that name an API description.
const API_TOKENS: &[&str] = &[
    "openapi",
    "swagger",
    "asyncapi",
    "jsonschema",
    "schema",
    "schemas",
];

/// Substrings of a file name, lowercased, that name an API description.
const API_NAMES: &[&str] = &["openapi", "swagger", "asyncapi", ".schema."];

/// Keys, lowercased, a JSON API description or Schema holds near its top.
const API_JSON_KEYS: &[&str] = &["\"openapi\"", "\"swagger\"", "\"asyncapi\"", "\"$schema\""];

/// Top-level keys of a YAML API description or Schema.
const API_YAML_KEYS: &[&str] = &["openapi:", "swagger:", "asyncapi:", "$schema:"];

/// The characters of a file's text the API description test reads.
const HEAD_CHARS: usize = 2048;

/// Why the file at repo-relative `rp`, named `name`, whose text starts with
/// `head`, is not evidence that a control is in place; `None` when it may
/// be. Only the first [`HEAD_CHARS`] characters of `head` are read, and
/// only for a file that is not source code.
pub(crate) fn not_evidence(rp: &str, name: &str, head: &str) -> Option<NotEvidence> {
    let dirs: Vec<String> = rp
        .rsplit_once('/')
        .map_or("", |(d, _)| d)
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect();
    let in_dir = |list: &[&str]| dirs.iter().any(|d| list.contains(&d.as_str()));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let ext = ext.to_ascii_lowercase();
    let source = is_source(&ext);
    if lock_file(name, source) {
        Some(NotEvidence::LockFile)
    } else if test_file(stem, &ext, name) || in_dir(TEST_DIRS) {
        Some(NotEvidence::TestMaterial)
    } else if DOCUMENTATION_EXTS.contains(&ext.as_str()) || in_dir(DOCUMENTATION_DIRS) {
        Some(NotEvidence::Documentation)
    } else if in_dir(DATA_DIRS) {
        Some(NotEvidence::Data)
    } else if api_path(rp, name) || (!source && api_text(head)) {
        Some(NotEvidence::ApiDescription)
    } else {
        // A source file's name says what it does, not where it runs: only
        // its directories are read.
        let path = if source {
            format!("{}/", rp.rsplit_once('/').map_or("", |(d, _)| d))
        } else {
            rp.to_string()
        };
        non_production::path_token(&path).map(NotEvidence::NonProduction)
    }
}

/// Whether the file at repo-relative, forward-slashed `rp` is test
/// material: a test file by name, or a file in a test, fixture or mock
/// directory. The same answer [`not_evidence`] gives as
/// [`NotEvidence::TestMaterial`], for a caller that only asks this.
pub fn is_test_material(rp: &str) -> bool {
    let (dirs, name) = rp.rsplit_once('/').unwrap_or(("", rp));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    test_file(stem, &ext.to_ascii_lowercase(), name) || dirs.split('/').any(test_dir)
}

/// Whether directory segment `d` is a test, fixture or mock directory.
pub(crate) fn test_dir(d: &str) -> bool {
    TEST_DIRS.contains(&d.to_ascii_lowercase().as_str())
}

/// Whether directory segment `d` is a documentation directory.
pub(crate) fn documentation_dir(d: &str) -> bool {
    DOCUMENTATION_DIRS.contains(&d.to_ascii_lowercase().as_str())
}

/// A test file by name: the conventions of [`is_test_source`], and Rust,
/// JVM, .NET and Ruby test and spec names.
fn test_file(stem: &str, ext: &str, name: &str) -> bool {
    is_test_source(name)
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || (matches!(ext, "java" | "kt" | "cs" | "scala" | "groovy")
            && (stem.ends_with("Test") || stem.ends_with("Tests")))
}

/// A dependency lock file by name. A source file named for a lock
/// (`file-lock.go`) implements one.
fn lock_file(name: &str, source: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower.rsplit_once('.').map_or(lower.as_str(), |(s, _)| s);
    (!source && (stem.ends_with("-lock") || stem.ends_with(".lock")))
        || lower.ends_with(".lock")
        || lower.ends_with(".lockb")
        || lower.ends_with(".lockfile")
        || matches!(
            lower.as_str(),
            "go.sum" | "npm-shrinkwrap.json" | "pylock.toml"
        )
}

/// An API description by its path: a file named for one, or a path segment
/// with an API description token.
fn api_path(rp: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    API_NAMES.iter().any(|t| lower.contains(t))
        || rp.split('/').any(|seg| {
            seg.split(|c: char| !c.is_alphanumeric())
                .any(|t| API_TOKENS.contains(&t.to_ascii_lowercase().as_str()))
        })
}

/// An API description by the head of its text: a JSON key or a top-level
/// YAML key of one.
fn api_text(head: &str) -> bool {
    let head = head
        .chars()
        .take(HEAD_CHARS)
        .collect::<String>()
        .to_lowercase();
    API_JSON_KEYS.iter().any(|k| head.contains(k))
        || head
            .lines()
            .any(|l| API_YAML_KEYS.iter().any(|k| l.starts_with(k)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(rp: &str, head: &str) -> Option<NotEvidence> {
        not_evidence(rp, rp.rsplit('/').next().unwrap(), head)
    }

    #[test]
    fn config_and_code_in_a_production_path_are_evidence() {
        for rp in [
            "deploy/policy.yaml",
            "infra/alerts.tf",
            "cmd/server/main.go",
            "src/app.py",
            "Dockerfile",
            "package.json",
        ] {
            assert_eq!(reason(rp, "kind: Deployment\n"), None, "{rp}");
        }
    }

    #[test]
    fn documentation_is_not_evidence() {
        for rp in [
            "README.md",
            "guide/limits.rst",
            "docs/deploy/policy.yaml",
            "website/config.yaml",
            "Documentation/alerts.yaml",
            "wiki/page.html",
        ] {
            assert_eq!(reason(rp, ""), Some(NotEvidence::Documentation), "{rp}");
        }
    }

    #[test]
    fn an_api_description_is_not_evidence() {
        for (rp, head) in [
            ("api/openapi.yaml", ""),
            ("spec/petstore-swagger.json", ""),
            ("config/settings.schema.json", ""),
            ("contracts/schemas/order.yaml", ""),
            ("api/orders.yaml", "openapi: 3.0.0\npaths: {}\n"),
            ("api/events.yaml", "asyncapi: 2.6.0\n"),
            ("api/orders.json", "{\n  \"openapi\": \"3.1.0\"\n}\n"),
            ("conf/limits.json", "{\"$schema\": \"x\", \"limit\": 5}\n"),
            ("conf/limits.yaml", "$schema: x\nlimit: 5\n"),
        ] {
            assert_eq!(reason(rp, head), Some(NotEvidence::ApiDescription), "{rp}");
        }
    }

    #[test]
    fn source_text_naming_an_api_key_is_still_evidence() {
        let head = "type Doc struct {\n  Version string `json:\"openapi\"`\n}\n";
        assert_eq!(reason("internal/server/doc.go", head), None);
        assert_eq!(reason("internal/server/file-lock.go", ""), None);
    }

    #[test]
    fn test_material_is_not_evidence() {
        for rp in [
            "server/limits_test.go",
            "app/test_limits.py",
            "web/limits.spec.ts",
            "src/limits_test.rs",
            "src/main/java/LimitsTest.java",
            "spec/limits_spec.rb",
            "testdata/policy.yaml",
            "pkg/__tests__/alerts.yaml",
            "internal/fixtures/policy.yaml",
            "mocks/server.go",
        ] {
            assert_eq!(reason(rp, ""), Some(NotEvidence::TestMaterial), "{rp}");
        }
    }

    #[test]
    fn test_material_reads_names_and_directories() {
        for rp in [
            "testdata/client.py",
            "web/testdata/client.ts",
            "pkg/store_test.go",
            "tests/test_pool.py",
            "src/Ledger/LedgerTests.cs",
            "app/queue.spec.ts",
        ] {
            assert!(is_test_material(rp), "{rp}");
        }
        for rp in [
            "client.py",
            "contest/score.py",
            "src/attestation.ts",
            "Testament.java",
        ] {
            assert!(!is_test_material(rp), "{rp}");
        }
    }

    #[test]
    fn data_is_not_evidence() {
        for rp in [
            "data/limits.yaml",
            "analysis/alerts.yaml",
            "reports/2024/policy.yaml",
        ] {
            assert_eq!(reason(rp, ""), Some(NotEvidence::Data), "{rp}");
        }
    }

    #[test]
    fn a_lock_file_is_not_evidence() {
        for rp in [
            "package-lock.json",
            "web/pnpm-lock.yaml",
            "yarn.lock",
            "Cargo.lock",
            "infra/.terraform.lock.hcl",
            "bun.lockb",
            "go.sum",
            "npm-shrinkwrap.json",
        ] {
            assert_eq!(reason(rp, ""), Some(NotEvidence::LockFile), "{rp}");
        }
    }

    #[test]
    fn a_non_production_path_is_not_evidence() {
        for (rp, token) in [
            ("examples/app/policy.yaml", "examples"),
            ("deploy/staging/alerts.yaml", "staging"),
            ("deploy/values-dev.yaml", "dev"),
            ("hack/server.go", "hack"),
        ] {
            assert_eq!(
                reason(rp, ""),
                Some(NotEvidence::NonProduction(token)),
                "{rp}"
            );
        }
    }

    #[test]
    fn a_source_file_is_read_by_its_directories_alone() {
        assert_eq!(reason("internal/server/local.go", ""), None);
        assert_eq!(
            reason("deploy/local.yaml", ""),
            Some(NotEvidence::NonProduction("local"))
        );
    }
}
