//! The one walk of a scan root that every lane reads files from.
//!
//! Before this each lane walked the tree its own way, with its own list of
//! directories to skip, and only some of them honored `.gitignore`: the same
//! repository gave different findings depending on which lane produced them.
//! Every tree walk now goes through [`walker`], so the answer to "is this file
//! part of the repository" is decided once.
//!
//! Inside a git repository the walk honors `.gitignore`, `.git/info/exclude`
//! and the global git excludes, so a gitignored directory (and a git worktree
//! checked out under one) is never read. Outside a git repository no ignore
//! file applies. Symlinks are never followed: a link can point out of the
//! repository or back into it. Hidden directories are walked, so `.github`
//! stays in scope; [`SKIP_DIRS`] is pruned whether or not it is gitignored.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Directory names never descended into: VCS metadata, vendored dependencies,
/// virtualenvs, build output and tool caches. Matched against the directory's
/// own name, never against a parent's path. Test data is not here: the code
/// lane reports a language found only in test material, so it must see it.
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".terraform",
    ".tox",
    ".mypy_cache",
    ".cache",
    ".idea",
    ".vscode",
];

type Prune = Arc<dyn Fn(&Path) -> bool + Send + Sync>;

/// A walk of one scan root, configured before it runs. See the module docs.
pub struct Walker {
    root: PathBuf,
    keep: &'static [&'static str],
    prune: Option<Prune>,
}

/// Walk `root`.
pub fn walker(root: &Path) -> Walker {
    Walker {
        root: root.to_path_buf(),
        keep: &[],
        prune: None,
    }
}

/// Every file under `root` the walk reads, in walk order.
pub fn files(root: &Path) -> Vec<PathBuf> {
    walker(root).files().collect()
}

impl Walker {
    /// Descend into these [`SKIP_DIRS`] names after all: for a lane that reads
    /// vendored trees on purpose. Ignore files still apply.
    pub fn keep(mut self, names: &'static [&'static str]) -> Self {
        self.keep = names;
        self
    }

    /// Do not descend into a directory for which `f` returns true, on top of
    /// [`SKIP_DIRS`]. `f` sees the directory's full path.
    pub fn prune(mut self, f: impl Fn(&Path) -> bool + Send + Sync + 'static) -> Self {
        self.prune = Some(Arc::new(f));
        self
    }

    /// Every directory and file below the root (the root itself left out),
    /// in a deterministic depth-first order, names sorted within a directory.
    pub fn entries(self) -> Entries {
        let keep = self.keep;
        let prune = self.prune;
        let inner = ignore::WalkBuilder::new(&self.root)
            .hidden(false)
            .ignore(false)
            .git_ignore(true)
            .git_exclude(true)
            .git_global(true)
            .parents(true)
            .require_git(true)
            .follow_links(false)
            .sort_by_file_name(|a, b| a.cmp(b))
            .filter_entry(move |e| {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                if name == ".git" {
                    // A worktree's `.git` is a file; neither form is source.
                    return false;
                }
                if !e.file_type().is_some_and(|t| t.is_dir()) {
                    return true;
                }
                if SKIP_DIRS.contains(&name.as_ref()) && !keep.contains(&name.as_ref()) {
                    return false;
                }
                prune.as_ref().is_none_or(|f| !f(e.path()))
            })
            .build();
        Entries {
            inner,
            complete: true,
        }
    }

    /// Every regular file below the root, in walk order.
    pub fn files(self) -> impl Iterator<Item = PathBuf> {
        self.entries().filter(|e| !e.is_dir).map(|e| e.path)
    }
}

/// One directory or regular file the walk reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub is_dir: bool,
}

/// The walk in progress. Unreadable directories are passed over;
/// [`Entries::complete`] says whether any were.
pub struct Entries {
    inner: ignore::Walk,
    complete: bool,
}

impl Entries {
    /// False once a directory or entry could not be read: what the walk did
    /// not see may be there, so an absence is no longer evidence.
    pub fn complete(&self) -> bool {
        self.complete
    }
}

impl Iterator for Entries {
    type Item = Entry;

    fn next(&mut self) -> Option<Entry> {
        loop {
            let entry = match self.inner.next()? {
                Ok(e) => e,
                Err(err) => {
                    // A malformed ignore file is not a hole in the walk; an
                    // I/O failure is.
                    if err.io_error().is_some() {
                        self.complete = false;
                    }
                    continue;
                }
            };
            if entry.depth() == 0 {
                continue;
            }
            let Some(ft) = entry.file_type() else {
                self.complete = false;
                continue;
            };
            if ft.is_dir() || ft.is_file() {
                return Some(Entry {
                    is_dir: ft.is_dir(),
                    path: entry.into_path(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn put(root: &Path, rel: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "x\n").unwrap();
    }

    fn rels(root: &Path) -> Vec<String> {
        files(root)
            .iter()
            .map(|p| {
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn skips_ignored_vendored_and_nested_worktrees_in_a_stable_order() {
        let tmp = tempfile::tempdir().unwrap();
        // A parent directory that only looks like a skipped name.
        let root = tmp.path().join("build").join("quillmark");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), "scratch/\nnotes.local\n").unwrap();
        put(&root, "src/ledger.c");
        put(&root, "notes.local");
        put(&root, "scratch/probe.c");
        // A git worktree checked out under the ignored directory.
        put(&root, "scratch/wt/main.c");
        fs::write(root.join("scratch/wt/.git"), "gitdir: /elsewhere\n").unwrap();
        put(&root, "vendor/thirdlib/lib.c");
        put(&root, "pkg/node_modules/dep/index.js");
        // Names that contain a skipped name but are not one.
        put(&root, "builder/plan.c");
        put(&root, "docs/vendor-notes.md");
        put(&root, "Zeta.md");
        put(&root, "alpha.md");

        let got = rels(&root);
        assert_eq!(
            got,
            [
                ".gitignore",
                "Zeta.md",
                "alpha.md",
                "builder/plan.c",
                "docs/vendor-notes.md",
                "src/ledger.c",
            ]
        );
        assert_eq!(got, rels(&root), "the order is stable");
    }

    #[test]
    fn outside_a_git_repository_no_ignore_file_applies() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join(".gitignore"), "scratch/\n").unwrap();
        put(root, "scratch/probe.c");
        put(root, "target/out.c");
        assert_eq!(rels(root), [".gitignore", "scratch/probe.c"]);
    }

    #[test]
    fn keep_and_prune_adjust_the_skip_list() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "vendor/a.yaml");
        put(root, "dist/b.yaml");
        put(root, "examples/c.yaml");
        let got: Vec<PathBuf> = walker(root)
            .keep(&["vendor"])
            .prune(|d| d.file_name().is_some_and(|n| n == "examples"))
            .files()
            .collect();
        assert_eq!(got, [root.join("vendor/a.yaml")]);
    }

    #[test]
    fn entries_report_directories_and_completeness() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "runbooks/db.md");
        let mut walk = walker(root).entries();
        let got: Vec<Entry> = walk.by_ref().collect();
        assert_eq!(
            got,
            [
                Entry {
                    path: root.join("runbooks"),
                    is_dir: true
                },
                Entry {
                    path: root.join("runbooks/db.md"),
                    is_dir: false
                },
            ]
        );
        assert!(walk.complete());
    }
}
