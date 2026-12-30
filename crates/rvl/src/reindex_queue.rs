//! ONE LIVE REINDEX AT A TIME PER INDEX.
//!
//! A cut hook scan starts a detached reindex every time, and a reindex runs
//! the language helpers before it ever waits on the index lock. A run of quick
//! commits used to start one reindex per commit, each with its own helpers
//! (rust-analyzer alone can hold gigabytes), all at once.
//!
//! A live reindex now first appends what it was asked to read to a queue
//! beside the index, then tries an exclusive lock on a lock file there. The
//! one that gets it reads the queue in batches until the queue is empty; one
//! that does not leaves its request queued for the holder and returns at once.
//! The lock is a file lock, so the OS releases it when its holder exits,
//! killed or not: nothing stale is left to clean up by hand.
//!
//! The holder drops a batch's lines from the queue only after the batch's
//! pass, so a holder that is killed mid-pass leaves the batch for the next.
//! After it releases the lock it looks at the queue once more: a request that
//! queued while it was unlocking found the lock still held and is counted on
//! it to read the request.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// The queue line that asks for the whole tree. Every other line is an
/// absolute path, so no file can be mistaken for it.
const WHOLE_TREE: &str = "*";

/// The lock file whose exclusive lock marks the one running reindex.
pub(crate) fn lock_path(index_dir: &Path) -> PathBuf {
    index_dir.join("reindex.lock")
}

/// The requested files the running reindex has not yet read.
pub(crate) fn queue_path(index_dir: &Path) -> PathBuf {
    index_dir.join("reindex.queue")
}

/// How a request ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// This process held the lock and ran at least one pass.
    Ran,
    /// Another reindex held the lock; it reads this request's `n` file(s)
    /// (0: the whole tree) before it exits.
    Queued(usize),
}

/// Queue `files` (`None`: the whole tree) for the index under `index_dir`
/// and, if no other reindex is running there, run `pass` over the queue in
/// batches until it is empty. `pass` gets each batch deduplicated, `None`
/// when any request in it asked for the whole tree.
///
/// A lock that cannot be taken for any reason but "another reindex holds it"
/// is an error: running without it is what this exists to prevent.
pub(crate) fn run(
    index_dir: &Path,
    files: Option<&[PathBuf]>,
    mut pass: impl FnMut(Option<Vec<PathBuf>>) -> anyhow::Result<()>,
) -> anyhow::Result<Outcome> {
    std::fs::create_dir_all(index_dir)
        .with_context(|| format!("creating the index directory {}", index_dir.display()))?;
    let queue = queue_path(index_dir);
    let lines: Vec<String> = match files {
        None => vec![WHOLE_TREE.to_string()],
        Some(files) => files
            .iter()
            .map(|f| f.to_string_lossy().into_owned())
            .collect(),
    };
    append(&queue, &lines)?;

    let mut ran = false;
    loop {
        let lock = lock_path(index_dir);
        let guard = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock)
            .with_context(|| format!("opening the reindex lock {}", lock.display()))?;
        match guard.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) if ran => return Ok(Outcome::Ran),
            Err(TryLockError::WouldBlock) => {
                return Ok(Outcome::Queued(files.map_or(0, <[PathBuf]>::len)));
            }
            Err(TryLockError::Error(e)) => {
                return Err(e)
                    .with_context(|| format!("taking the reindex lock {}", lock.display()));
            }
        }
        loop {
            let batch = read(&queue)?;
            if batch.is_empty() {
                break;
            }
            let result = pass(to_request(&batch));
            // Dropped whether or not the pass succeeded: a batch that fails
            // fails again, and must not wedge every later request behind it.
            drop_front(&queue, batch.len())?;
            result?;
            ran = true;
        }
        drop(guard);
        if read(&queue)?.is_empty() {
            return Ok(Outcome::Ran);
        }
    }
}

/// The lines of a batch as one pass's request.
fn to_request(batch: &[String]) -> Option<Vec<PathBuf>> {
    if batch.iter().any(|l| l == WHOLE_TREE) {
        return None;
    }
    let unique: BTreeSet<&String> = batch.iter().collect();
    Some(unique.into_iter().map(PathBuf::from).collect())
}

/// Open the queue and hold its own lock for one short read or write. This
/// lock is never held across a pass, only across the file operation itself.
fn open_locked(queue: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(queue)
        .with_context(|| format!("opening the reindex queue {}", queue.display()))?;
    file.lock()
        .with_context(|| format!("locking the reindex queue {}", queue.display()))?;
    Ok(file)
}

fn append(queue: &Path, lines: &[String]) -> anyhow::Result<()> {
    let mut file = open_locked(queue)?;
    file.seek(SeekFrom::End(0))?;
    let mut text = String::new();
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    file.write_all(text.as_bytes())
        .with_context(|| format!("writing the reindex queue {}", queue.display()))?;
    Ok(())
}

fn read_lines(file: &mut File) -> anyhow::Result<Vec<String>> {
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn read(queue: &Path) -> anyhow::Result<Vec<String>> {
    read_lines(&mut open_locked(queue)?)
}

/// Remove the first `n` lines, the batch a pass just read. Lines queued
/// during the pass were appended after them and stay.
fn drop_front(queue: &Path, n: usize) -> anyhow::Result<()> {
    let mut file = open_locked(queue)?;
    let rest: Vec<String> = read_lines(&mut file)?.into_iter().skip(n).collect();
    let mut text = String::new();
    for line in &rest {
        text.push_str(line);
        text.push('\n');
    }
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("rewriting the reindex queue {}", queue.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_while_the_lock_is_held_is_queued_and_read_by_the_holder() {
        let dir = tempfile::tempdir().unwrap();
        let index = dir.path().join("index");
        let mut seen = Vec::new();
        let outcome = run(&index, Some(&[PathBuf::from("/r/a.go")]), |batch| {
            // A second request arrives while this pass holds the lock.
            if seen.is_empty() {
                let queued = run(&index, Some(&[PathBuf::from("/r/b.go")]), |_| {
                    panic!("a second reindex ran while the first held the lock")
                })
                .unwrap();
                assert_eq!(queued, Outcome::Queued(1));
            }
            seen.push(batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(outcome, Outcome::Ran);
        assert_eq!(
            seen,
            vec![
                Some(vec![PathBuf::from("/r/a.go")]),
                Some(vec![PathBuf::from("/r/b.go")])
            ]
        );
        assert!(read(&queue_path(&index)).unwrap().is_empty());
    }

    #[test]
    fn a_batch_is_deduplicated_and_a_whole_tree_request_wins() {
        let a = "/r/a.go".to_string();
        assert_eq!(
            to_request(&[a.clone(), a.clone()]),
            Some(vec![PathBuf::from(&a)])
        );
        assert_eq!(to_request(&[a, WHOLE_TREE.to_string()]), None);
    }

    #[test]
    fn a_failed_pass_drops_its_batch_and_reports_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let index = dir.path().join("index");
        let err = run(&index, Some(&[PathBuf::from("/r/a.go")]), |_| {
            anyhow::bail!("helper broke")
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("helper broke"));
        assert!(read(&queue_path(&index)).unwrap().is_empty());
    }

    #[test]
    fn a_lock_that_cannot_be_opened_is_an_error_not_a_run_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let index = dir.path().join("index");
        std::fs::create_dir_all(lock_path(&index)).unwrap();
        let err = run(&index, None, |_| panic!("ran without the lock")).unwrap_err();
        assert!(format!("{err:#}").contains("reindex lock"), "{err:#}");
    }
}
