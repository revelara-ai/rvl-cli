//! The one way `rvl` runs a child it waits on: a retriever helper or the
//! user's coding agent.
//!
//! `Command::output()` has no timeout, so a helper that hangs hangs the scan,
//! and a CI job with it. The budgets above it (`run_with_budget`) could only
//! stop WAITING: the worker thread was abandoned and the child kept running.
//! [`run`] owns both halves instead:
//!
//! * The child starts in its OWN process group (unix), so a timeout kills
//!   everything it started, not just the process rvl knows the pid of: a
//!   `node`/`java`/`python3` helper and whatever it forked share the group.
//! * At the deadline the whole group gets `SIGKILL` and the child is reaped,
//!   so no orphan and no zombie survives the call.
//! * The group is killed after a NORMAL exit too: a straggler that outlives
//!   its leader would otherwise hold the output pipes open and wedge the read.
//! * A process group no longer receives the terminal's Ctrl-C, so while a
//!   group is live rvl forwards `SIGINT`/`SIGTERM`/`SIGHUP` to it as a kill
//!   before dying of the signal itself. Without that, interrupting a scan
//!   would leave its helpers running.
//! * A [`Scope`] entered on a thread owns every group [`run`] starts there.
//!   Cancelling it kills them all, refuses new ones, and waits until each is
//!   reaped, so the budget that cancels a pass can stop waiting on the pass
//!   without leaving its helpers behind.

use std::io::Read;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How a bounded child ended.
#[derive(Debug)]
pub enum Ran {
    /// It exited on its own; its full output.
    Exited(Output),
    /// The deadline passed first. Its process group was killed and reaped.
    TimedOut,
}

/// Run `cmd` to completion, or until `deadline`. stdin is closed; stdout and
/// stderr are captured, the same as `Command::output()`. `None` waits forever,
/// still in its own process group.
///
/// Inside a cancelled [`Scope`] nothing starts and the call reports
/// `TimedOut`, as it does for a child the cancel killed.
pub fn run(cmd: &mut Command, deadline: Option<Instant>) -> std::io::Result<Ran> {
    let scope = Scope::current();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        signals::install();
    }
    let (mut child, mut tracked) = match &scope {
        Some(s) => match s.spawn(cmd)? {
            Some((child, tracked)) => (child, Some(tracked)),
            None => return Ok(Ran::TimedOut),
        },
        None => (cmd.spawn()?, None),
    };
    #[cfg(unix)]
    let _live = signals::Live::register(child.id());
    let (tx, rx) = std::sync::mpsc::channel();
    drain(child.stdout.take(), 0, tx.clone());
    drain(child.stderr.take(), 1, tx);
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        let now = Instant::now();
        if deadline.is_some_and(|d| now >= d) || scope.as_ref().is_some_and(Scope::cancelled) {
            break None;
        }
        let left = deadline.map_or(pause, |d| d - now);
        std::thread::sleep(pause.min(left));
        pause = (pause * 2).min(Duration::from_millis(50));
    };
    // After a normal exit this reaches whatever the leader left in its group.
    // The group id cannot have been reused while any member is alive, and
    // with none alive there is nothing to hit but a pid the kernel would have
    // to recycle as a new group leader within microseconds.
    kill_group(&mut child);
    // A leader the cancel killed may have been reaped as an exit above; what
    // it printed is not an answer.
    let status = status.filter(|_| !scope.as_ref().is_some_and(Scope::cancelled));
    let Some(status) = status else {
        let reaped = child.wait();
        // Reaped (or beyond reaping): the scope may stop waiting on it.
        drop(tracked.take());
        reaped?;
        // The readers end on their own once the group's pipes close; nobody
        // needs what they hold.
        return Ok(Ran::TimedOut);
    };
    // The leader is reaped and its group killed; the reads below wait only on
    // pipes, which no cancel needs to wait for.
    drop(tracked.take());
    let mut streams = [Vec::new(), Vec::new()];
    for _ in 0..streams.len() {
        let got = match deadline {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx
                .recv()
                .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
        };
        match got {
            Ok((i, bytes)) => streams[i] = bytes,
            // A descendant that left the group still holds a pipe open: the
            // deadline bounds the read as it bounds the run.
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Ok(Ran::TimedOut),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let [stdout, stderr] = streams;
    Ok(Ran::Exited(Output {
        status,
        stdout,
        stderr,
    }))
}

/// How long [`Scope::cancel`] waits for the groups it killed to be reaped.
/// A killed leader is reaped on the next poll of [`run`], 50 ms at most, so
/// this is reached only by a machine too loaded to schedule the poll.
pub const CANCEL_REAP_BOUND: Duration = Duration::from_secs(5);

/// The process groups [`run`] started on the threads that entered this scope.
/// Cloning shares it.
#[derive(Clone, Default)]
pub struct Scope(Arc<ScopeState>);

#[derive(Default)]
struct ScopeState {
    groups: Mutex<Groups>,
    reaped: Condvar,
}

#[derive(Default)]
struct Groups {
    cancelled: bool,
    /// Group ids started and not yet reaped.
    live: Vec<u32>,
}

thread_local! {
    static CURRENT: std::cell::RefCell<Option<Scope>> = const { std::cell::RefCell::new(None) };
}

impl Scope {
    pub fn new() -> Scope {
        Scope::default()
    }

    /// Make this the scope of every [`run`] on the calling thread until the
    /// guard drops.
    pub fn enter(&self) -> Entered {
        let previous = CURRENT.with(|c| c.replace(Some(self.clone())));
        Entered(previous)
    }

    fn current() -> Option<Scope> {
        CURRENT.with(|c| c.borrow().clone())
    }

    fn groups(&self) -> std::sync::MutexGuard<'_, Groups> {
        // A panic while holding the lock leaves the list itself intact.
        self.0.groups.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn cancelled(&self) -> bool {
        self.groups().cancelled
    }

    /// Start `cmd` and record its group, or start nothing once cancelled.
    /// The lock is held across the spawn, so a cancel either sees the new
    /// group and kills it or comes first and stops it starting.
    fn spawn(&self, cmd: &mut Command) -> std::io::Result<Option<(Child, Tracked)>> {
        let mut g = self.groups();
        if g.cancelled {
            return Ok(None);
        }
        let child = cmd.spawn()?;
        g.live.push(child.id());
        let tracked = Tracked {
            scope: self.clone(),
            pgid: child.id(),
        };
        Ok(Some((child, tracked)))
    }

    /// Kill every live group, refuse new ones, and wait up to `bound` for each
    /// to be reaped. True when none is left.
    pub fn cancel(&self, bound: Duration) -> bool {
        let until = Instant::now() + bound;
        let mut g = self.groups();
        g.cancelled = true;
        for &pgid in &g.live {
            kill_pgid(pgid);
        }
        while !g.live.is_empty() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            g = match self.0.reaped.wait_timeout(g, left) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
        true
    }
}

/// Restores the thread's previous scope on drop.
pub struct Entered(Option<Scope>);

impl Drop for Entered {
    fn drop(&mut self) {
        let previous = self.0.take();
        CURRENT.with(|c| *c.borrow_mut() = previous);
    }
}

/// A group the scope waits on, released once it is reaped.
struct Tracked {
    scope: Scope,
    pgid: u32,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let mut g = self.scope.groups();
        g.live.retain(|&p| p != self.pgid);
        self.scope.0.reaped.notify_all();
    }
}

/// Read one pipe to its end on a thread, sending the bytes tagged with `slot`.
fn drain<R: Read + Send + 'static>(
    pipe: Option<R>,
    slot: usize,
    tx: std::sync::mpsc::Sender<(usize, Vec<u8>)>,
) {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = tx.send((slot, buf));
    });
}

#[cfg(unix)]
fn kill_group(child: &mut std::process::Child) {
    kill_pgid(child.id());
}

#[cfg(not(unix))]
fn kill_group(child: &mut std::process::Child) {
    let _ = child.kill();
}

/// Kill a whole group by id. The group id is its leader's pid; the leader is
/// not yet reaped, so the id cannot have been reused.
#[cfg(unix)]
fn kill_pgid(pgid: u32) {
    // SAFETY: plain syscall.
    unsafe {
        libc::killpg(pgid as libc::pid_t, libc::SIGKILL);
    }
}

/// Without process groups the cancel cannot reach the child from here; the
/// child's own poll sees the cancel and kills it.
#[cfg(not(unix))]
fn kill_pgid(_pgid: u32) {}

/// Killing live groups when rvl itself is interrupted.
#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicI32, Ordering};

    /// Live process groups. Fixed slots rather than a locked collection: the
    /// handler reads them, and a handler may not take a lock. Helpers run one
    /// at a time, so a handful of slots is plenty; a group that finds no free
    /// slot simply is not forwarded the signal.
    static LIVE: [AtomicI32; 16] = [const { AtomicI32::new(0) }; 16];

    const FORWARDED: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

    /// Install the handler once, for each signal that still has its default
    /// action. A signal the caller set to ignore (`nohup`) stays ignored.
    pub fn install() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            for sig in FORWARDED {
                // SAFETY: `on_signal` is async-signal-safe: atomics and
                // syscalls only.
                unsafe {
                    let previous = libc::signal(
                        sig,
                        on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
                    );
                    if previous != libc::SIG_DFL {
                        libc::signal(sig, previous);
                    }
                }
            }
        });
    }

    extern "C" fn on_signal(sig: libc::c_int) {
        for slot in &LIVE {
            let pgid = slot.load(Ordering::SeqCst);
            if pgid > 0 {
                // SAFETY: async-signal-safe syscalls.
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
        }
        // Then die of the signal as rvl would have without the handler.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    /// A registered live group, released on drop.
    pub struct Live(Option<usize>);

    impl Live {
        pub fn register(pid: u32) -> Live {
            let pgid = pid as i32;
            Live(LIVE.iter().position(|s| {
                s.compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            }))
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            if let Some(i) = self.0 {
                LIVE[i].store(0, Ordering::SeqCst);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.arg("-c").arg(script);
        c
    }

    /// Is `pid` gone? A killed orphan is a zombie until its new parent reaps
    /// it, and a zombie runs nothing, so it counts as gone. Polled briefly:
    /// the reparent and reap are not instant.
    fn gone(pid: i32) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let ps = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let stat = String::from_utf8_lossy(&ps.stdout).trim().to_string();
            if stat.is_empty() || stat.starts_with('Z') {
                return true;
            }
            if Instant::now() > until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_child_that_exits_returns_its_output() {
        let got = run(&mut sh("echo out; echo err >&2; exit 3"), None).unwrap();
        let Ran::Exited(o) = got else {
            panic!("must exit: {got:?}")
        };
        assert_eq!(o.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&o.stdout), "out\n");
        assert_eq!(String::from_utf8_lossy(&o.stderr), "err\n");
    }

    #[test]
    fn a_child_past_its_deadline_is_killed_with_everything_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        // The grandchild writes its pid, then both sleep far past the deadline.
        let script = format!("sleep 60 & echo $! > {}; wait", pidfile.display());
        let start = Instant::now();
        let got = run(
            &mut sh(&script),
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .unwrap();
        assert!(matches!(got, Ran::TimedOut), "{got:?}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        let grandchild: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            gone(grandchild),
            "the grandchild {grandchild} outlived the kill"
        );
    }

    #[test]
    fn a_cancelled_scope_starts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let scope = Scope::new();
        assert!(scope.cancel(CANCEL_REAP_BOUND), "nothing live to wait on");
        let _entered = scope.enter();
        let got = run(&mut sh(&format!("touch {}", marker.display())), None).unwrap();
        assert!(matches!(got, Ran::TimedOut), "{got:?}");
        assert!(!marker.exists(), "a cancelled scope started a child");
    }

    #[test]
    fn a_cancel_kills_and_reaps_a_running_child_before_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let scope = Scope::new();
        let worker_scope = scope.clone();
        let script = format!("echo $$ > {}; exec sleep 60", pidfile.display());
        let worker = std::thread::spawn(move || {
            let _entered = worker_scope.enter();
            run(&mut sh(&script), None).unwrap()
        });
        let until = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(&pidfile).map_or(true, |s| !s.ends_with('\n')) {
            assert!(Instant::now() < until, "the child never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let leader: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(scope.cancel(CANCEL_REAP_BOUND), "the child was not reaped");
        // Reaped, not just signalled: the pid names no process at all.
        // SAFETY: plain syscall; signal 0 only checks.
        let alive = unsafe { libc::kill(leader, 0) } == 0;
        assert!(
            !alive,
            "the leader {leader} is still a process after the cancel"
        );
        let got = worker.join().unwrap();
        assert!(matches!(got, Ran::TimedOut), "{got:?}");
    }

    #[test]
    fn a_straggler_does_not_outlive_a_leader_that_exited() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!(
            "sleep 60 >/dev/null 2>&1 & echo $! > {}; echo done",
            pidfile.display()
        );
        let got = run(
            &mut sh(&script),
            Some(Instant::now() + Duration::from_secs(30)),
        )
        .unwrap();
        assert!(matches!(got, Ran::Exited(_)), "{got:?}");
        let straggler: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            gone(straggler),
            "the straggler {straggler} outlived its leader"
        );
    }
}
