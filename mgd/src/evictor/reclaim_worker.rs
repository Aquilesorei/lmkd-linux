//! The only thread that writes `memory.reclaim`.
//!
//! The write blocks until the kernel has reclaimed the amount: seconds, sometimes
//! more than twenty. The evictor therefore only queues a request and keeps cycling.
//! Requests run one at a time, in steps; everything that made a request legitimate
//! is checked again before each step. No shared lock is held during a write, so a
//! focus change resumes its application without waiting for the step to end.
use std::collections::VecDeque;
use std::io;
use std::sync::{Condvar, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::{Kb, Pid};

use super::cgroup_guard::{self, Change, Validated};
use crate::behavior::Advice;
use crate::monitor::meminfo::MemInfo;
use crate::monitor::psi::PressureLevel;

const STEP: u64 = 64 << 20;
const MAX_QUEUED: usize = 8;
/// Requests one early or idle pass may queue.
pub(super) const MAX_PER_PASS: usize = 3;
/// A request that waited this long was decided on a state that is gone.
const MAX_WAIT: Duration = Duration::from_secs(30);
/// Without a finished step for this long, the pending amount is not counted on.
const CREDIT_STALE: Duration = Duration::from_secs(10);
/// The rest pays for the compressed copy, which stays in RAM.
const CREDIT_PCT: u64 = 75;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Source {
    Early,
    Idle,
    PostFreeze,
    Spike,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Idle => "idle",
            Self::PostFreeze => "post_freeze",
            Self::Spike => "spike",
        }
    }
    fn log_action(self) -> LogAction {
        match self {
            Self::Early | Self::Idle => LogAction::EarlyReclaim,
            Self::PostFreeze | Self::Spike => LogAction::FreezeReclaim,
        }
    }
}

pub(crate) struct Request {
    pub pid: Pid,
    pub start: Option<u64>,
    pub name: String,
    pub cgroup: String,
    pub bytes: u64,
    pub source: Source,
    /// What Assist would have answered (observe mode; recorded, never obeyed).
    pub advice: Option<Advice>,
}

struct Job {
    req: Request,
    /// What the eligibility check saw, kept for every step of this request.
    leaf: Validated,
    queued: Instant,
}

/// Why a request ended.
#[derive(Debug, PartialEq)]
pub(super) enum Stop {
    Done,
    Leaf(Change),
    NotLeaf,
    SwapFull,
    /// Post-freeze only: enough RAM is available again.
    RamSufficient,
    /// Early and idle only: the pressure level they belong to is over.
    PressureChanged,
    /// The process was stopped for this reclaim and runs again.
    Resumed,
    /// EAGAIN: the kernel reclaimed less than the step.
    Partial,
    Refused,
    Expired,
    Shutdown,
    Failed(String),
}

impl Stop {
    fn label(&self) -> &str {
        match self {
            Self::Done => "done",
            Self::Leaf(c) => c.as_str(),
            Self::NotLeaf => "not a leaf cgroup",
            Self::SwapFull => "swap too full",
            Self::RamSufficient => "RAM sufficient",
            Self::PressureChanged => "pressure level changed",
            Self::Resumed => "process resumed",
            Self::Partial => "kernel reclaimed less than asked",
            Self::Refused => "refused by the kernel",
            Self::Expired => "waited too long",
            Self::Shutdown => "daemon shutdown",
            Self::Failed(e) => e,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Submit {
    Queued,
    Duplicate,
    Full,
    Closed,
}

/// The system as the worker sees it; tests replace it with a slow or changing one.
trait Host {
    fn check(&self, job: &Job, first: bool) -> Result<(), Stop>;
    fn write(&self, job: &Job, bytes: u64) -> Result<(), Stop>;
    /// Current memory of the cgroup, in bytes.
    fn usage(&self, cgroup: &str) -> Option<u64>;
    fn stopping(&self) -> bool;
    /// Wraps a whole request, so that its steps are observed as one.
    /// `steps` returns whether anything was written, and the result.
    fn tracked(&self, _job: &Job, steps: &mut dyn FnMut() -> (bool, io::Result<()>)) {
        let _ = steps();
    }
}

struct Running {
    cgroup: String,
    left: u64,
}

struct State {
    queue: VecDeque<Job>,
    running: Option<Running>,
    /// Last time a request started or a step ended.
    progress: Instant,
    closed: bool,
    /// Cgroups whose idle timers restart, and when.
    idle_done: Vec<(String, Instant)>,
    finished: u64,
    new_member: u64,
}

pub(super) struct Worker {
    state: Mutex<State>,
    wake: Condvar,
}

static WORKER: LazyLock<Worker> = LazyLock::new(Worker::new);

/// What one request achieved.
struct Report {
    /// Writes the kernel carried out, fully or in part.
    steps: u32,
    asked: u64,
    freed: u64,
    took: Duration,
    stop: Stop,
}

impl Worker {
    fn new() -> Self {
        Self {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                running: None,
                progress: Instant::now(),
                closed: false,
                idle_done: Vec::new(),
                finished: 0,
                new_member: 0,
            }),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn submit(&self, req: Request, leaf: Validated) -> Submit {
        let mut st = self.lock();
        if st.closed {
            return Submit::Closed;
        }
        if st.running.as_ref().is_some_and(|r| r.cgroup == req.cgroup)
            || st.queue.iter().any(|j| j.req.cgroup == req.cgroup)
        {
            return Submit::Duplicate;
        }
        if st.queue.len() >= MAX_QUEUED {
            return Submit::Full;
        }
        let now = Instant::now();
        if st.running.is_none() && st.queue.is_empty() {
            st.progress = now;
        }
        st.queue.push_back(Job {
            req,
            leaf,
            queued: now,
        });
        self.wake.notify_one();
        Submit::Queued
    }

    /// RAM the pending requests should still free, for the planner. Nothing at
    /// Critical and above, where the evictor acts on what is really available.
    fn credit(&self, level: PressureLevel, now: Instant) -> Kb {
        let st = self.lock();
        if level >= PressureLevel::Critical || now.duration_since(st.progress) > CREDIT_STALE {
            return Kb(0);
        }
        let left = st.running.as_ref().map_or(0, |r| r.left)
            + st.queue.iter().map(|j| j.req.bytes).sum::<u64>();
        Kb(left / 1024 * CREDIT_PCT / 100)
    }

    fn run(&self, host: &impl Host, log: &Logger) {
        while let Some(job) = self.next(host) {
            let report = self.process(&job, host);
            self.finish(&job, &report, log);
        }
    }

    /// The next request, or `None` once the daemon stops.
    fn next(&self, host: &impl Host) -> Option<Job> {
        let mut st = self.lock();
        loop {
            if host.stopping() {
                st.closed = true;
                if !st.queue.is_empty() {
                    mgd_common::sync_print!(
                        "[reclaim] {} queued requests dropped: daemon shutdown",
                        st.queue.len()
                    );
                    st.queue.clear();
                }
                return None;
            }
            if let Some(job) = st.queue.pop_front() {
                st.progress = Instant::now();
                st.running = Some(Running {
                    cgroup: job.req.cgroup.clone(),
                    left: job.req.bytes,
                });
                return Some(job);
            }
            // Slices: shutdown is not signalled through this condvar.
            st = self
                .wake
                .wait_timeout(st, Duration::from_millis(250))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn process(&self, job: &Job, host: &impl Host) -> Report {
        let began = Instant::now();
        let mut r = Report {
            steps: 0,
            asked: 0,
            freed: 0,
            took: Duration::ZERO,
            stop: Stop::Expired,
        };
        if job.queued.elapsed() <= MAX_WAIT {
            host.tracked(job, &mut || {
                r.stop = self.steps(job, host, &mut r.steps, &mut r.asked, &mut r.freed);
                let result = match &r.stop {
                    Stop::Done => Ok(()),
                    Stop::Partial => Err(io::ErrorKind::WouldBlock.into()),
                    Stop::Refused => Err(io::ErrorKind::PermissionDenied.into()),
                    _ => Err(io::ErrorKind::Interrupted.into()),
                };
                (r.steps > 0, result)
            });
        }
        r.took = began.elapsed();
        r
    }

    fn steps(
        &self,
        job: &Job,
        host: &impl Host,
        steps: &mut u32,
        asked: &mut u64,
        freed: &mut u64,
    ) -> Stop {
        let total = job.req.bytes;
        while *asked < total {
            if host.stopping() {
                return Stop::Shutdown;
            }
            if let Err(stop) = host.check(job, *steps == 0) {
                return stop;
            }
            let size = STEP.min(total - *asked);
            let before = host.usage(&job.req.cgroup);
            let t = Instant::now();
            let result = host.write(job, size);
            let took = t.elapsed();
            let gain = before
                .zip(host.usage(&job.req.cgroup))
                .map_or(0, |(b, a)| b.saturating_sub(a));
            let partial = match result {
                Ok(()) => false,
                Err(Stop::Partial) => true,
                Err(stop) => return stop, // nothing was reclaimed
            };
            *steps += 1;
            *asked += size;
            *freed += gain;
            {
                let mut st = self.lock();
                st.progress = Instant::now();
                if let Some(r) = st.running.as_mut() {
                    r.left = total - *asked;
                }
            }
            mgd_common::sync_print!(
                "[reclaim] step {} {} (PID {}): asked {}MB, freed {}MB in {:.2}s",
                steps,
                job.req.name,
                job.req.pid,
                mb(size),
                mb(gain),
                took.as_secs_f64()
            );
            if partial {
                return Stop::Partial;
            }
        }
        Stop::Done
    }

    fn finish(&self, job: &Job, r: &Report, log: &Logger) {
        let req = &job.req;
        let acted = r.steps > 0;
        let new_member = {
            let mut st = self.lock();
            st.running = None;
            st.finished += 1;
            // A refusal restarts the timers too: the target must not come back at once.
            if req.source == Source::Idle && (acted || r.stop == Stop::Refused) {
                if st.idle_done.len() >= 64 {
                    st.idle_done.remove(0);
                }
                st.idle_done.push((req.cgroup.clone(), Instant::now()));
            }
            (r.stop == Stop::Leaf(Change::NewMember)).then(|| {
                st.new_member += 1;
                (st.new_member, st.finished)
            })
        };
        let line = format!(
            "{} reclaim: asked {} of {}MB in {} steps, freed {}MB in {:.2}s, stop: {}",
            req.source.as_str(),
            mb(r.asked),
            mb(req.bytes),
            r.steps,
            mb(r.freed),
            r.took.as_secs_f64(),
            r.stop.label()
        );
        mgd_common::sync_print!("[reclaim] {} (PID {}): {line}", req.name, req.pid);
        // Its own line, to measure how often browsers cut their reclaim short.
        if let Some((n, of)) = new_member {
            mgd_common::sync_print!(
                "[reclaim] stopped by a new member: {n} of {of} requests since start"
            );
        }
        log.log(
            req.source.log_action(),
            req.pid,
            &req.name,
            mb(r.freed) as f64,
            &line,
        );
        if acted {
            match req.source {
                Source::Idle => super::idle_reclaim::note_reclaimed(),
                Source::PostFreeze => crate::metrics::count_reclaim(),
                Source::Early | Source::Spike => {}
            }
        }
    }
}

fn mb(bytes: u64) -> u64 {
    bytes >> 20
}

/// Queue a request for a leaf that `cgroup_guard::leaf_members_allow` just accepted.
/// `Ok(false)`: not queued (already pending, recently refused, swap or queue full).
pub(crate) fn request(req: Request) -> io::Result<bool> {
    crate::policy::require_apply("memory.reclaim")?;
    if req.bytes == 0
        || matches!(req.cgroup.as_str(), "" | "/")
        || crate::behavior::denied::check(&req.cgroup) == crate::behavior::denied::Verdict::Avoid
    {
        return Ok(false);
    }
    // Not queued at all, or its bytes would be counted on for nothing.
    if !crate::monitor::meminfo::try_read_meminfo()
        .is_some_and(|m| super::reclaim_primitive::swap_leaves_room(&m))
    {
        return Ok(false);
    }
    let Some(leaf) = cgroup_guard::take_validated(&req.cgroup) else {
        return Ok(false);
    };
    let (pid, name) = (req.pid, req.name.clone());
    let result = WORKER.submit(req, leaf);
    if result == Submit::Full {
        mgd_common::sync_print!("[reclaim] {name} (PID {pid}): not queued, the queue is full");
    }
    Ok(result == Submit::Queued)
}

pub(super) fn credit(level: PressureLevel) -> Kb {
    WORKER.credit(level, Instant::now())
}

/// Cgroups of idle requests that ended since the last call.
pub(super) fn take_idle_done() -> Vec<(String, Instant)> {
    std::mem::take(&mut WORKER.lock().idle_done)
}

/// Thread body. Started from `main`, not from the evictor: a thread inherits its
/// creator's scheduling policy, and the evictor runs with a real-time one.
pub(crate) fn run(log: &Logger) {
    WORKER.run(&System, log);
}

struct System;

impl Host for System {
    fn check(&self, job: &Job, first: bool) -> Result<(), Stop> {
        let req = &job.req;
        let cfg = crate::config::get();
        cgroup_guard::verify(&cfg, &job.leaf, &req.cgroup).map_err(Stop::Leaf)?;
        let Some(mem) = crate::monitor::meminfo::try_read_meminfo() else {
            return Err(Stop::Failed("memory state unreadable".into()));
        };
        still_wanted(
            req.source,
            crate::pressure_state::level(),
            &mem,
            cfg.target_available_pct,
            cfg.idle_reclaim_max_swap_occupancy_pct,
        )?;
        // Not before the first step: the stop just sent may not have taken effect.
        if matches!(req.source, Source::PostFreeze | Source::Spike)
            && !first
            && !crate::executor::checkpoint::is_stopped(req.pid, req.start)
        {
            return Err(Stop::Resumed);
        }
        Ok(())
    }

    fn write(&self, job: &Job, bytes: u64) -> Result<(), Stop> {
        crate::pressure_state::note_intervention();
        super::reclaim_primitive::write_step(&job.req.cgroup, bytes)
    }

    fn usage(&self, cgroup: &str) -> Option<u64> {
        std::fs::read_to_string(crate::throttle::cgroup_sysfs_path(cgroup, "memory.current"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn stopping(&self) -> bool {
        crate::lifecycle::should_shutdown()
    }

    fn tracked(&self, job: &Job, steps: &mut dyn FnMut() -> (bool, io::Result<()>)) {
        let req = &job.req;
        let _ = crate::behavior::track(
            &req.cgroup,
            req.bytes,
            req.source.as_str(),
            req.advice,
            steps,
        );
    }
}

/// Pure: do the conditions that led to this request still hold?
fn still_wanted(
    source: Source,
    level: PressureLevel,
    mem: &MemInfo,
    target_available_pct: f64,
    idle_max_swap_pct: f64,
) -> Result<(), Stop> {
    if !super::reclaim_primitive::swap_leaves_room(mem) {
        return Err(Stop::SwapFull);
    }
    match source {
        Source::PostFreeze => {
            let missing = crate::engine::decision::calculate_ram_deficit_kb(
                mem.available_kb,
                mem.total_kb,
                target_available_pct,
            );
            if missing <= 0 {
                return Err(Stop::RamSufficient);
            }
        }
        Source::Early if level != PressureLevel::Elevated => return Err(Stop::PressureChanged),
        Source::Idle if level != PressureLevel::Normal => return Err(Stop::PressureChanged),
        Source::Idle if !super::idle_reclaim::swap_allows(mem, idle_max_swap_pct) => {
            return Err(Stop::SwapFull);
        }
        Source::Early | Source::Idle | Source::Spike => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, mpsc};

    fn req(cgroup: &str, mb: u64, source: Source) -> Request {
        Request {
            pid: Pid(1),
            start: Some(1),
            name: "app".into(),
            cgroup: cgroup.into(),
            bytes: mb << 20,
            source,
            advice: None,
        }
    }

    /// Every write reports itself, then lasts until the test allows it to end.
    struct SlowHost {
        started: mpsc::Sender<u64>,
        release: Mutex<mpsc::Receiver<()>>,
        focused: AtomicBool,
        stopping: AtomicBool,
        written: AtomicU64,
    }

    impl Host for SlowHost {
        fn check(&self, _: &Job, _: bool) -> Result<(), Stop> {
            if self.focused.load(Ordering::SeqCst) {
                return Err(Stop::Leaf(Change::Foreground));
            }
            Ok(())
        }
        fn write(&self, _: &Job, bytes: u64) -> Result<(), Stop> {
            self.started.send(bytes).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            self.written.fetch_add(bytes, Ordering::SeqCst);
            Ok(())
        }
        fn usage(&self, _: &str) -> Option<u64> {
            Some((1 << 30) - self.written.load(Ordering::SeqCst))
        }
        fn stopping(&self) -> bool {
            self.stopping.load(Ordering::SeqCst)
        }
    }

    struct Fixture {
        worker: Arc<Worker>,
        host: Arc<SlowHost>,
        started: mpsc::Receiver<u64>,
        release: mpsc::Sender<()>,
        thread: std::thread::JoinHandle<()>,
    }

    impl Fixture {
        fn new() -> Self {
            let (started_tx, started) = mpsc::channel();
            let (release, release_rx) = mpsc::channel();
            let worker = Arc::new(Worker::new());
            let host = Arc::new(SlowHost {
                started: started_tx,
                release: Mutex::new(release_rx),
                focused: AtomicBool::new(false),
                stopping: AtomicBool::new(false),
                written: AtomicU64::new(0),
            });
            let (w, h) = (worker.clone(), host.clone());
            let thread = std::thread::spawn(move || w.run(&*h, &Logger::null()));
            Self {
                worker,
                host,
                started,
                release,
                thread,
            }
        }
        fn submit(&self, r: Request) -> Submit {
            self.worker.submit(r, Validated::for_test(1, &[1]))
        }
        fn next_write(&self) -> u64 {
            self.started.recv_timeout(Duration::from_secs(10)).unwrap()
        }
        fn wait_idle(&self) {
            let end = Instant::now() + Duration::from_secs(10);
            while self.worker.lock().running.is_some() {
                assert!(Instant::now() < end, "worker still busy");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        fn stop(self) -> Arc<SlowHost> {
            self.host.stopping.store(true, Ordering::SeqCst);
            self.thread.join().unwrap();
            self.host
        }
    }

    #[test]
    fn steps_add_up_to_exactly_the_request() {
        let f = Fixture::new();
        assert_eq!(f.submit(req("/a", 150, Source::Idle)), Submit::Queued);
        let mut sizes = vec![];
        for _ in 0..3 {
            sizes.push(f.next_write() >> 20);
            f.release.send(()).unwrap();
        }
        assert_eq!(sizes, [64, 64, 22]);
        f.wait_idle();
        assert!(f.started.try_recv().is_err());
        assert_eq!(f.worker.lock().idle_done.len(), 1, "idle timers restart");
        f.stop();
    }

    /// A write that never ends must not delay the planner, and must not keep it
    /// from killing at Critical.
    #[test]
    fn a_blocked_reclaim_leaves_the_evictor_free() {
        use crate::engine::decision::{Action, plan_with_frozen};
        let f = Fixture::new();
        f.submit(req("/a", 1024, Source::PostFreeze));
        f.next_write(); // blocked from here on
        let began = Instant::now();
        assert_eq!(
            f.submit(req("/b", 1024, Source::PostFreeze)),
            Submit::Queued
        );
        assert_eq!(f.submit(req("/a", 64, Source::Idle)), Submit::Duplicate);
        assert_eq!(f.submit(req("/b", 64, Source::Idle)), Submit::Duplicate);

        let elevated = f.worker.credit(PressureLevel::Elevated, Instant::now());
        assert_eq!(elevated, Kb(1536 * 1024), "75% of both requests");
        let critical = f.worker.credit(PressureLevel::Critical, Instant::now());
        assert_eq!(critical, Kb(0));
        let later = Instant::now() + CREDIT_STALE + Duration::from_secs(1);
        assert_eq!(f.worker.credit(PressureLevel::High, later), Kb(0));

        // 1 GB short of the target: covered by the reclaim, unless it is critical.
        let mut cfg = crate::config::test_config();
        cfg.target_available_pct = 20.0;
        cfg.default_priority = 90;
        let victim = crate::monitor::process::Process {
            pid: Pid(4_000_001),
            name: "zz-expendable-worker".into(),
            exe_basename: None,
            rss_kb: Kb(3 << 20),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: None,
            cpu_pct: 0.0,
            majflt: 0,
            start: Some(1),
            cmdline: String::new(),
        };
        let total = Kb(16 << 20);
        let available = Kb(total.0 / 5 - (1 << 20));
        let plan = |level, credit: Kb| {
            plan_with_frozen(
                &level,
                &[&victim],
                available + credit,
                total,
                false,
                &cfg,
                Kb(0),
            )
        };
        assert!(plan(PressureLevel::Elevated, elevated).is_empty());
        assert!(!plan(PressureLevel::Elevated, Kb(0)).is_empty());
        let urgent = plan(PressureLevel::Emergency, critical);
        assert!(urgent.iter().any(|d| d.action != Action::Freeze));
        assert!(began.elapsed() < Duration::from_secs(1));

        f.host.focused.store(true, Ordering::SeqCst);
        f.release.send(()).unwrap();
        f.stop();
    }

    #[test]
    fn focus_during_a_step_cancels_the_following_ones() {
        let f = Fixture::new();
        f.submit(req("/a", 640, Source::PostFreeze));
        f.next_write();
        f.host.focused.store(true, Ordering::SeqCst);
        f.release.send(()).unwrap();
        f.wait_idle();
        let host = f.stop();
        assert_eq!(host.written.load(Ordering::SeqCst), STEP);
    }

    #[test]
    fn shutdown_during_a_step_ends_the_worker_after_it() {
        let f = Fixture::new();
        f.submit(req("/a", 640, Source::PostFreeze));
        f.submit(req("/b", 640, Source::PostFreeze));
        f.next_write();
        f.host.stopping.store(true, Ordering::SeqCst);
        f.release.send(()).unwrap();
        let worker = f.worker.clone();
        let host = f.stop();
        assert_eq!(host.written.load(Ordering::SeqCst), STEP);
        assert!(worker.lock().queue.is_empty());
        let late = worker.submit(req("/c", 64, Source::Idle), Validated::for_test(1, &[1]));
        assert_eq!(late, Submit::Closed);
    }

    #[test]
    fn the_queue_is_bounded_and_old_requests_expire() {
        let f = Fixture::new();
        f.submit(req("/running", 64, Source::Early));
        f.next_write();
        for i in 0..MAX_QUEUED {
            let r = req(&format!("/{i}"), 64, Source::Early);
            assert_eq!(f.submit(r), Submit::Queued);
        }
        assert_eq!(f.submit(req("/more", 64, Source::Early)), Submit::Full);
        for j in f.worker.lock().queue.iter_mut() {
            j.queued -= MAX_WAIT + Duration::from_secs(1);
        }
        f.release.send(()).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while f.worker.lock().finished < 1 + MAX_QUEUED as u64 {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(f.stop().written.load(Ordering::SeqCst), STEP);
    }

    #[test]
    fn a_new_member_stop_is_counted_apart() {
        let w = Worker::new();
        let job = Job {
            req: req("/a", 64, Source::PostFreeze),
            leaf: Validated::for_test(1, &[1]),
            queued: Instant::now(),
        };
        for stop in [Stop::Leaf(Change::NewMember), Stop::Leaf(Change::Vanished)] {
            let r = Report {
                steps: 0,
                asked: 0,
                freed: 0,
                took: Duration::ZERO,
                stop,
            };
            w.finish(&job, &r, &Logger::null());
        }
        let st = w.lock();
        assert_eq!((st.new_member, st.finished), (1, 2));
    }

    #[test]
    fn each_source_keeps_only_its_own_conditions() {
        use PressureLevel::*;
        let mem = |available_pct: u64, swap_used_pct: u64| MemInfo {
            available_kb: Kb(available_pct << 17),
            total_kb: Kb(100 << 17),
            swap_total_kb: Kb(100 << 17),
            swap_free_kb: Kb((100 - swap_used_pct) << 17),
        };
        let ask = |s, level, m: MemInfo| still_wanted(s, level, &m, 20.0, 60.0);
        // RAM stops the post-freeze reclaim only.
        assert_eq!(
            ask(Source::PostFreeze, High, mem(20, 10)),
            Err(Stop::RamSufficient)
        );
        assert_eq!(ask(Source::PostFreeze, High, mem(19, 10)), Ok(()));
        assert_eq!(ask(Source::Early, Elevated, mem(50, 10)), Ok(()));
        assert_eq!(ask(Source::Idle, Normal, mem(50, 10)), Ok(()));
        assert_eq!(ask(Source::Spike, Normal, mem(50, 10)), Ok(()));
        // Pressure level.
        for level in [Normal, High, Critical] {
            assert_eq!(
                ask(Source::Early, level, mem(5, 10)),
                Err(Stop::PressureChanged)
            );
        }
        assert_eq!(
            ask(Source::Idle, Elevated, mem(50, 10)),
            Err(Stop::PressureChanged)
        );
        // Swap: 80% for all, the configured limit for idle.
        for s in [
            Source::PostFreeze,
            Source::Early,
            Source::Idle,
            Source::Spike,
        ] {
            assert_eq!(ask(s, Elevated, mem(5, 80)), Err(Stop::SwapFull));
        }
        assert_eq!(ask(Source::Idle, Normal, mem(50, 61)), Err(Stop::SwapFull));
    }
}
