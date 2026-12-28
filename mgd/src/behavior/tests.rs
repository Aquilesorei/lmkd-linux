use super::*;
fn sample(t: Instant, i: u64, n: u64) -> Sample {
    let mut fields = telemetry::Fields::new();
    for k in "usage_usec workingset_refault_file workingset_refault_anon local_pgmajfault local_pgsteal_direct local_pgsteal_kswapd pgmajfault workingset_activate_file workingset_activate_anon swap_bytes high max hierarchy_memory.min hierarchy_memory.low memory_some_us cpu_some_us io_some_us file_dirty file_mapped file_writeback shmem unevictable pgsteal pgsteal_direct pgsteal_kswapd inactive_anon".split_whitespace(){fields.insert(k.to_owned(),0);}
    for (k, v) in [
        ("bytes", n),
        ("inactive_file", 200),
        ("file", 500),
        ("file_dirty", 10),
        ("hierarchy_memory.high", u64::MAX),
        ("hierarchy_memory.max", u64::MAX),
    ] {
        fields.insert(k.into(), v);
    }
    Sample {
        at: t + Duration::from_secs(i),
        boot_ns: None,
        mixed: false,
        fields,
        ino: 1,
    }
}
#[test]
fn growth_burst_and_reuse() {
    let mut p = profiler::Profile::default();
    let t = Instant::now();
    let mib = 1u64 << 20;
    assert!(p.push(sample(t, 0, mib), false).is_none());
    p.push(sample(t, 1, mib), false);
    let a = p.push(sample(t, 2, 2 * mib), false).unwrap();
    assert!(a.burst && a.forecast_bytes_sec == 0.);
    let a = p.push(sample(t, 3, 3 * mib), false).unwrap();
    assert!(a.forecast_bytes_sec > 0. && a.forecast_bytes_sec <= mib as f64);
    assert_eq!(a.cold_bytes, 190);
    let mut s = sample(t, 4, 3 * mib);
    s.fields.insert("workingset_refault_file".into(), 1);
    s.fields.insert("pgsteal".into(), 2);
    s.fields.insert("local_pgsteal_direct".into(), 2);
    let a = p.push(s, false).unwrap();
    assert!(a.reuse && a.protect() && a.thrashing);
    assert_eq!(a.cold_bytes, 0);
    let mut s = sample(t, 5, 3 * mib);
    s.ino = 2;
    assert!(p.push(s, false).is_none());
}
#[test]
fn missing_and_reset_are_unknown() {
    let mut p = profiler::Profile::default();
    let t = Instant::now();
    for i in 0..3 {
        let mut s = sample(t, i, 1000);
        s.fields.remove("io_some_us");
        assert!(p.push(s, false).is_none());
    }
    assert_eq!(sample(t, 2, 10).delta(&sample(t, 1, 20), "bytes"), None);
}
/// F3: one-page accounting noise is neither a burst nor sustained growth; a real
/// allocation and sustained growth still are.
#[test]
fn minor_positive_changes_are_not_bursts() {
    let t = Instant::now();
    let mib = 1u64 << 20;
    let base = 64 * mib;
    let run = |step: u64| {
        let mut p = profiler::Profile::default();
        p.push(sample(t, 0, base), false);
        p.push(sample(t, 1, base), false);
        p.push(sample(t, 2, base + step), false).unwrap()
    };
    let flat = run(0);
    assert!(!flat.burst && flat.forecast_bytes_sec == 0.);
    let noise = run(4096);
    assert!(!noise.burst, "a single page is not an allocation burst");
    assert!(!noise.protect());
    assert!(run(8 * mib).burst, "a substantial one-time allocation is");
    let mut p = profiler::Profile::default();
    for i in 0..5 {
        p.push(sample(t, i, base + i * 4 * mib), false);
    }
    let sustained = p.push(sample(t, 5, base + 5 * 4 * mib), false).unwrap();
    assert!(sustained.forecast_bytes_sec > 0. && sustained.protect());
    // Tiny but steady creep (4 KiB/s) stays below the growth floor.
    let mut p = profiler::Profile::default();
    let mut last = None;
    for i in 0..6 {
        last = p.push(sample(t, i, base + i * 4096), false);
    }
    assert_eq!(last.unwrap().forecast_bytes_sec, 0.);
}

/// F3: foreground evidence from the very first sample is kept.
#[test]
fn foreground_in_the_first_sample_is_remembered() {
    let t = Instant::now();
    let mut p = profiler::Profile::default();
    assert!(p.push(sample(t, 0, 1 << 20), true).is_none());
    p.push(sample(t, 1, 1 << 20), false);
    let a = p.push(sample(t, 2, 1 << 20), false).unwrap();
    assert!(a.interactive);
}

/// F4: MGD's own reclaim between two samples restarts characterisation instead of
/// being learned as the workload's behaviour.
#[test]
fn own_reclaim_is_not_learned_as_workload_behaviour() {
    let t = Instant::now();
    let ino = 9_200_001;
    writes::clear_for_test(ino);
    let mk = |i: u64, n: u64| {
        let mut s = sample(t, i, n);
        s.ino = ino;
        s
    };
    let mut p = profiler::Profile::default();
    for i in 0..4 {
        p.push(mk(i, 64 << 20), false);
    }
    assert!(p.push(mk(4, 64 << 20), false).is_some());
    // A reclaim write lands between samples 4 and 5; refaults follow.
    // (still in flight: the interval is treated as open-ended)
    let _w = writes::register(ino, t + Duration::from_millis(4500));
    let mut rebound = mk(5, 40 << 20);
    rebound.fields.insert("workingset_refault_anon".into(), 900);
    assert!(
        p.push(rebound, false).is_none(),
        "the induced window is not characterised"
    );
    writes::clear_for_test(ino);
}

/// F5: anonymous memory counts only when the cgroup can actually swap it out.
#[test]
fn anonymous_reclaim_respects_local_swap_limits() {
    let mib = 1u64 << 20;
    let t = Instant::now();
    let room = |limit: Option<u64>, used: u64| {
        let mut p = profiler::Profile::default();
        let mut last = None;
        for i in 0..4 {
            let mut s = sample(t, i, 64 * mib);
            s.fields.insert("inactive_anon".into(), 512 * mib);
            s.fields.insert("swap_bytes".into(), used);
            if let Some(l) = limit {
                s.fields.insert("hierarchy_memory.swap.max".into(), l);
            }
            last = p.push(s, false);
        }
        last.unwrap()
    };
    assert_eq!(room(Some(u64::MAX), 0).local_swap_room, Some(u64::MAX));
    assert_eq!(room(Some(0), 0).local_swap_room, Some(0));
    assert_eq!(room(Some(100 * mib), 100 * mib).local_swap_room, Some(0));
    assert_eq!(
        room(None, 0).local_swap_room,
        None,
        "unmeasured stays unknown"
    );
    let unlimited = room(Some(u64::MAX), 0);
    let none = room(Some(0), 0);
    let swap = 8u64 << 30;
    assert!(size_request(&unlimited, swap, None, 200 * mib) > 0);
    assert_eq!(
        size_request(&none, swap, None, 200 * mib),
        0,
        "memory.swap.max=0: nothing anonymous can be reclaimed"
    );
}

fn member(i: u32) -> Member {
    Member {
        name: format!("app{i}"),
        pid: i,
        start: 1,
        app: format!("app{i}"),
        path: format!("/scope{}", i / 2),
        foreground: false,
        rss: 1024,
        cpu: 1.,
    }
}
#[test]
fn shared_group_and_usage() {
    let mut m = [member(0), member(1)];
    assert_eq!(groups(&m).len(), 1);
    let mut h = history::HistoryTracker::default();
    let t = Instant::now();
    h.observe(&m, t, 86400, Behavior::default());
    assert!(h.data["app0"].foreground_secs.is_none());
    for i in 1..=4 {
        m[0].foreground = i != 3;
        m[1].foreground = i == 3;
        h.observe(
            &m,
            t + Duration::from_secs(i),
            86400 + i,
            Behavior::default(),
        );
    }
    assert_eq!(h.data["app0"].running_secs, 4.);
    assert_eq!(h.data["app0"].foreground_secs, Some(1.));
    assert_eq!(h.data["app0"].mean_return_secs, Some(1.));
    m[0].start = 2;
    h.observe(&m, t + Duration::from_secs(5), 172800, Behavior::default());
    assert_eq!(h.data["app0"].launches, 0);
    assert_eq!(h.data["app0"].uncertain_observations, 1);
    assert_eq!(h.data["app0"].days, 2);
}
#[test]
fn brief_observation_gaps_do_not_inflate_launch_count() {
    let t = Instant::now();
    let mut tracker = history::HistoryTracker::default();
    let mut app = member(41);
    app.app = "firefox".into();
    tracker.observe(std::slice::from_ref(&app), t, 10_000, Behavior::default());
    tracker.observe(&[], t + Duration::from_secs(5), 10_005, Behavior::default());
    app.start = 2;
    tracker.observe(
        std::slice::from_ref(&app),
        t + Duration::from_secs(6),
        10_006,
        Behavior::default(),
    );
    assert_eq!(tracker.data["firefox"].launches, 0);
    tracker.observe(&[], t + Duration::from_secs(7), 10_007, Behavior::default());
    tracker.observe(
        std::slice::from_ref(&app),
        t + Duration::from_secs(24),
        10_024,
        Behavior::default(),
    );
    assert_eq!(tracker.data["firefox"].launches, 0);
    assert_eq!(tracker.data["firefox"].uncertain_observations, 3);
}
#[test]
fn cooldown_and_passive_modes() {
    for mode in [
        BehaviorMode::Off,
        BehaviorMode::Observe,
        BehaviorMode::Assist,
    ] {
        assert_eq!(budget(mode, "missing", 123, &mut Default::default()).0, 123)
    }
    assert!(backoff(Outcome::Adverse, 2).0 > backoff(Outcome::Ineffective, 1).0);
    assert_eq!(backoff(Outcome::Sustained, 2).1, 0);
    let mut rejected = std::collections::HashSet::new();
    assert_eq!(
        budget(BehaviorMode::Assist, "unknown", 8192, &mut rejected),
        (8192, None)
    );
    assert!(
        rejected.is_empty(),
        "rejected candidates must not consume a slot"
    );
}
#[test]
fn shared_runtime_names_are_not_application_identities() {
    for runtime in ["python", "python3.12", "node", "java", "electron"] {
        assert!(shared_runtime(runtime));
    }
    assert!(!shared_runtime("firefox"));
}

#[test]
fn proactive_swap_out_does_not_mark_workload_as_reuse_or_thrashing() {
    let t = Instant::now();
    let mut p = profiler::Profile::default();
    for i in 0..4 {
        let mut x = sample(t, i, 1000);
        x.fields.insert("pswpout".into(), i);
        x.fields.insert("zswpout".into(), i);
        x.fields.insert("swap_bytes".into(), i * 4096);
        let result = p.push(x, false);
        if let Some(a) = result {
            assert!(!a.reuse);
            assert!(!a.thrashing);
        }
    }
}
#[test]
#[ignore = "explicit synthetic overhead measurement"]
fn synthetic_cost() {
    let members: Vec<_> = (0..512).map(member).collect();
    let mut h = history::HistoryTracker::default();
    let mut profiles: Vec<_> = (0..16).map(|_| profiler::Profile::default()).collect();
    let baseline = std::env::var_os("MGD_COST_BASELINE").is_some();
    let t = Instant::now();
    for i in 0..1000 {
        if baseline {
            std::hint::black_box(&members);
            continue;
        }
        std::hint::black_box(groups(&members));
        h.observe(
            &members,
            t + Duration::from_secs(i),
            86400 + i,
            Behavior::default(),
        );
        for p in &mut profiles {
            std::hint::black_box(p.push(sample(t, i, 4096), false));
        }
    }
    println!(
        "1000 batches elapsed {:?}, 512 apps disk {} bytes",
        t.elapsed(),
        serde_json::to_vec(&h.data).unwrap().len()
    );
}

#[test]
fn contention_and_wake_discrimination() {
    let t = Instant::now();
    let mut profile = profiler::Profile::default();
    for (i, ticks) in [0, 0, 1, 1, 2].into_iter().enumerate() {
        let mut s = sample(t, i as u64, 1000);
        s.fields.insert("usage_usec".into(), ticks);
        s.fields.insert("io_some_us".into(), 100_000 * i as u64);
        if let Some(a) = profile.push(s, false) {
            assert_eq!(a.contention, "io");
            assert_eq!(a.interactive, i == 4);
            assert!(a.protect());
        }
    }
}

/// C5: a saturated worker queue refuses new batches up front, and callers that
/// consult `ready()` skip building hints and members at all.
#[test]
fn saturated_queue_is_not_ready_and_drops_before_building() {
    let saved = QUEUED.load(Ordering::SeqCst);
    QUEUED.store(0, Ordering::SeqCst);
    assert!(ready());
    QUEUED.store(QUEUE_DEPTH, Ordering::SeqCst);
    assert!(!ready());
    let dropped_before = DROPPED.load(Ordering::SeqCst);
    submit(
        Behavior {
            mode: BehaviorMode::Observe,
            ..Default::default()
        },
        &[],
        None,
        false,
        SystemView {
            pressure: &crate::monitor::psi::MemoryPressure {
                some_avg10: 0.,
                some_avg60: 0.,
                some_avg300: 0.,
                some_total: 0,
                full_avg10: 0.,
                full_avg60: 0.,
                full_avg300: 0.,
                full_total: 0,
            },
            vm: "",
            mem: &crate::monitor::meminfo::MemInfo {
                available_kb: mgd_common::types::Kb(0),
                total_kb: mgd_common::types::Kb(0),
                swap_free_kb: mgd_common::types::Kb(0),
                swap_total_kb: mgd_common::types::Kb(0),
            },
        },
        vec!["/never/used".into()],
    );
    assert_eq!(
        QUEUED.load(Ordering::SeqCst),
        QUEUE_DEPTH,
        "a refused batch must not enter the queue"
    );
    assert_eq!(
        DROPPED.load(Ordering::SeqCst),
        dropped_before + 1,
        "drop is counted"
    );
    QUEUED.store(saved, Ordering::SeqCst);
}
/// F8: an unverifiable (partial) scan is not evidence that an application exited:
/// its return is neither a launch nor an uncertain new sighting.
#[test]
fn partial_scan_is_not_absence() {
    let cfg = Behavior::default();
    let t = Instant::now();
    let m = Member {
        name: "app".into(),
        app: "app".into(),
        pid: 1,
        start: 10,
        path: "/a".into(),
        foreground: false,
        rss: 1,
        cpu: 0.,
    };
    let mut h = history::HistoryTracker::empty();
    h.observe_at(
        std::slice::from_ref(&m),
        t,
        1_700_000_000,
        1000,
        cfg,
        Some(5000),
    );
    let before = (h.data["app"].launches, h.data["app"].uncertain_observations);
    // Partial scan: the app is simply missing from it.
    h.observe_at(&[], t, 1_700_000_005, 1005, cfg, None);
    // Next complete scan sees it again.
    h.observe_at(
        std::slice::from_ref(&m),
        t,
        1_700_000_010,
        1010,
        cfg,
        Some(5100),
    );
    assert_eq!(
        (h.data["app"].launches, h.data["app"].uncertain_observations),
        before
    );
}
/// For the tests that write the live Assist limits, or check that nothing did.
fn limits_guard() -> std::sync::MutexGuard<'static, ()> {
    static GUARD: Mutex<()> = Mutex::new(());
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}
/// Observe mode reports what Assist WOULD do without ever influencing a live
/// decision or touching Assist state.
#[test]
fn observe_counterfactual_is_isolated_from_assist_state() {
    let _g = limits_guard();
    let Some(id) = telemetry::inode("/") else {
        return;
    };
    SHADOW
        .lock()
        .unwrap()
        .cooldown
        .insert(id, (Instant::now() + Duration::from_secs(60), 1));
    let skipped = diag::CF_SKIPPED.load(Ordering::Relaxed);
    let live = || {
        let l = LIMITS.lock().unwrap();
        (l.cooldown.len(), l.sizing.len())
    };
    let before = live();
    // The live answer is the caller's own request, whatever the shadow says.
    assert_eq!(
        budget(
            BehaviorMode::Observe,
            "/",
            64 << 20,
            &mut Default::default()
        ),
        (64 << 20, Some(Advice::new(64 << 20, 0, "cooldown")))
    );
    assert!(diag::CF_SKIPPED.load(Ordering::Relaxed) > skipped);
    assert_eq!(live(), before, "Assist state untouched");
    SHADOW.lock().unwrap().cooldown.remove(&id);
}
/// F8: a wall-clock step (forward or backward) is not elapsed time and must not
/// age out history; an ordinary day passing still does.
#[test]
fn wall_clock_steps_do_not_prune_history() {
    let cfg = Behavior {
        retention_days: 1,
        ..Default::default()
    };
    let t = Instant::now();
    let m = |pid| Member {
        name: "app".into(),
        app: "app".into(),
        pid,
        start: 1,
        path: "/a".into(),
        foreground: false,
        rss: 1,
        cpu: 0.,
    };
    let mut h = history::HistoryTracker::empty();
    h.observe_at(&[m(1)], t, 1_700_000_000, 1000, cfg, None);
    // Wall clock jumps a year ahead while only 5s of boot time passed.
    h.observe_at(&[], t, 1_700_000_000 + 365 * 86400, 1005, cfg, None);
    assert!(h.data.contains_key("app"), "forward step must not prune");
    // Backward step: nothing is pruned either.
    h.observe_at(&[], t, 1_700_000_100, 1010, cfg, None);
    assert!(h.data.contains_key("app"));
    // A genuine two days (wall and boot agree) does prune.
    let w = 1_700_000_100 + 2 * 86400;
    h.observe_at(&[], t, w, 1010 + 2 * 86400, cfg, None);
    assert!(!h.data.contains_key("app"));
}
/// F7: nothing is written until the file was loaded; a failed write is retried
/// and never wedges persistence; an older snapshot cannot overwrite a newer one.
#[test]
fn usage_persistence_is_gated_retried_and_ordered() {
    let t = Instant::now();
    let mut blank = history::HistoryTracker::default();
    blank.rev = 5;
    assert!(
        !blank.should_save(t, true),
        "unloaded history is never written"
    );
    let mut h = history::HistoryTracker::empty();
    h.rev = 3;
    assert!(h.should_save(t, false));
    // The attempt failed (mark_saved never called): retried after the pacing
    // interval, immediately when forced.
    assert!(!h.should_save(t + Duration::from_secs(5), false));
    assert!(h.should_save(t + Duration::from_secs(61), false));
    assert!(h.should_save(t + Duration::from_secs(62), true));
    h.mark_saved(3);
    assert!(
        !h.should_save(t + Duration::from_secs(200), true),
        "clean: nothing to write"
    );
    h.rev = 4;
    assert!(h.should_save(t + Duration::from_secs(200), true));
    // Ordering: only the newest revision reaches the disk.
    let snapshot = mgd_common::usage::History::new();
    let generation = USAGE_GENERATION.load(Ordering::Acquire);
    let mut wrote = vec![];
    assert!(
        persist_usage_with(&snapshot, generation, 100, || {
            wrote.push(100);
            Ok(())
        })
        .unwrap()
    );
    assert!(
        !persist_usage_with(&snapshot, generation, 50, || {
            wrote.push(50);
            Ok(())
        })
        .unwrap()
    );
    assert_eq!(wrote, [100]);
    // A failed write leaves the newest marker alone, so a retry still goes through.
    assert!(
        persist_usage_with(&snapshot, generation, 101, || Err(
            std::io::ErrorKind::Other.into()
        ))
        .is_err()
    );
    assert!(persist_usage_with(&snapshot, generation, 101, || Ok(())).unwrap());
    *PERSIST.lock().unwrap() = 0;
}
#[test]
fn bounded_history_and_retention() {
    let mut h = history::HistoryTracker::default();
    let cfg = Behavior {
        max_apps: 1,
        retention_days: 1,
        ..Default::default()
    };
    // Realistic wall clock: an implausible one (RTC garbage) never ages history out.
    const T0: u64 = 1_700_000_000;
    h.observe(&[member(0), member(1)], Instant::now(), T0, cfg);
    assert_eq!(h.data.len(), 1);
    h.observe(&[], Instant::now(), 86400, cfg);
    assert_eq!(h.data.len(), 1, "implausible wall clock must not prune");
    h.observe(&[], Instant::now(), T0 + 172_801, cfg);
    assert!(h.data.is_empty());
}

#[test]
fn restarts_preserve_legacy_counts_and_only_confirm_new_instances() {
    let t = Instant::now();
    let mut data =
        serde_json::from_str(r#"{"app1":{"launches":3,"samples":94,"protection_votes":176}}"#)
            .unwrap();
    let mut m = member(1);
    for _ in 0..3 {
        let mut h = history::HistoryTracker::default();
        h.data = data;
        h.observe_at(
            std::slice::from_ref(&m),
            t,
            100,
            100,
            Behavior::default(),
            Some(100),
        );
        data = serde_json::from_slice(&serde_json::to_vec(&h.data).unwrap()).unwrap();
    }
    assert_eq!(data["app1"].launches, 3);
    assert_eq!(data["app1"].uncertain_observations, 3);
    assert_eq!(data["app1"].confirmed_launches, 0);
    let mut h = history::HistoryTracker::default();
    h.data = data;
    let mut tick = |i, rows: &[Member]| {
        h.observe_at(
            rows,
            t + Duration::from_secs(i),
            100 + i,
            100 + i,
            Behavior::default(),
            Some(100 + i),
        )
    };
    tick(0, std::slice::from_ref(&m));
    for i in [5, 10, 15, 20] {
        tick(i, &[]);
    }
    m.start = 121;
    let mut helper = member(2);
    helper.app = m.app.clone();
    helper.start = 122;
    tick(25, &[m, helper]);
    let mut replacement = member(1);
    replacement.start = 126;
    tick(30, &[replacement]);
    assert_eq!(h.data["app1"].confirmed_launches, 1);
    assert_eq!(h.data["app1"].launches, 4);
    assert_eq!(h.data["app1"].transitions, None);
}

#[test]
fn unrelated_global_swap_and_faults_do_not_vote() {
    let mut p = profiler::Profile::default();
    let t = Instant::now();
    for i in 0..4 {
        let mut x = sample(t, i, 1000);
        for key in ["pgmajfault", "pswpin", "pgsteal_direct"] {
            x.fields.insert(key.into(), 100 * i);
        }
        if let Some(a) = p.push(x, false) {
            assert!(!a.reuse && !a.thrashing);
        }
    }
}
#[test]
fn rotation_provides_three_samples_and_keeps_foreground() {
    let members: Vec<_> = (0..100).map(member).collect();
    let mut visits = HashMap::new();
    let mut rank: Vec<_> = groups(&members).into_iter().collect();
    rank[0].1.1 = true;
    let pinned = rank[0].0;
    let mut rotation = Rotation::default();
    for _ in 0..30 {
        rotation.select(&mut rank, 16);
        assert_eq!(rank[0].0, pinned);
        for (path, _) in rank.iter().take(16) {
            *visits.entry(*path).or_insert(0) += 1;
        }
    }
    assert_eq!(visits.len(), 50);
    assert!(visits.values().all(|v| *v >= 3));
}
#[test]
fn correlated_votes_are_one_per_app_per_batch() {
    let mut data = mgd_common::usage::History::new();
    data.insert("editor".into(), Default::default());
    let mut entries = HashMap::new();
    for i in 0..3 {
        let assessment = profiler::Assessment {
            constrained: true,
            contention: "quiet",
            ..Default::default()
        };
        assert_eq!(assessment.reasons(), ["memory_protection_or_limit"]);
        entries.insert(
            i.to_string(),
            Entry {
                sample: sample(Instant::now(), i, 1000),
                assessment: Some(assessment),
                app: (i != 2).then(|| "editor".to_owned()),
                stall_rate: None,
            },
        );
    }
    for _ in 0..88 {
        record_votes(&mut data, &entries);
    }
    assert_eq!(data["editor"].protection_votes, 88);
    assert_eq!(data["editor"].assessed_samples, 88);
    assert_eq!(data["editor"].protected_samples, 88);
    let mut rows = [member(0), member(1)];
    assert_eq!(groups(&rows)["/scope0"].0, None);
    rows[1].app = rows[0].app.clone();
    assert_eq!(groups(&rows)["/scope0"].0, Some("app0"));
}

#[test]
fn foreground_unavailable_is_unknown_and_resume_does_not_invent_a_transition() {
    let mut h = history::HistoryTracker::default();
    let mut rows = [member(1), member(2)];
    let now = Instant::now();
    for i in 0..5 {
        rows[0].foreground = i == 1 || i == 2;
        rows[1].foreground = i == 4;
        h.observe(
            &rows,
            now + Duration::from_secs(i),
            86_400 + i,
            Behavior::default(),
        );
        if i == 0 {
            assert!(h.data["app1"].foreground_secs.is_none())
        }
    }
    assert_eq!(h.data["app1"].foreground_secs, Some(1.));
    assert_eq!(h.data["app2"].foreground_secs, Some(0.));
    assert_eq!(h.data["app2"].transitions, Some(0));
    assert_eq!(h.data["app2"].foreground_samples, 3);
}

#[test]
fn missing_key_is_distinct_from_budget_exclusion() {
    let mut groups = HashMap::new();
    let mut s = sample(Instant::now(), 0, 4096);
    s.fields.remove("memory_some_us");
    groups.insert(
        "fixture".into(),
        Entry {
            sample: s,
            assessment: None,
            stall_rate: None,
            app: None,
        },
    );
    let report = telemetry_missing(&groups);
    assert_eq!(report["sampled_groups"], 1);
    assert_eq!(report["missing_by_key"]["memory_some_us"], 1);
}

fn assessment(cold: u64, anon: u64) -> profiler::Assessment {
    profiler::Assessment {
        contention: "quiet",
        cold_bytes: cold,
        inactive_anon_bytes: anon,
        ..Default::default()
    }
}
#[test]
fn assist_sizing_skips_small_groups_and_respects_proven_ceiling() {
    let mib = 1 << 20;
    let room = 8 << 30;
    // Small group (the Dolphin/BalooRunner case): never worth a request.
    assert_eq!(
        size_request(&assessment(6 * mib, 4 * mib), room, None, 14 * mib),
        0
    );
    // Large group: capped by the estimate fraction, page aligned.
    let big = size_request(&assessment(512 * mib, 640 * mib), room, None, 200 * mib);
    assert!(big >= MIN_REQUEST && big.is_multiple_of(4096) && big <= 200 * mib);
    // Kernel proved only 8 MiB available last time: never ask for more.
    let capped = size_request(
        &assessment(512 * mib, 640 * mib),
        room,
        Some(8 * mib),
        200 * mib,
    );
    assert_eq!(capped, 8 * mib);
    // A ceiling below the minimum useful request skips instead of nagging.
    assert_eq!(
        size_request(
            &assessment(512 * mib, 640 * mib),
            room,
            Some(mib),
            200 * mib
        ),
        0
    );
    // Protected or constrained memory contributes nothing.
    let mut a = assessment(512 * mib, 640 * mib);
    a.constrained = true;
    a.cold_bytes = 0;
    assert_eq!(size_request(&a, room, None, 200 * mib), 0);
}
/// Each answer comes with the reason that decided it.
#[test]
fn assist_answers_state_their_reason() {
    const MIB: u64 = 1 << 20;
    let mut s = State {
        system: json!({"counters": {"swap_free_kb": 8 << 20, "swap_total_kb": 8 << 20}}),
        ..Default::default()
    };
    let mut entry = |path: &str, app: Option<&str>, a: profiler::Assessment| {
        let entry = Entry {
            stall_rate: None,
            sample: sample(Instant::now(), 0, 0),
            assessment: Some(a),
            app: app.map(str::to_owned),
        };
        s.groups.insert(path.into(), entry);
    };
    let large = || assessment(512 * MIB, 640 * MIB);
    entry("/large", Some("app"), large());
    entry("/small", Some("app"), assessment(6 * MIB, 0));
    entry("/shared", None, large());
    let used = profiler::Assessment {
        interactive: true,
        ..large()
    };
    entry("/used", Some("app"), used);
    let ask = |path, ceiling, mib| {
        let (n, why) = judge(
            Some(&s),
            path,
            Some(1),
            ceiling,
            mib * MIB,
            &mut Default::default(),
        );
        (Advice::new(mib * MIB, n, why).decision, why)
    };
    use outcomes::Decision::*;
    assert_eq!(ask("/large", None, 8), (Allow, "fits"));
    assert_eq!(ask("/large", None, 200), (Reduce, "size"));
    assert_eq!(ask("/small", None, 8), (Skip, "size"));
    assert_eq!(ask("/used", None, 8), (Skip, "protected"));
    assert_eq!(ask("/shared", None, 8), (Skip, "unknown_owner"));
    assert_eq!(ask("/absent", None, 8), (Allow, "no_profile"));
    assert_eq!(ask("/absent", Some(5 * MIB), 8), (Reduce, "size"));
    // Cooldowns: see `observe_counterfactual_is_isolated_from_assist_state`.
}
/// The simulated Assist learns only from the reclaims it would have let through.
#[test]
fn shadow_does_not_learn_from_avoided_reclaims() {
    let answers = |sizes: &[u64]| Record {
        assist: sizes.iter().map(|n| Advice::new(8, *n, "x")).collect(),
        ..Default::default()
    };
    assert!(avoided(&answers(&[0])));
    assert!(avoided(&answers(&[0, 0])));
    for learned in [&[8][..], &[4], &[0, 8], &[]] {
        assert!(!avoided(&answers(learned)), "{learned:?}");
    }
}
fn eagain(partial: &'static str, requested: u64, proactive: u64) -> Record {
    Record {
        kernel_result: "eagain",
        partial_reclaim: Some(partial),
        requested,
        proactive_bytes: Some(proactive),
        outcome: Outcome::Inconclusive,
        ..Default::default()
    }
}
/// Apply one EAGAIN outcome the way the worker does.
fn learn(l: &mut Limits, id: u64, r: &Record, now: Instant) {
    l.learn(id, r, now)
}
/// B1: every path that lacks evidence leaves ceiling, streak and failures alone and
/// adds only a short, non-escalating, extend-only hold.
#[test]
fn missing_evidence_is_neutral() {
    let now = Instant::now();
    for neutral in [
        "unmeasured",
        "unattributed_concurrent",
        "unattributed_disproportionate",
    ] {
        let mut l = Limits::default();
        learn(&mut l, 9, &eagain("none_observed", 32 << 20, 0), now);
        let (ceiling, streak) = (l.sizing[&9].ceiling, l.sizing[&9].streak);
        let (until, failures) = l.cooldown[&9];
        learn(&mut l, 9, &eagain(neutral, 32 << 20, 0), now);
        assert_eq!(l.sizing[&9].ceiling, ceiling, "{neutral}");
        assert_eq!(l.sizing[&9].streak, streak, "{neutral}");
        assert_eq!(l.sizing[&9].at, now, "{neutral}: no freshness refresh");
        assert_eq!(
            l.cooldown[&9],
            (until, failures),
            "{neutral}: never shortens or escalates"
        );
    }
    // With no prior state a neutral outcome creates no limit, only the hold.
    let mut l = Limits::default();
    learn(&mut l, 5, &eagain("unmeasured", 32 << 20, 0), now);
    assert!(!l.sizing.contains_key(&5));
    assert_eq!(l.cooldown[&5], (now + NEUTRAL_HOLD, 0));
    // A repeat neutral outcome neither escalates nor stacks.
    learn(&mut l, 5, &eagain("unmeasured", 32 << 20, 0), now);
    assert_eq!(l.cooldown[&5], (now + NEUTRAL_HOLD, 0));
}
/// B2: halving is one step from the request that failed: 32 -> 16 -> 8 -> 4 MiB.
#[test]
fn ceiling_halves_once_per_failed_request() {
    let mut l = Limits::default();
    let now = Instant::now();
    let mut request = 32u64 << 20;
    let mut seen = vec![];
    for _ in 0..4 {
        learn(&mut l, 9, &eagain("none_observed", request, 0), now);
        let c = l.sizing[&9].ceiling.unwrap();
        seen.push(c >> 20);
        request = limited(request, Some(c));
    }
    assert_eq!(seen, [16, 8, 4, 4]);
    assert_eq!(l.sizing[&9].streak, 4);
}
/// B3: exact deadlines, failure counts, and capacity through the single writer.
#[test]
fn one_transition_writes_one_bounded_cooldown() {
    let now = Instant::now();
    let mut l = Limits::default();
    learn(&mut l, 9, &eagain("none_observed", 32 << 20, 0), now);
    let (until, n) = l.cooldown[&9];
    assert_eq!(n, 1);
    assert_eq!(
        until,
        now + Duration::from_secs(240),
        "120s << streak 1, once"
    );
    // A neutral hold never shortens it.
    learn(&mut l, 9, &eagain("unmeasured", 32 << 20, 0), now);
    assert_eq!(l.cooldown[&9], (until, 1));
    // Capacity: neither learning nor holds may exceed the cap.
    let mut l = Limits::default();
    for id in 0..(MAX_TRACKED as u64 + 50) {
        learn(&mut l, id, &eagain("none_observed", 32 << 20, 0), now);
        learn(&mut l, id + 10_000, &eagain("unmeasured", 32 << 20, 0), now);
    }
    assert!(l.cooldown.len() <= MAX_TRACKED);
    assert!(l.sizing.len() <= MAX_TRACKED);
    // Existing entries still update when full.
    learn(&mut l, 0, &eagain("none_observed", 32 << 20, 0), now);
    assert_eq!(l.cooldown[&0].1, 2);
}
/// B4: expiry at lookup, no freshness refresh by neutral outcomes, recovery probe.
#[test]
fn learned_limits_expire_and_probe_on_a_synthetic_clock() {
    let t0 = Instant::now();
    let mut l = Limits::default();
    learn(&mut l, 9, &eagain("confirmed", 64 << 20, 4096), t0);
    assert_eq!(l.sizing[&9].ceiling, Some(4096), "one page stays one page");
    assert_eq!(l.ceiling(9, t0), Some(4096));
    assert_eq!(
        limited(64 << 20, l.ceiling(9, t0)),
        0,
        "too small: do not ask"
    );
    // Neutral outcomes do not keep it alive.
    let t1 = t0 + Duration::from_secs(300);
    learn(&mut l, 9, &eagain("unmeasured", 64 << 20, 0), t1);
    assert_eq!(l.sizing[&9].at, t0);
    // After the probe interval the group is asked for the minimum again.
    let t2 = t0 + Duration::from_secs(PROBE_AFTER_SECS);
    assert_eq!(l.ceiling(9, t2), Some(MIN_REQUEST));
    assert_eq!(limited(64 << 20, l.ceiling(9, t2)), MIN_REQUEST);
    // Expiry is enforced at lookup, not only when the next outcome prunes.
    let t3 = t0 + Duration::from_secs(SIZING_TTL_SECS);
    assert_eq!(l.ceiling(9, t3), None);
    assert_eq!(limited(64 << 20, l.ceiling(9, t3)), 64 << 20);
    // Local harm never raises a ceiling.
    let mut l = Limits::default();
    learn(&mut l, 1, &eagain("confirmed", 32 << 20, 8 << 20), t0);
    let mut harmed = eagain("confirmed", 32 << 20, 24 << 20);
    harmed.local_harm = Some(true);
    learn(&mut l, 1, &harmed, t0);
    assert_eq!(l.sizing[&1].ceiling, Some(8 << 20));
}
#[test]
fn confirmed_progress_resets_streak_and_clears_on_sustained_accept() {
    let mut l = Limits::default();
    let now = Instant::now();
    learn(&mut l, 9, &eagain("none_observed", 32 << 20, 0), now);
    learn(&mut l, 9, &eagain("confirmed", 32 << 20, 20 << 20), now);
    assert_eq!(l.sizing[&9].ceiling, Some(20 << 20));
    assert_eq!(l.sizing[&9].streak, 0);
    let ok = Record {
        kernel_result: "accepted",
        outcome: Outcome::Sustained,
        ..Default::default()
    };
    learn(&mut l, 9, &ok, now);
    assert!(!l.sizing.contains_key(&9));
}
/// B8: a cooldown is enforced even while the collection state is locked, and a
/// learned ceiling still caps the request when no profile is available.
#[test]
fn cooldown_is_enforced_while_state_is_locked() {
    let _g = limits_guard();
    // The root cgroup exists on any cgroup-v2 host; skip silently elsewhere.
    let Some(id) = telemetry::inode("/") else {
        return;
    };
    let path = "/";
    LIMITS
        .lock()
        .unwrap()
        .cooldown
        .insert(id, (Instant::now() + Duration::from_secs(60), 1));
    let held = STATE.lock().unwrap();
    // With `held`, try_lock fails: the old code returned the full request here.
    let blocked = budget(
        BehaviorMode::Assist,
        path,
        64 << 20,
        &mut Default::default(),
    );
    drop(held);
    LIMITS.lock().unwrap().cooldown.remove(&id);
    assert_eq!(blocked.0, 0);
    LIMITS.lock().unwrap().sizing.insert(
        id,
        Sizing {
            ceiling: Some(8 << 20),
            streak: 1,
            at: Instant::now(),
        },
    );
    let held = STATE.lock().unwrap();
    let capped = budget(
        BehaviorMode::Assist,
        path,
        64 << 20,
        &mut Default::default(),
    );
    drop(held);
    LIMITS.lock().unwrap().sizing.remove(&id);
    assert_eq!(capped.0, 8 << 20);
}
#[test]
fn imminent_targets_get_reserved_slots_without_displacing_hot_groups() {
    let paths: Vec<String> = (0..40).map(|i| format!("/g{i:02}")).collect();
    let ranked: Vec<Ranked<'_>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), (Some("app"), false, 1000 - i as u64)))
        .collect();
    // Rotation selected 12 of 16 slots (reserve 4); candidates sit far down the list.
    let imminent = ["/g38", "/g39", "/g37"];
    let picked = pick(&ranked, &imminent, 16, 3);
    assert_eq!(picked.len(), 16);
    for p in imminent {
        assert!(picked.iter().any(|r| r.0 == p), "{p} must be sampled");
    }
    // Imminent groups are read first (freshest baseline); hot groups remain.
    assert!(imminent.contains(&picked[0].0));
    for hot in ["/g00", "/g01", "/g02"] {
        assert!(picked.iter().any(|r| r.0 == hot));
    }
    // No duplicates and bounded by the budget.
    let unique: HashSet<_> = picked.iter().map(|r| r.0).collect();
    assert_eq!(unique.len(), picked.len());
    // Without hints nothing changes.
    let plain = pick(&ranked, &[], 16, 0);
    assert_eq!(
        plain.iter().map(|r| r.0).collect::<Vec<_>>(),
        paths[..16].iter().map(String::as_str).collect::<Vec<_>>()
    );
}
#[test]
#[ignore = "release overhead of the new reclaim-quality paths"]
fn reclaim_quality_overhead() {
    let paths: Vec<String> = (0..64).map(|i| format!("/g{i:02}")).collect();
    let ranked: Vec<Ranked<'_>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), (Some("app"), false, 1000 - i as u64)))
        .collect();
    let a = assessment(512 << 20, 640 << 20);
    let n = 100_000u32;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(pick(&ranked, &["/g60", "/g61", "/g62", "/g63"], 16, 4));
    }
    println!("pick(64 groups, 4 imminent): {:?}/call", t.elapsed() / n);
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(size_request(&a, 8 << 30, Some(8 << 20), 200 << 20));
    }
    println!("size_request: {:?}/call", t.elapsed() / n);
    let mut c = denied::Cache::default();
    let now = Instant::now();
    let id = denied::identity_for_test();
    c.denied("/x", id, now);
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(c.check("/x", Some(id), now));
    }
    println!(
        "denied cache hit (excl. 2 stat calls): {:?}/call",
        t.elapsed() / n
    );
    let t = Instant::now();
    for _ in 0..10_000 {
        let _ = std::hint::black_box(std::fs::metadata("/sys/fs/cgroup"));
        let _ = std::hint::black_box(std::fs::metadata("/sys/fs/cgroup/memory.stat"));
    }
    println!("identity() = 2 stat calls: {:?}/call", t.elapsed() / 10_000);
}
