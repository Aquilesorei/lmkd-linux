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
        fields,
        ino: 1,
    }
}
#[test]
fn growth_burst_and_reuse() {
    let mut p = profiler::Profile::default();
    let t = Instant::now();
    assert!(p.push(sample(t, 0, 1000), false).is_none());
    p.push(sample(t, 1, 1000), false);
    let a = p.push(sample(t, 2, 2000), false).unwrap();
    assert!(a.burst && a.forecast_bytes_sec == 0.);
    let a = p.push(sample(t, 3, 3000), false).unwrap();
    assert!(a.forecast_bytes_sec > 0. && a.forecast_bytes_sec <= 1000.);
    assert_eq!(a.cold_bytes, 190);
    let mut s = sample(t, 4, 3000);
    s.fields.insert("workingset_refault_file".into(), 1);
    s.fields.insert("pgsteal".into(), 2);
    s.fields.insert("local_pgsteal_direct".into(), 2);
    let a = p.push(s, false).unwrap();
    assert!(a.reuse && a.protect() && a.thrashing);
    assert_eq!(a.cold_bytes, 0);
    let mut s = sample(t, 5, 3000);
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
        assert_eq!(budget(mode, "missing", 123, &mut Default::default()), 123)
    }
    assert!(backoff(Outcome::Adverse, 2).0 > backoff(Outcome::Ineffective, 1).0);
    assert_eq!(backoff(Outcome::Sustained, 2).1, 0);
    let mut rejected = std::collections::HashSet::new();
    assert_eq!(
        budget(BehaviorMode::Assist, "unknown", 8192, &mut rejected),
        8192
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

#[test]
fn bounded_history_and_retention() {
    let mut h = history::HistoryTracker::default();
    let cfg = Behavior {
        max_apps: 1,
        retention_days: 1,
        ..Default::default()
    };
    h.observe(&[member(0), member(1)], Instant::now(), 86400, cfg);
    assert_eq!(h.data.len(), 1);
    h.observe(&[], Instant::now(), 172801, cfg);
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
    assert!(big >= MIN_REQUEST && big % 4096 == 0 && big <= 200 * mib);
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
#[test]
fn eagain_outcomes_shape_next_request_without_assuming_success_or_failure() {
    let mut s = State::default();
    let now = Instant::now();
    // No progress observed: shrink and back off, escalating.
    learn_size(&mut s, 9, &eagain("none_observed", 32 << 20, 0), now);
    assert_eq!(s.sizing[&9].ceiling, Some(16 << 20));
    learn_size(&mut s, 9, &eagain("none_observed", 32 << 20, 0), now);
    assert_eq!(s.sizing[&9].ceiling, Some(8 << 20));
    assert!(s.cooldown[&9].0 > now + Duration::from_secs(400));
    // Concurrent kernel activity: neither credit nor blame.
    let before = s.sizing[&9].ceiling;
    learn_size(
        &mut s,
        9,
        &eagain("unattributed_concurrent", 32 << 20, 0),
        now,
    );
    assert_eq!(s.sizing[&9].ceiling, before);
    // Confirmed partial reclaim: ask for what the kernel proved, and reset the streak.
    learn_size(&mut s, 9, &eagain("confirmed", 32 << 20, 20 << 20), now);
    assert_eq!(s.sizing[&9].ceiling, Some(20 << 20));
    assert_eq!(s.sizing[&9].streak, 0);
    // A later fully accepted, sustained request clears the learned limit.
    let ok = Record {
        kernel_result: "accepted",
        outcome: Outcome::Sustained,
        ..Default::default()
    };
    learn_size(&mut s, 9, &ok, now);
    assert!(!s.sizing.contains_key(&9));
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
        std::hint::black_box(std::fs::metadata("/sys/fs/cgroup"));
        std::hint::black_box(std::fs::metadata("/sys/fs/cgroup/memory.stat"));
    }
    println!("identity() = 2 stat calls: {:?}/call", t.elapsed() / 10_000);
}
