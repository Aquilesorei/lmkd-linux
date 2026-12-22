//! Missing keys stay absent. Counters are compared only within one cgroup generation.
use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, path::Path, time::Instant};
pub type Fields = BTreeMap<String, u64>;
#[derive(Clone, Debug)]
pub struct Sample {
    pub at: Instant,
    pub ino: u64,
    pub fields: Fields,
}
impl Sample {
    pub fn delta(&self, prev: &Self, key: &str) -> Option<u64> {
        if self.ino != prev.ino {
            return None;
        }
        self.fields.get(key)?.checked_sub(*prev.fields.get(key)?)
    }
    pub fn elapsed(&self, prev: &Self) -> f64 {
        self.at.saturating_duration_since(prev.at).as_secs_f64()
    }
}
fn counters(out: &mut Fields, s: &str, keys: &[&str]) {
    for line in s.lines() {
        let mut w = line.split_whitespace();
        if let (Some(k), Some(v)) = (w.next(), w.next())
            && (keys.contains(&k) || k.starts_with("allocstall_"))
            && let Ok(n) = v.parse()
        {
            out.insert(k.into(), n);
        }
    }
}
fn psi(out: &mut Fields, path: &Path, prefix: &str) {
    if let Ok(s) = fs::read_to_string(path) {
        for line in s.lines() {
            let mut words = line.split_whitespace();
            if let Some(kind @ ("some" | "full")) = words.next()
                && let Some(n) = words.find_map(|x| x.strip_prefix("total=")?.parse().ok())
            {
                out.insert(format!("{prefix}_{kind}_us"), n);
            }
        }
    }
}
const RECLAIM: &[&str] = &[
    "pgscan_direct",
    "pgscan_kswapd",
    "pgscan_proactive",
    "pgsteal_direct",
    "pgsteal_kswapd",
    "pgsteal_proactive",
    "pgsteal",
    "pgmajfault",
    "pswpin",
    "pswpout",
    "compact_stall",
    "allocstall",
];
pub fn system(
    vm: &str,
    pressure: &crate::monitor::psi::MemoryPressure,
    mem: &crate::monitor::meminfo::MemInfo,
) -> Sample {
    let mut fields = Fields::new();
    counters(&mut fields, vm, RECLAIM);
    if mem.total_kb.0 > 0 {
        fields.insert("available_kb".into(), mem.available_kb.0);
        fields.insert("total_kb".into(), mem.total_kb.0);
        fields.insert("swap_total_kb".into(), mem.swap_total_kb.0);
        fields.insert("swap_free_kb".into(), mem.swap_free_kb.0);
    }
    fields.insert("memory_some_us".into(), pressure.some_total);
    fields.insert("memory_full_us".into(), pressure.full_total);
    for key in ["cpu", "io"] {
        psi(&mut fields, &Path::new("/proc/pressure").join(key), key)
    }
    Sample {
        at: Instant::now(),
        ino: 0,
        fields,
    }
}
pub fn inode(path: &str) -> Option<u64> {
    fs::metadata(crate::throttle::cgroup_sysfs_path(path, ""))
        .ok()
        .map(|m| m.ino())
}
// Ancestors shared by siblings are read once per batch, including missing values.
pub type Limits = BTreeMap<std::path::PathBuf, Option<u64>>;
pub fn read(path: &str, limits: Option<&mut Limits>) -> std::io::Result<Sample> {
    let dir = crate::throttle::cgroup_sysfs_path(path, "");
    let ino = fs::metadata(&dir)?.ino();
    let mut fields = Fields::new();
    // Feedback samples are collected off the reclaim caller and need global
    // directional counters for attribution when cgroup v2 lacks per-cgroup data.
    if let Ok(vm) = fs::read_to_string("/proc/vmstat") {
        counters(&mut fields, &vm, RECLAIM);
    }
    for (name, key) in [
        ("memory.current", "bytes"),
        ("memory.swap.current", "swap_bytes"),
    ] {
        if let Some(n) = number(&dir.join(name)) {
            fields.insert(key.into(), n);
        }
    }
    if let Ok(s) = fs::read_to_string(dir.join("memory.stat")) {
        let mut local_reclaim = Fields::new();
        counters(&mut local_reclaim, &s, RECLAIM);
        for (key, value) in local_reclaim {
            fields.insert(format!("local_{key}"), value);
        }
        counters(
            &mut fields,
            &s,
            &[
                "anon",
                "file",
                "active_anon",
                "inactive_anon",
                "active_file",
                "inactive_file",
                "file_dirty",
                "file_writeback",
                "file_mapped",
                "shmem",
                "unevictable",
                "workingset_refault_file",
                "workingset_refault_anon",
                "workingset_activate_file",
                "workingset_activate_anon",
                "zswpin",
                "zswpout",
            ],
        );
    }
    for (file, keys) in [
        ("memory.events", &["high", "max", "oom"][..]),
        ("cpu.stat", &["usage_usec"][..]),
    ] {
        if let Ok(s) = fs::read_to_string(dir.join(file)) {
            counters(&mut fields, &s, keys)
        }
    }
    for key in ["memory", "cpu", "io"] {
        psi(&mut fields, &dir.join(format!("{key}.pressure")), key)
    }
    if let Some(cache) = limits {
        for name in [
            "memory.min",
            "memory.low",
            "memory.high",
            "memory.max",
            "memory.swap.max",
        ] {
            let mut bound = if name == "memory.low" || name == "memory.min" {
                0
            } else {
                u64::MAX
            };
            let mut complete = true;
            for (i, ancestor) in dir
                .ancestors()
                .take_while(|p| *p != Path::new("/sys/fs/cgroup"))
                .enumerate()
            {
                let file = ancestor.join(name);
                let Some(n) = *cache.entry(file).or_insert_with_key(|p| number(p)) else {
                    complete = false;
                    break;
                };
                if i == 0 {
                    fields.insert(name.into(), n);
                }
                bound = if matches!(name, "memory.low" | "memory.min") {
                    bound.max(n)
                } else {
                    bound.min(n)
                };
            }
            if complete {
                fields.insert(format!("hierarchy_{name}"), bound);
            }
        }
    }
    if fs::metadata(dir)?.ino() != ino {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    Ok(Sample {
        at: Instant::now(),
        ino,
        fields,
    })
}
fn number(p: &Path) -> Option<u64> {
    match fs::read_to_string(p).ok()?.trim() {
        "max" => Some(u64::MAX),
        s => s.parse().ok(),
    }
}

pub fn deltas(a: &Sample, b: &Sample) -> Fields {
    b.fields
        .keys()
        .filter(|k| !k.ends_with("_kb"))
        .filter_map(|k| Some((k.clone(), b.delta(a, k)?)))
        .collect()
}

#[test]
fn directional_reclaim_and_missing_counters() {
    let mut m = Fields::new();
    counters(
        &mut m,
        "pswpin 11\npswpout 42\npgsteal_proactive 17\nallocstall_normal 4\ncompact_stall 2\n",
        RECLAIM,
    );
    assert_eq!(m["pswpin"], 11);
    assert_eq!(m["pswpout"], 42);
    assert_eq!(m["pgsteal_proactive"], 17);
    assert_eq!(m["allocstall_normal"], 4);
    assert!(!m.contains_key("pgscan_direct"));
}

#[test]
fn local_and_global_reclaim_counters_remain_distinct() {
    let mut fields = Fields::new();
    counters(
        &mut fields,
        "pgsteal_proactive 9\npgsteal_direct 3\n",
        RECLAIM,
    );
    let mut local = Fields::new();
    counters(&mut local, "pgsteal_proactive 2\n", RECLAIM);
    for (key, value) in local {
        fields.insert(format!("local_{key}"), value);
    }
    assert_eq!(fields["pgsteal_proactive"], 9);
    assert_eq!(fields["local_pgsteal_proactive"], 2);
}
