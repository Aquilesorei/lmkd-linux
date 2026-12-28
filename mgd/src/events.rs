use mgd_common::types::Pid;
use mgd_common::util::unix_timestamp_secs;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const MAX_EVENTS: usize = 100;

pub struct ActionEvent {
    pub timestamp: u64,
    pub action: mgd_common::logger::LogAction,
    pub pid: Pid,
    pub name: String,
    pub detail: String,
}

pub type EventLog = Arc<Mutex<VecDeque<ActionEvent>>>;

pub fn new_log() -> EventLog {
    Arc::new(Mutex::new(VecDeque::with_capacity(MAX_EVENTS)))
}

static GLOBAL: std::sync::OnceLock<EventLog> = std::sync::OnceLock::new();

/// Make `log` reachable by the threads that were not given it.
pub fn set_global(log: &EventLog) {
    let _ = GLOBAL.set(Arc::clone(log));
}

pub fn push_global(action: mgd_common::logger::LogAction, pid: Pid, name: &str, detail: &str) {
    if let Some(log) = GLOBAL.get() {
        push(log, action, pid, name, detail);
    }
}

pub fn push(
    log: &EventLog,
    action: mgd_common::logger::LogAction,
    pid: Pid,
    name: &str,
    detail: &str,
) {
    let event = ActionEvent {
        timestamp: unix_timestamp_secs(),
        action,
        pid,
        name: name.to_string(),
        detail: detail.to_string(),
    };
    let mut q = log.lock().unwrap();
    if q.len() >= MAX_EVENTS {
        q.pop_front();
    }
    q.push_back(event);
}
