use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub type History = BTreeMap<String, Usage>;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Usage {
    /// Includes historical counts. Only confirmed_launches is reliable.
    pub launches: u64,
    pub confirmed_launches: u64,
    pub uncertain_observations: u64,
    pub foreground_samples: u64,
    pub assessed_samples: u64,
    pub protected_samples: u64,
    pub days: u64,
    pub last_seen: u64,
    pub running_secs: f64,
    pub foreground_secs: Option<f64>,
    pub transitions: Option<u64>,
    pub mean_return_secs: Option<f64>,
    pub returns: u64,
    pub mean_rss_kb: f64,
    pub peak_rss_kb: u64,
    pub mean_cpu_pct: Option<f64>,
    pub cpu_samples: u64,
    pub samples: u64,
    pub growing_samples: u64,
    pub reclaim_requests: u64,
    pub accepted_requests: u64,
    pub sustained: u64,
    pub adverse: u64,
    pub post_refaults: Option<u64>,
    pub protection_votes: u64,
}
pub fn path() -> std::path::PathBuf {
    crate::util::home_dir().join(".local/share/mgd/usage.json")
}
pub fn load() -> std::io::Result<History> {
    let mut data: History = read_private(&path())?;
    data.retain(|k, _| crate::settings::valid_id(k));
    Ok(data)
}
/// A JSON file only its owner may read. Missing: the default value; anything
/// suspicious or unreadable: an error, so that the caller does not write over it.
pub fn read_private<T: serde::de::DeserializeOwned + Default>(
    path: &std::path::Path,
) -> std::io::Result<T> {
    use std::io::Read;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e),
    };
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.len() > 8_388_608
        || meta.uid() != crate::util::current_uid()
        || meta.mode() & 0o077 != 0
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(serde_json::from_reader(file.take(8_388_609))?)
}
/// Atomic, mode 0600, in a directory created with mode 0700.
pub fn write_private(path: &std::path::Path, data: &impl Serialize) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())?;
    crate::settings::atomic(path, &serde_json::to_vec(data)?)
}
