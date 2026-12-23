use std::path::PathBuf;

pub(super) fn selected() -> Result<(String, Option<PathBuf>), String> {
    if !cfg!(test) {
        for path in [
            mgd_common::util::home_dir().join(".config/mgd/priorities.toml"),
            PathBuf::from("/etc/mgd/priorities.toml"),
        ] {
            match std::fs::read_to_string(&path) {
                Ok(s) => return Ok((s, Some(path))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("cannot read priorities: {e}")),
            }
        }
    }
    Ok((super::BUILTIN_CONFIG.to_owned(), None))
}
