//! What cleaning programs (`idle_apps`) and files (`tmp_clean`) have in common.

use mgd_common::settings::CleanMode;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Trigger {
    /// Confirmed by the user in `mgctl clean`.
    Request,
    Automatic,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "on request",
            Self::Automatic => "automatically",
        }
    }
    /// Does the mode of the rule allow acting this way?
    pub fn allowed_by(self, mode: CleanMode) -> Result<(), String> {
        mode.require_clean()?;
        if self == Self::Automatic && mode != CleanMode::Auto {
            return Err("its rule requires a confirmation".into());
        }
        Ok(())
    }
}

/// When each rule last cleaned something, for its cooldown. A request counts, but is
/// never held back. Forgotten on restart, like the idle times themselves.
#[derive(Default)]
pub struct LastActions(HashMap<String, Instant>);

pub static LAST_ACTIONS: LazyLock<Mutex<LastActions>> = LazyLock::new(Default::default);

impl LastActions {
    pub fn ready(&self, rule: &str, cooldown_sec: u64, now: Instant) -> Result<(), String> {
        let cooldown = Duration::from_secs(cooldown_sec);
        match self.0.get(rule) {
            Some(at) if now.saturating_duration_since(*at) < cooldown => {
                Err("its rule acted recently (cooldown_sec)".into())
            }
            _ => Ok(()),
        }
    }
    pub fn record(&mut self, rule: String, now: Instant) {
        self.0.insert(rule, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mode_allows_what_it_says() {
        use CleanMode::*;
        let allowed =
            |mode| [Trigger::Automatic, Trigger::Request].map(|t| t.allowed_by(mode).is_ok());
        assert_eq!(allowed(Auto), [true, true]);
        assert_eq!(allowed(ManualOnly), [false, true]);
        assert_eq!(allowed(Observe), [false, false]);
        assert_eq!(CleanMode::default(), Auto);
    }

    #[test]
    fn a_cooldown_holds_back_its_own_rule_only() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut last = LastActions::default();
        assert!(last.ready("foo", 100, start).is_ok());
        last.record("foo".into(), start);
        assert!(last.ready("foo", 100, at(99)).is_err());
        assert!(last.ready("foo", 100, at(100)).is_ok());
        assert!(last.ready("foo", 0, start).is_ok());
        assert!(last.ready("bar", 100, at(1)).is_ok());
    }
}
