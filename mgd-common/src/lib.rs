pub mod error;
pub mod gpu;
pub mod logger;
pub mod meminfo;
pub mod output;
pub mod plugin;
pub mod process;
pub mod protocol;
pub mod psi;
pub mod socket;
pub mod types;
pub mod util;
pub mod zram;

#[cfg(feature = "management")]
pub mod desktop;
#[cfg(feature = "management")]
pub mod settings;
#[cfg(feature = "management")]
pub mod usage;

#[cfg(feature = "management")]
pub mod calibration;
