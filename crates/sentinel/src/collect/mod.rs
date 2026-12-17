//! Collectors. M0: journald and /proc. Files, D-Bus, root facts and active
//! checks arrive in M1.

pub mod journald;
pub mod procfs;
