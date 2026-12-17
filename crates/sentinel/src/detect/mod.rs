//! Detectors turn the metric store (and later, templates) into [`Signal`]s.
//! M0 ships the rule detector; baseline, template, absence and change
//! detectors arrive in M1/M2 and emit the same type.

pub mod pattern;
pub mod rule;

use std::time::Duration;

use sentinel_proto::{Severity, SignalPayload};

#[derive(Debug, Clone, PartialEq)]
pub struct Signal {
    pub detector: &'static str,
    /// Stable per detector: same condition, same key.
    pub key: String,
    pub severity: Severity,
    pub series: Option<String>,
    pub value: f64,
    pub expected: Option<f64>,
    pub z: Option<f64>,
    /// How long the detector looks before firing; resolution waits twice this.
    pub window: Duration,
    pub title: String,
    pub transport_sensitive: bool,
}

impl Signal {
    pub fn payload(&self) -> SignalPayload {
        SignalPayload {
            detector: self.detector.to_string(),
            key: self.key.clone(),
            severity: self.severity,
            series: self.series.clone(),
            value: crate::metrics::round4(self.value),
            expected: self.expected,
            z: self.z,
        }
    }
}
