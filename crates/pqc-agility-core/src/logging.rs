//! Structured security events (Blueprint Section 9.6).
//!
//! Callers see only the uniform error (`CRYPTO_OPERATION_FAILED`) and its correlation identifier;
//! the internal reason is recorded here under the same identifier. Events carry the operation,
//! outcome, reason code, correlation identifier, service, and time—never plaintext, key material,
//! ciphertext, signatures, blind indexes, or record keys (which may themselves be personal data).
//!
//! The engine records every failed operation and the successful completion of operations that
//! change protection state (erasure, legal holds, reinstatement, rotation, rewrapping, rotation
//! validation). A sink must not block for long and must not fail the operation; write errors are
//! ignored.

use std::io::Write;
use std::sync::{Mutex, PoisonError};

use crate::crypto_core::Reason;

/// Outcome of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Completed.
    Success,
    /// Failed with the uniform error.
    Failure,
}

impl Outcome {
    /// The log value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

/// One security event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Unix milliseconds.
    pub time_ms: u64,
    /// The engine's service name.
    pub service: String,
    /// Engine operation (for example, `open_field`).
    pub operation: &'static str,
    /// Outcome.
    pub outcome: Outcome,
    /// Internal reason code of a failure ([`Reason::as_str`]).
    pub reason: Option<Reason>,
    /// The correlation identifier returned to the caller with the error.
    pub correlation_id: Option<String>,
}

impl SecurityEvent {
    /// One JSON object, without a trailing newline.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "time_ms": self.time_ms,
            "service": self.service,
            "operation": self.operation,
            "outcome": self.outcome.as_str(),
            "reason": self.reason.map(Reason::as_str),
            "correlation_id": self.correlation_id,
        })
        .to_string()
    }
}

/// Receives security events (`ILogSink`).
pub trait EventSink: Send + Sync {
    /// Records an event. Must not panic; failures to write are ignored.
    fn record(&self, event: &SecurityEvent);
}

/// Discards events (the default).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSink;

impl EventSink for NoopSink {
    fn record(&self, _event: &SecurityEvent) {}
}

/// Writes one JSON object per line (for log shippers).
#[derive(Debug)]
pub struct JsonLinesSink<W: Write + Send> {
    out: Mutex<W>,
}

impl<W: Write + Send> JsonLinesSink<W> {
    /// Writes to `out` (for example, `std::io::stderr()` or a file).
    pub fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
        }
    }

    /// The writer, after the last event.
    pub fn into_inner(self) -> W {
        self.out
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<W: Write + Send> EventSink for JsonLinesSink<W> {
    fn record(&self, event: &SecurityEvent) {
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = writeln!(out, "{}", event.to_json());
    }
}

/// Keeps events in memory (tests, diagnostics).
#[derive(Debug, Default)]
pub struct MemorySink {
    events: Mutex<Vec<SecurityEvent>>,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// The events recorded so far.
    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for MemorySink {
    fn record(&self, event: &SecurityEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
    }
}

/// Operations whose success is recorded (they change protection state).
pub const AUDITED_OPERATIONS: &[&str] = &[
    "erase_data_subject",
    "reinstate_data_subject",
    "set_legal_hold",
    "release_legal_hold",
    "rewrap_subject_keys",
    "rotate_batch",
    "validate_batch",
];

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn json_lines() {
        let sink = JsonLinesSink::new(Vec::new());
        let e = SecurityEvent {
            time_ms: 1,
            service: "crm".into(),
            operation: "open_field",
            outcome: Outcome::Failure,
            reason: Some(Reason::MacInvalid),
            correlation_id: Some("0190f1a2-7b3c-7000-8000-000000000000".into()),
        };
        sink.record(&e);
        let text = String::from_utf8(sink.out.into_inner().unwrap()).unwrap();
        let v: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(v["reason"], "mac_invalid");
        assert_eq!(v["outcome"], "failure");
        assert_eq!(v["operation"], "open_field");
        assert!(text.ends_with('\n'));
    }
}
