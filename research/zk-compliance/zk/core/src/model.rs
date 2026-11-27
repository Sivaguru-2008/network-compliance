//! The vendor-neutral baseline, reduced to what evaluation reads.
//!
//! Mirrors `auditor.models.observation.Observation`: a value is worthless without
//! the evidence state behind it, and that state is what lets the evaluator refuse
//! to turn missing evidence into PASS.

use alloc::collections::BTreeMap;
use serde_json::Value;

/// One normalized setting and how it is known.
#[derive(Clone, Debug, PartialEq)]
pub enum Obs {
    /// Explicit evidence at a 1-based configuration line (`None` when the
    /// reference cites an empty line, e.g. every VTY transport is `none`).
    Found { value: Value, line: Option<usize> },
    /// No line exists, and for this vendor and setting that absence is
    /// conclusive evidence of `value`.
    Absent { value: Value },
    /// No conclusive evidence either way: evaluation must escalate.
    Unknown,
    /// The parser does not evaluate this field.
    Unsupported,
}

impl Obs {
    pub fn detected(&self) -> bool {
        matches!(self, Obs::Found { .. } | Obs::Absent { .. })
    }

    pub fn unsupported(&self) -> bool {
        matches!(self, Obs::Unsupported)
    }

    pub fn value(&self) -> &Value {
        match self {
            Obs::Found { value, .. } | Obs::Absent { value } => value,
            Obs::Unknown | Obs::Unsupported => &Value::Null,
        }
    }

    pub fn line(&self) -> Option<usize> {
        match self {
            Obs::Found { line, .. } => *line,
            _ => None,
        }
    }
}

/// Field name -> observation. Field names match `SecurityBaselineModel`.
pub type Baseline = BTreeMap<&'static str, Obs>;
