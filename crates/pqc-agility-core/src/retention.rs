//! Retention-aware erasure decisions (Blueprint Section 9.8). Sans-I/O.
//!
//! The application supplies retention constraints (the library interprets no regulation): per
//! data subject and optionally per key label, either a fixed end date or a number of days after an
//! application-reported trigger, each with a basis reference. A label is erasable on day `D` when
//! no legal hold applies and every active constraint covering it has ended (`retain_until < D`, or
//! `trigger_occurred_on + days < D`). A constraint whose trigger has not occurred blocks
//! indefinitely.

/// How long a constraint retains data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetentionRule {
    /// Retain until this date (inclusive), `YYYY-MM-DD`.
    Until(String),
    /// Retain for `days` after the application reports `trigger` (e.g., `loan_settled`).
    AfterTrigger {
        /// Trigger name (`[a-z][a-z0-9_]*`).
        trigger: String,
        /// Days after the trigger date.
        days: u32,
    },
}

/// One constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionConstraint {
    /// `None`: every label of the data subject.
    pub key_label: Option<String>,
    /// Legal basis or rule reference supplied by the application.
    pub basis_ref: String,
    /// The rule.
    pub rule: RetentionRule,
    /// When the trigger occurred (trigger rules), `YYYY-MM-DD`.
    pub trigger_occurred_on: Option<String>,
}

impl RetentionConstraint {
    /// Last retained day, or `None` while the trigger is outstanding.
    pub fn retained_until(&self) -> Option<String> {
        match &self.rule {
            RetentionRule::Until(d) => Some(d.clone()),
            RetentionRule::AfterTrigger { days, .. } => {
                add_days(self.trigger_occurred_on.as_deref()?, i64::from(*days))
            }
        }
    }

    fn covers(&self, key_label: &str) -> bool {
        self.key_label.as_deref().is_none_or(|l| l == key_label)
    }
}

/// The decision for one key label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelDecision {
    /// Erase now.
    Erasable,
    /// Keep for now.
    Deferred {
        /// Last retained day across the constraints; `None` while a trigger or a legal hold is
        /// outstanding.
        until: Option<String>,
        /// Basis references of the constraints still in force.
        bases: Vec<String>,
        /// A legal hold applies.
        legal_hold: bool,
    },
}

impl LabelDecision {
    /// The first day processing can erase the label, if known.
    pub fn next_due(&self) -> Option<String> {
        match self {
            Self::Erasable => None,
            Self::Deferred {
                until: Some(u),
                legal_hold: false,
                ..
            } => add_days(u, 1),
            Self::Deferred { .. } => None,
        }
    }
}

/// Decides whether `key_label` may be erased on `today` (`YYYY-MM-DD`).
pub fn decide(
    constraints: &[RetentionConstraint],
    key_label: &str,
    legal_hold: bool,
    today: &str,
) -> LabelDecision {
    let mut bases = Vec::new();
    let mut until: Option<String> = None;
    let mut open = false;
    for c in constraints.iter().filter(|c| c.covers(key_label)) {
        match c.retained_until() {
            Some(end) if end.as_str() < today => {}
            Some(end) => {
                bases.push(c.basis_ref.clone());
                if until.as_ref().is_none_or(|u| end > *u) {
                    until = Some(end);
                }
            }
            None => {
                bases.push(c.basis_ref.clone());
                open = true;
            }
        }
    }
    if bases.is_empty() && !legal_hold {
        return LabelDecision::Erasable;
    }
    LabelDecision::Deferred {
        until: if open || legal_hold { None } else { until },
        bases,
        legal_hold,
    }
}

/// Whether `s` is a valid `YYYY-MM-DD` date.
pub fn is_date(s: &str) -> bool {
    days_from_civil(s).is_some()
}

/// `date` plus `days` (negative to subtract).
pub fn add_days(date: &str, days: i64) -> Option<String> {
    let (y, m, d) = civil_from_days(days_from_civil(date)?.checked_add(days)?);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (H. Hinnant's algorithm).
#[allow(clippy::arithmetic_side_effects)] // bounded: four-digit years
fn days_from_civil(date: &str) -> Option<i64> {
    let mut it = date.split('-');
    let (ys, ms, ds) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || ys.len() != 4 || ms.len() != 2 || ds.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (ys.parse().ok()?, ms.parse().ok()?, ds.parse().ok()?);
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[allow(clippy::arithmetic_side_effects)] // bounded: derived from four-digit years
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn until(label: Option<&str>, basis: &str, d: &str) -> RetentionConstraint {
        RetentionConstraint {
            key_label: label.map(Into::into),
            basis_ref: basis.into(),
            rule: RetentionRule::Until(d.into()),
            trigger_occurred_on: None,
        }
    }

    fn after(
        label: Option<&str>,
        basis: &str,
        trigger: &str,
        days: u32,
        on: Option<&str>,
    ) -> RetentionConstraint {
        RetentionConstraint {
            key_label: label.map(Into::into),
            basis_ref: basis.into(),
            rule: RetentionRule::AfterTrigger {
                trigger: trigger.into(),
                days,
            },
            trigger_occurred_on: on.map(Into::into),
        }
    }

    #[test]
    fn dates() {
        assert_eq!(add_days("2026-12-31", 1).unwrap(), "2027-01-01");
        assert_eq!(add_days("2028-02-28", 1).unwrap(), "2028-02-29");
        assert_eq!(add_days("2026-03-01", -1).unwrap(), "2026-02-28");
        assert_eq!(add_days("1970-01-01", 0).unwrap(), "1970-01-01");
        assert!(!is_date("2026-02-29") && is_date("2028-02-29") && !is_date("2026-1-01"));
    }

    #[test]
    fn decisions() {
        let today = "2026-12-20";
        // No constraint: erasable.
        assert_eq!(
            decide(&[], "marketing", false, today),
            LabelDecision::Erasable
        );
        // Constraints cover their label (or every label).
        let c = vec![
            until(Some("kyc"), "AML 5y", "2031-12-31"),
            after(None, "loan records", "loan_settled", 2557, None),
        ];
        assert_eq!(
            decide(&c, "kyc", false, today),
            LabelDecision::Deferred {
                until: None,
                bases: vec!["AML 5y".into(), "loan records".into()],
                legal_hold: false
            }
        );
        // The trigger is reported: the period runs from it; the latest end wins.
        let c = vec![
            until(Some("kyc"), "AML 5y", "2031-12-31"),
            after(None, "loan records", "loan_settled", 30, Some("2026-12-01")),
        ];
        let d = decide(&c, "kyc", false, today);
        assert_eq!(
            d,
            LabelDecision::Deferred {
                until: Some("2031-12-31".into()),
                bases: vec!["AML 5y".into(), "loan records".into()],
                legal_hold: false
            }
        );
        assert_eq!(d.next_due().unwrap(), "2032-01-01");
        assert_eq!(
            decide(&c, "marketing", false, today),
            LabelDecision::Deferred {
                until: Some("2026-12-31".into()),
                bases: vec!["loan records".into()],
                legal_hold: false
            }
        );
        assert_eq!(
            decide(&c, "marketing", false, "2027-01-01"),
            LabelDecision::Erasable
        );
        assert_eq!(
            decide(&c, "marketing", false, "2026-12-31"),
            LabelDecision::Deferred {
                until: Some("2026-12-31".into()),
                bases: vec!["loan records".into()],
                legal_hold: false
            },
            "the end date is retained"
        );
        // A legal hold defers with no known end.
        let held = decide(&[], "marketing", true, today);
        assert_eq!(
            held,
            LabelDecision::Deferred {
                until: None,
                bases: vec![],
                legal_hold: true
            }
        );
        assert!(held.next_due().is_none());
    }
}
