//! The allowed differences: where the scripted Dispatch answers an honest flow differently
//! from the service, and why each is accepted.
//!
//! This list is the source of truth for honest-path differences between the scripted Dispatch
//! (`pubky-dispatch-client`'s `testing` module) and the service. A flow's test fails on a
//! difference this list doesn't hold, and on an entry of the flow that matched nothing, so
//! the list can neither miss a difference nor keep one that is gone.
//!
//! What the scripted Dispatch fakes or leaves out beyond honest flows (limits, rates,
//! retention, refusals) is in that module's `FAKES.md`.

use pubky_dispatch_core::time::parse_rfc3339;

use crate::compare::Difference;

/// How an [`Allowed`] entry matches the service's and the scripted Dispatch's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueMatch {
    /// Glob patterns (`*` stands for any run of characters), with [`NOTHING`] for an absent
    /// fact.
    Pattern {
        /// What the service shows; `(nothing)` when it shows nothing there.
        service: &'static str,
        /// What the scripted Dispatch shows; `(nothing)` when it shows nothing there.
        scripted: &'static str,
    },
    /// Two `"time <rfc3339>"` facts whose parsed millisecond timestamps satisfy
    /// `service_ms == scripted_ms + offset_ms`.
    TimeOffset {
        /// Exact millisecond offset by which the service's timestamp must exceed the scripted
        /// Dispatch's timestamp.
        offset_ms: u64,
    },
}

/// One accepted difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowed {
    /// The flow it shows in.
    pub flow: &'static str,
    /// The line's label, as [`crate::trace::Line::label`] gives it. `*` stands for any run
    /// of characters, here and in `fact` and [`ValueMatch::Pattern`].
    pub label: &'static str,
    /// The fact that differs.
    pub fact: &'static str,
    /// How the service's and the scripted Dispatch's values are matched.
    pub values: ValueMatch,
    /// Why the difference is accepted.
    pub reason: &'static str,
    /// The clause of the wire format or the line of `FAKES.md` it follows from.
    pub reference: &'static str,
}

/// What stands for a fact one run didn't show.
pub const NOTHING: &str = "(nothing)";

/// The wire format and `FAKES.md` clauses behind the restart time-floor offset.
const TIME_FLOOR_REFERENCE: &str =
    "Dispatch wire 7.3, \"Time base\"; FAKES.md, \"Accounts and marks\"";

/// Parse a `"time <rfc3339>"` trace fact into Unix milliseconds.
fn parse_time_fact(value: Option<&str>) -> Option<u64> {
    let rfc3339 = value?.strip_prefix("time ")?;
    parse_rfc3339(rfc3339).ok()
}

impl Allowed {
    /// Build an entry that accepts `"time <rfc3339>"` differences only when the service's
    /// parsed timestamp is exactly `offset_ms` milliseconds ahead of the scripted Dispatch's.
    pub const fn time_offset(
        flow: &'static str,
        label: &'static str,
        fact: &'static str,
        offset_ms: u64,
    ) -> Self {
        Self {
            flow,
            label,
            fact,
            values: ValueMatch::TimeOffset { offset_ms },
            reason: AFTER_A_RESTART,
            reference: TIME_FLOOR_REFERENCE,
        }
    }

    /// Replace this entry's explanation while keeping the rest unchanged.
    pub const fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = reason;
        self
    }

    /// Whether this entry allows `difference`.
    pub fn allows(&self, difference: &Difference) -> bool {
        if !matches(self.label, &difference.label) || !matches(self.fact, &difference.fact) {
            return false;
        }
        match self.values {
            ValueMatch::Pattern { service, scripted } => {
                let shown = |value: &Option<String>| value.as_deref().unwrap_or(NOTHING);
                matches(service, shown(&difference.service))
                    && matches(scripted, shown(&difference.scripted))
            }
            ValueMatch::TimeOffset { offset_ms } => {
                let (Some(service_ms), Some(scripted_ms)) = (
                    parse_time_fact(difference.service.as_deref()),
                    parse_time_fact(difference.scripted.as_deref()),
                ) else {
                    return false;
                };
                scripted_ms.checked_add(offset_ms) == Some(service_ms)
            }
        }
    }
}

/// Whether `text` matches `pattern`, where each `*` stands for any run of characters.
fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return text.is_empty();
    };
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut parts = parts.peekable();
    if parts.peek().is_none() {
        return rest.is_empty();
    }
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

/// Why the service's times after a restart lie a minute ahead of the scripted Dispatch's.
const AFTER_A_RESTART: &str = "The service runs again after the restore, the fork, the \
     retirement or the account's return, and its first stamp at the account is the mark's \
     time floor, a minute past the last time it raised it; every time stamped from then on \
     is that one until the clock passes it. The scripted dispatch has no time floor and no \
     restart: it stamps its clock's time. Both times go forward, and the app compares only \
     times of one dispatch.";

/// Every accepted difference, by flow.
pub static ALLOWED: &[Allowed] = &[
    Allowed::time_offset(
        "records, permanent",
        "{alice/phone} GET /v1/{alice}/records/*",
        "header dispatch-server-time",
        60_000,
    )
    .with_reason(
        "The service restarts after the record is lost. Its first read stamps the \
         reserved time floor. The scripted dispatch keeps running at the same clock time.",
    ),
    Allowed::time_offset(
        "recovery notice, a restore behind the mark",
        "*",
        "*",
        60_000,
    ),
    Allowed::time_offset("recovery notice, a fork", "*", "*", 60_000),
    Allowed::time_offset("recovery notice, a kept batch", "*", "*", 60_000),
    Allowed::time_offset("recovery notice, the generation retired", "*", "*", 60_000),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_with_and_without_stars() {
        assert!(matches("status", "status"));
        assert!(!matches("status", "status code"));
        assert!(matches("body.apps*", "body.apps[0].current"));
        assert!(matches("*", ""));
        assert!(matches("body.*.seq", "body.head.seq"));
        assert!(!matches("body.*.seq", "body.head.seq.more"));
        assert!(matches("*seq", "body.head.seq"));
        assert!(!matches("body.*.seq", "body.seq"));
        assert!(matches("a*b*c", "a-b-b-c"));
        assert!(!matches("a*b*c", "a-c"));
    }

    #[test]
    fn test_allowed_entry_names_both_sides() {
        let entry = Allowed {
            flow: "example",
            label: "{alice} GET /v1/{alice}/apps",
            fact: "body.recovery",
            values: ValueMatch::Pattern {
                service: "null",
                scripted: "(nothing)",
            },
            reason: "an example",
            reference: "nowhere",
        };
        let mut difference = Difference {
            line: 3,
            label: "{alice} GET /v1/{alice}/apps".into(),
            fact: "body.recovery".into(),
            service: Some("null".into()),
            scripted: None,
        };
        assert!(entry.allows(&difference));
        difference.scripted = Some("bool true".into());
        assert!(!entry.allows(&difference), "another value there");
        difference.scripted = None;
        difference.label = "{bob} GET /v1/{bob}/apps".into();
        assert!(!entry.allows(&difference), "another call");
    }

    #[test]
    fn test_time_offset_allows_exact_offset_and_rejects_other_diffs() {
        let entry = Allowed::time_offset(
            "example",
            "{alice} GET /v1/{alice}/apps",
            "header dispatch-server-time",
            60_000,
        );
        let diff = |service: Option<&str>, scripted: Option<&str>| Difference {
            line: 1,
            label: "{alice} GET /v1/{alice}/apps".into(),
            fact: "header dispatch-server-time".into(),
            service: service.map(str::to_owned),
            scripted: scripted.map(str::to_owned),
        };

        // Exact +60,000 ms matches, including fractional milliseconds and minute rollovers.
        assert!(entry.allows(&diff(
            Some("time 2026-01-01T00:06:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));
        assert!(entry.allows(&diff(
            Some("time 2026-01-01T00:25:30.000Z"),
            Some("time 2026-01-01T00:24:30.000Z"),
        )));

        // Off by -1 ms (+59,999 ms) or +1 ms (+60,001 ms) is rejected.
        assert!(!entry.allows(&diff(
            Some("time 2026-01-01T00:06:06.249Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));
        assert!(!entry.allows(&diff(
            Some("time 2026-01-01T00:06:06.251Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));

        // Equal or reversed timestamps are rejected.
        assert!(!entry.allows(&diff(
            Some("time 2026-01-01T00:05:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));
        assert!(!entry.allows(&diff(
            Some("time 2026-01-01T00:04:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));

        // Non-time diffs, absent values, missing prefix, and invalid RFC 3339 are rejected.
        assert!(!entry.allows(&diff(Some("200"), Some("404"))));
        assert!(!entry.allows(&diff(
            Some("time 2026-01-01T00:06:06.250Z"),
            Some("text 2026-01-01T00:05:06.250Z"),
        )));
        assert!(!entry.allows(&diff(Some("time 2026-01-01T00:06:06.250Z"), None)));
        assert!(!entry.allows(&diff(None, Some("time 2026-01-01T00:05:06.250Z"))));
        assert!(!entry.allows(&diff(
            Some("2026-01-01T00:06:06.250Z"),
            Some("2026-01-01T00:05:06.250Z"),
        )));
        assert!(!entry.allows(&diff(
            Some("time not-a-timestamp"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));

        // Mismatched label or fact is rejected even with exact +60,000 ms times.
        let mut wrong_label = diff(
            Some("time 2026-01-01T00:06:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        );
        wrong_label.label = "{bob} GET /v1/{bob}/apps".into();
        assert!(!entry.allows(&wrong_label));
        let mut wrong_fact = diff(
            Some("time 2026-01-01T00:06:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        );
        wrong_fact.fact = "body.time".into();
        assert!(!entry.allows(&wrong_fact));

        // Checked arithmetic rejects overflow without panicking.
        let huge = Allowed::time_offset("example", "*", "*", u64::MAX);
        assert!(!huge.allows(&diff(
            Some("time 2026-01-01T00:06:06.250Z"),
            Some("time 2026-01-01T00:05:06.250Z"),
        )));
    }
}
