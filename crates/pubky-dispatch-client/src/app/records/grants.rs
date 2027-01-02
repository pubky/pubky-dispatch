//! The writer's certificates and their standing (Dispatch wire 6.2, steps 1, 4 and 5).

use std::cmp::Reverse;

use super::{AppCert, DeleteState, IdentityDoc, RecordPut, Standing, WriterCerts};

/// Whether this certificate can be used to judge the write (Dispatch wire 6.2 step 4).
/// Without a verified date a removed writer's write can only be held as doubtful.
pub(super) fn counts_at(standing: Standing, time: Option<u64>) -> bool {
    match time {
        Some(at) => standing.counts_for_write_at(at),
        None => standing.current_now() || matches!(standing, Standing::Removed { .. }),
    }
}

/// Whether `cert` was in force at a write at `time`, by the newest own `identity.json`:
/// its standing counts then, and it hadn't expired (Dispatch wire 6.2 "Accepting a write"
/// step 4).
pub(in crate::app) fn in_force(doc: &IdentityDoc, cert: &AppCert, time: Option<u64>) -> bool {
    counts_at(doc.standing(&cert.app_id(), &cert.hash()), time)
        && time.is_none_or(|t| !cert.expired_at(t))
}

/// For a policy with separate roles the selected scope must already have been granted
/// at the authenticated time of the signed operation (Dispatch wire 6.2, step 5).
pub(in crate::app) fn holds_write_role(cert: &AppCert, put: &RecordPut, time: Option<u64>) -> bool {
    (!put.policy.has_operation_scopes() || time.is_none_or(|t| cert.valid_at(t)))
        && put.allows_writer(cert)
}

/// Standing and write-role check for a retained deletion observation or its predecessor
/// (Dispatch spec 10.3 check 2).
///
/// Unifies deletion grant checks with [`in_force`] and [`holds_write_role`] while preserving
/// the local standing rule for an own uniform-policy predecessor (whose standing still
/// obeys removal cutoffs) and avoiding an unverified-time failure when no document or write
/// time is available yet.
pub(in crate::app) fn deletion_grant_counts(
    cert: &AppCert,
    put: &RecordPut,
    time: Option<u64>,
    doc: Option<&IdentityDoc>,
    own_app_id: Option<[u8; 16]>,
) -> bool {
    let uniform_own = own_app_id == Some(cert.app_id()) && !put.policy.has_operation_scopes();
    if let Some((doc, at)) = doc.zip(time) {
        let standing = doc.standing(&cert.app_id(), &cert.hash());
        if uniform_own {
            return !matches!(standing, Standing::Removed { .. })
                || standing.counts_for_write_at(at);
        }
        if !in_force(doc, cert, Some(at)) {
            return false;
        }
    }
    uniform_own || holds_write_role(cert, put, time)
}

impl WriterCerts {
    /// The certificate a write is judged with (Dispatch wire 6.2 "Accepting a write" steps 1,
    /// 4 and 5, 7.4.9). A write names no certificate: every certificate of its writer has
    /// the signing key that verifies it. So it is judged with one of the writer's
    /// certificates that counts for it, in force at its time and holding the scopes it needs:
    /// the record view's `cert`, the one the service checked the write against, when it
    /// counts, so a renewal later doesn't change what an earlier write is judged with;
    /// else a known certificate, of those the one in the best standing now, which still
    /// authorizes the write when nothing dates it, as after an upload. When none counts,
    /// the view's `cert`, or a known certificate in force, or the one in the best standing now,
    /// whose failure the checks give: the newest of those that hold the scopes, if any does.
    pub(super) fn write_cert(
        &self,
        doc: &IdentityDoc,
        writer: &[u8; 16],
        time: Option<u64>,
        put: &RecordPut,
        own: bool,
    ) -> Option<AppCert> {
        // An own write under a uniform policy already passed its local scope check.
        // Its certificate still has to meet the removal cutoffs (Dispatch wire 6.2 step 4).
        let own_removed = own && !put.policy.has_operation_scopes() && doc.lists_removed(writer);
        let counts = |cert: &AppCert| {
            if own_removed {
                return counts_at(doc.standing(&cert.app_id(), &cert.hash()), time);
            }
            (own && time.is_none() && put.policy.has_operation_scopes())
                || in_force(doc, cert, time)
        };
        let grants = |cert: &AppCert| own_removed || holds_write_role(cert, put, time);
        if let Some(cert) = self
            .view
            .as_ref()
            .filter(|cert| counts(cert) && grants(cert))
        {
            return Some(cert.clone());
        }
        let rank = |cert: &&AppCert| match doc.standing(&cert.app_id(), &cert.hash()) {
            Standing::Listed => 0,
            Standing::RenewedOpen => 1,
            Standing::RenewedClosed { .. } => 2,
            Standing::Removed { .. } => 3,
            Standing::None => 4,
        };
        let mut counting: Vec<&AppCert> = self.known.iter().filter(|cert| counts(cert)).collect();
        counting.sort_by_key(|cert| (rank(cert), cert.issued_at()));
        if let Some(cert) = counting.iter().find(|cert| grants(cert)) {
            return Some((*cert).clone());
        }
        if let Some(cert) = &self.view {
            return Some(cert.clone());
        }
        counting.first().map(|cert| (*cert).clone()).or_else(|| {
            let order = |c: &&AppCert| (rank(c), !grants(c), Reverse(c.issued_at()));
            self.known.iter().min_by_key(order).cloned()
        })
    }

    /// Whether the newest own `identity.json` names a certificate of `writer` in force at
    /// `time` that the app doesn't hold (Dispatch wire 6.2 "Accepting a write" step 1); when
    /// nothing dates the write, one that counts without a date.
    pub(super) fn unheld_in_force(
        &self,
        doc: &IdentityDoc,
        writer: &[u8; 16],
        time: Option<u64>,
    ) -> bool {
        let held: Vec<[u8; 32]> = self
            .known
            .iter()
            .chain(self.view.as_ref())
            .map(AppCert::hash)
            .collect();
        doc.listed_cert(writer)
            .into_iter()
            .chain(
                doc.body()
                    .renewed
                    .iter()
                    .filter(|entry| &entry.app_id == writer)
                    .map(|entry| entry.cert),
            )
            .any(|hash| counts_at(doc.standing(writer, &hash), time) && !held.contains(&hash))
    }

    /// A grant can excuse a proved delete even when a backdated removal or a
    /// missing renewal prevents the reader from taking it (Dispatch spec 10.3).
    pub(super) fn excuses_delete(
        &self,
        doc: &IdentityDoc,
        writer: &[u8; 16],
        put: &RecordPut,
        time: Option<u64>,
        listed: Option<&AppCert>,
    ) -> bool {
        let excused_by_standing = |c: &AppCert| {
            if !holds_write_role(c, put, time) || time.is_some_and(|t| c.expired_at(t)) {
                return false;
            }
            match doc.standing(writer, &c.hash()) {
                Standing::Removed {
                    distrust_from,
                    until,
                } => time.is_some_and(|t| t > distrust_from && until.is_none_or(|end| t < end)),
                Standing::None => listed.is_none_or(|listed| c.issued_at() > listed.issued_at()),
                Standing::Listed | Standing::RenewedOpen | Standing::RenewedClosed { .. } => false,
            }
        };
        self.view.iter().chain(&self.known).any(excused_by_standing)
    }
}

/// A delete granted by a history's policy, subject to the writer's standing
/// (Dispatch spec 8.2). Only an opened delete can be taken without a copy.
#[derive(Clone, Copy)]
pub(super) enum HistoryDelete {
    None,
    KeepCopy { newer_than_listed: bool },
    Take,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StandingDecision {
    Accept,
    Doubtful,
    Unnamed,
    Invalid(&'static str),
}

impl StandingDecision {
    // Test expiry before scopes, and neither can override a refusal on standing.
    // Own writes with a uniform policy already passed the local check (Dispatch wire 6.2).
    pub(super) fn check_role(self, uniform_own: bool, expired: bool, has_role: bool) -> Self {
        match self {
            Self::Invalid(_) | Self::Unnamed => self,
            _ if uniform_own => self,
            _ if expired => {
                Self::Invalid("Dispatch wire 6.2 step 4: the certificate had expired at the write")
            }
            _ if !has_role => Self::Invalid(
                "Dispatch wire 6.2 step 5: the writer lacks a scope the write needs, at the write",
            ),
            _ => self,
        }
    }
}

/// Step 4 of Dispatch wire 6.2. A local standing check never overrides removal.
/// The caller decides what to retain or report using the evidence it holds.
pub(super) fn judge_standing(
    standing: Standing,
    time: Option<u64>,
    own_checked: bool,
    delete: HistoryDelete,
) -> StandingDecision {
    use StandingDecision::{Accept, Doubtful, Invalid, Unnamed};

    match standing {
        Standing::Listed | Standing::RenewedOpen => Accept,
        Standing::RenewedClosed { .. } | Standing::None if own_checked => Accept,
        Standing::RenewedClosed { .. } => match time {
            Some(t) if !standing.counts_for_write_at(t) => Invalid(
                "Dispatch wire 6.2 step 4: an earlier certificate's write dated after its renewal closed",
            ),
            Some(_) => Accept,
            // Without a date the service's word alone cannot justify naming an app
            // (Dispatch wire 7.4.9). Keep an opened delete doubtful.
            None if matches!(delete, HistoryDelete::Take) => Doubtful,
            None => Unnamed,
        },
        Standing::Removed {
            distrust_from,
            until,
        } => match time {
            Some(t)
                if !matches!(delete, HistoryDelete::None)
                    && t > distrust_from
                    && until.is_none_or(|end| t < end) =>
            {
                if matches!(delete, HistoryDelete::KeepCopy { .. }) {
                    Unnamed
                } else {
                    Doubtful
                }
            }
            Some(t) if !standing.counts_for_write_at(t) => Invalid(if t > distrust_from {
                "Dispatch wire 6.2 step 4: a removed app's write after distrust_from"
            } else {
                "Dispatch wire 6.2 step 4: a removed app's write at or after its renewal cutoff"
            }),
            Some(_) => Accept,
            None => Doubtful,
        },
        Standing::None => match delete {
            HistoryDelete::KeepCopy {
                newer_than_listed: true,
            } => Unnamed,
            _ => Invalid("Dispatch wire 6.2 step 4: the writer has no standing"),
        },
    }
}

// Every reader can seal an empty value. Keep it only with a certificate granting the
// delete, never as taken if the writer failed standing (Dispatch wire 6.2 steps 4 and 5).
pub(super) fn unnamed_delete(
    read: Option<DeleteState>,
    has_history: bool,
    grants_delete: bool,
) -> Option<DeleteState> {
    read.filter(|_| has_history && grants_delete)
        .map(|state| state.min(DeleteState::NotTaken))
}

#[cfg(test)]
mod tests {
    use super::DeleteState::{NotTaken, Taken, Unopened};
    use super::StandingDecision::{Accept, Doubtful, Invalid, Unnamed};
    use super::unnamed_delete;
    use super::{HistoryDelete, Standing, judge_standing};

    #[test]
    fn test_unnamed_delete_never_erases_a_held_copy() {
        for (read, kept) in [
            (None, None),
            (Some(Unopened), Some(Unopened)),
            (Some(Taken), Some(NotTaken)),
        ] {
            assert!(unnamed_delete(read, true, true) == kept);
            assert!(unnamed_delete(read, true, false).is_none());
            assert!(unnamed_delete(read, false, true).is_none());
        }
    }

    const KEEP: HistoryDelete = HistoryDelete::KeepCopy {
        newer_than_listed: false,
    };

    #[test]
    fn test_removed_writer_history_delete_respects_both_cutoffs() {
        let removed = Standing::Removed {
            distrust_from: 10,
            until: Some(20),
        };
        for own_checked in [false, true] {
            let judge = |at, delete| judge_standing(removed, at, own_checked, delete);
            for delete in [HistoryDelete::None, KEEP, HistoryDelete::Take] {
                assert_eq!(judge(Some(10), delete), Accept);
                assert!(matches!(judge(Some(20), delete), Invalid(_)));
                assert_eq!(judge(None, delete), Doubtful);
            }
            assert!(matches!(judge(Some(11), HistoryDelete::None), Invalid(_)));
            assert_eq!(judge(Some(11), KEEP), Unnamed);
            assert_eq!(judge(Some(11), HistoryDelete::Take), Doubtful);
        }
    }

    #[test]
    fn test_write_standing_precedes_expiry_and_scope_checks() {
        for own in [false, true] {
            assert_eq!(Unnamed.check_role(own, true, false), Unnamed);
            let refusal = Invalid("standing");
            assert_eq!(refusal.check_role(own, true, false), refusal);
        }
        for decision in [Accept, Doubtful] {
            assert_eq!(decision.check_role(true, true, false), decision);
            assert_eq!(decision.check_role(false, false, true), decision);
            let expired = decision.check_role(false, true, true);
            let missing = decision.check_role(false, false, false);
            assert!(matches!(expired, Invalid(_)));
            assert!(matches!(missing, Invalid(_)));
            assert_ne!(expired, missing);
            assert_eq!(decision.check_role(false, true, false), expired);
        }
    }

    #[test]
    fn test_closed_renewal_needs_a_date_unless_checked_locally() {
        let closed = Standing::RenewedClosed { until: 20 };
        let judge = |at, delete| judge_standing(closed, at, false, delete);
        assert_eq!(judge(None, HistoryDelete::None), Unnamed);
        assert_eq!(judge(None, KEEP), Unnamed);
        assert_eq!(judge(None, HistoryDelete::Take), Doubtful);
        assert_eq!(judge(Some(19), HistoryDelete::Take), Accept);
        assert!(matches!(judge(Some(20), HistoryDelete::Take), Invalid(_)));
        assert_eq!(
            judge_standing(closed, None, true, HistoryDelete::None),
            Accept
        );
    }

    #[test]
    fn test_unlisted_certificate_excuses_only_a_newer_delete_with_a_copy() {
        let judge = |delete| judge_standing(Standing::None, Some(10), false, delete);
        assert!(matches!(judge(KEEP), Invalid(_)));
        assert!(matches!(judge(HistoryDelete::Take), Invalid(_)));
        assert_eq!(
            judge(HistoryDelete::KeepCopy {
                newer_than_listed: true
            }),
            Unnamed
        );
    }

    #[test]
    fn test_deletion_grant_counts_unifies_expiry_standing_and_uniform_own_rule() {
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::ops::{IdInputs, RecordPut, RecordVersion};
        use pubky_dispatch_core::records::{
            AppCert, AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, ListedApp,
            RemovedApp,
        };
        use pubky_dispatch_core::sealed::SealedValue;

        let id_key = IdentityKey::from_secret([5; 32]);
        let app_keys = AppKeys::from_secrets([6; 32], [7; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["scope-a".into()],
                &[],
                100,
                500,
            ),
        )
        .unwrap();
        let make_doc = |change: &dyn Fn(&mut IdentityBody)| {
            let mut body = IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://dispatch.example", [9; 32]),
                IdentityPolicy::default(),
            );
            change(&mut body);
            IdentityDoc::sign(&id_key, body).unwrap()
        };
        let listed_doc = make_doc(&|b| {
            b.apps.push(ListedApp {
                app_id: cert.app_id(),
                cert: cert.hash(),
            });
        });
        let removed_doc = make_doc(&|b| {
            b.removed.push(RemovedApp {
                app_id: cert.app_id(),
                distrust_from: 250,
            });
        });
        let uniform = Policy::new("scope-a", &["scope-a"]);
        let key = [1; 32];
        let scope_key = id_key.scope_key(1, "scope-a");
        let sealed =
            SealedValue::seal(&scope_key, &id_key.public(), 1, "scope-a", &key, b"").unwrap();
        let uniform_put = RecordPut {
            key,
            collection: [2; 32],
            policy: uniform,
            expected_version: RecordVersion::new(1, 1),
            value_sealed: sealed,
            id_inputs: IdInputs {
                blinded_key: [3; 32],
            },
        };

        // Foreign writer under uniform policy: valid before expiry, rejected at/after expiry.
        assert!(super::deletion_grant_counts(
            &cert,
            &uniform_put,
            Some(499),
            Some(&listed_doc),
            None
        ));
        assert!(!super::deletion_grant_counts(
            &cert,
            &uniform_put,
            Some(500),
            Some(&listed_doc),
            None
        ));

        // Own uniform-policy writer keeps local standing unless removed past distrust_from.
        assert!(super::deletion_grant_counts(
            &cert,
            &uniform_put,
            Some(600),
            Some(&listed_doc),
            Some(cert.app_id())
        ));
        assert!(super::deletion_grant_counts(
            &cert,
            &uniform_put,
            Some(250),
            Some(&removed_doc),
            Some(cert.app_id())
        ));
        assert!(!super::deletion_grant_counts(
            &cert,
            &uniform_put,
            Some(251),
            Some(&removed_doc),
            Some(cert.app_id())
        ));

        // Without doc/time, checks role only.
        assert!(super::deletion_grant_counts(
            &cert,
            &uniform_put,
            None,
            None,
            None
        ));
    }
}
