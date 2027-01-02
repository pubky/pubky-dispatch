//! `identity.json` copies (Dispatch spec 4.3; Dispatch wire 3.3): the app's own and its
//! senders'.
//!
//! For every identity the app keeps the newest copy it took, from any source (the
//! approval, its Dispatch's feed and directory, the Homeserver), and for its own the version
//! and generation floor and the hash of every body it saw by version:
//!
//! - an older copy is ignored: readers use the higher version;
//! - another body at a version seen of the own document is an alarm that stops the app;
//! - an own copy that lists again an App ID an earlier version removed is an alarm too;
//! - another body at the version held of a sender's is an alert, and the app takes nothing more
//!   from that identity until it takes a later version of its document.
//!
//! [`App::refresh_identity`] reads the own copy from the Homeserver and says whether the read
//! confirmed the copy held, which an attempt needs within the last 60 seconds (Dispatch spec
//! 12.6). [`App::read_claim_and_identity`] makes that read beside the read of the attempt's
//! claim, and [`App::read_record_claim_and_identity`] beside that of a record too.
//!
//! The Homeserver is read through [`HomeserverReader`], one method, so tests can fake it.
//! The Pubky implementation (a `PublicStorage` read of
//! `/pub/pubky-dispatch/v1/identity.json`) belongs to the host's Pubky integration and isn't
//! part of this crate yet.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;

use futures_util::future::{Either, FutureExt, select};
use pubky_dispatch_core::records::{IDENTITY_PATH, IdentityDoc, VersionOrder};
use pubky_dispatch_core::sig::SignedDoc;

use super::error::{Alarm, AppError, Refusal};
use super::state::{CachedDoc, Floor, Reader, SourceReads, Tx, key};
use super::{App, AppEvent, ClaimRead};
use crate::clock::Clock;
use crate::error::TransportError;
use crate::transport::BoxFuture;

/// How long a sender's `identity.json` copy is used without reading it again: 10 minutes
/// (Dispatch spec 4.3, "Caching for verification and use").
pub const DOC_CACHE_MS: u64 = 10 * 60_000;

/// How recent the last confirmed read of the own `identity.json` must be for an app to make
/// an attempt: 60 seconds (Dispatch spec 12.6 "Residual risk", 4.3).
pub const REVALIDATION_MS: u64 = 60_000;

/// What reading the own `identity.json` from the Homeserver found ([`App::refresh_identity`]).
///
/// Only [`IdentityRefresh::Newer`] and [`IdentityRefresh::Current`] confirm the copy the app
/// holds. Times are the app's clock, in Unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityRefresh {
    /// The Homeserver serves a newer version, which the app took: it is confirmed.
    Newer {
        /// The version taken.
        version: u64,
        /// When the request began, on the device clock.
        confirmed_at: u64,
    },
    /// The Homeserver serves the version the app holds: it is confirmed.
    Current {
        /// When the request began, on the device clock.
        confirmed_at: u64,
    },
    /// The exact signed copy was taken, but the device clock moved backwards during
    /// the read. A new read is needed to confirm its time.
    ClockMovedBack {
        /// Whether the app took a newer version.
        newer: bool,
    },
    /// The Homeserver serves a version the app doesn't take, older than the one it took from
    /// its Dispatch: the Homeserver lags, and confirms nothing.
    Older {
        /// The version it serves.
        served: u64,
    },
    /// The Homeserver serves no `identity.json`: nothing is confirmed.
    Missing,
    /// The Homeserver couldn't be read: nothing is confirmed.
    Unavailable,
}

impl IdentityRefresh {
    /// When this read confirmed the copy it found. Before acting, check the current
    /// [`App::identity_confirmation_age_ms`], which also observes later clock changes.
    pub fn confirmed_at(&self) -> Option<u64> {
        match self {
            IdentityRefresh::Newer { confirmed_at, .. }
            | IdentityRefresh::Current { confirmed_at } => Some(*confirmed_at),
            _ => None,
        }
    }
}

/// The last read that confirmed the own copy: the version confirmed, and when.
pub(crate) struct Confirmed {
    pub(crate) version: u64,
    pub(crate) start: crate::clock::ClockSample,
}

/// In-memory tracking of own-`identity.json` Homeserver reads (`confirmed` and
/// `own_doc_tried`), preserved across store reloads and cleared on leave.
#[derive(Default)]
pub(crate) struct IdentityTracker {
    /// The last Homeserver read that confirmed the own `identity.json`.
    pub(super) confirmed: Option<Confirmed>,
    /// When a read of the own `identity.json` from the Homeserver was last tried.
    own_doc_tried: Option<crate::clock::ClockSample>,
}

impl IdentityTracker {
    /// Clear in-memory confirmation and attempt timestamps when keys are destroyed on leave.
    pub(crate) fn clear_on_leave(&mut self) {
        *self = Self::default();
    }
}

/// What the Homeserver answered to one read of the own `identity.json`, not yet taken.
pub(super) struct OwnIdentityAnswer {
    /// When the request began.
    start: crate::clock::ClockSample,
    read: Result<Option<IdentityDoc>, AppError>,
}

impl App {
    /// Read the own `identity.json` from the Homeserver and take it if newer (Dispatch spec
    /// 4.3): the app calls this when the Homeserver's event stream names the document, after
    /// waking, and before an attempt that needs a fresh copy.
    ///
    /// An app makes no attempt without an `identity.json` revalidated in the last
    /// [`REVALIDATION_MS`] (Dispatch spec 12.6 "Residual risk"). Immediately before an attempt,
    /// [`App::identity_confirmation_age_ms`] must give an age below that limit. A backwards
    /// sample during or after the read invalidates it. A missing, older or unavailable
    /// copy and a failed read leave the current version without a new confirmation.
    ///
    /// An app stopped on an alarm reads it too: a later generation ends the alarm (Dispatch
    /// spec 10.1), at the next [`App::receive`], [`App::follow_provider`] or
    /// [`App::check_for_move`].
    ///
    /// # Errors
    ///
    /// The alarm a copy raises (equivocation, a removed app listed again); a copy that
    /// doesn't verify; a failed commit.
    pub async fn refresh_identity(&mut self) -> Result<IdentityRefresh, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_to_follow()?;
            if self.state.provider.is_gone() {
                return Err(Refusal::Gone.into());
            }
            let answer = self.ask_own_identity().await;
            self.take_own_identity(answer, false).await
        })
        .await
    }

    /// Read a claim ([`App::read_claim`]) and the own `identity.json` from the Homeserver
    /// ([`App::refresh_identity`]) at the same time: the two reads an app makes before the
    /// batch of an attempt go to different servers, and neither needs the other's answer
    /// (Dispatch spec 4.3, 10.2, 12.6).
    ///
    /// The claim's answer is taken first, whichever comes first. The result of the identity's
    /// read stands beside the claim, so the caller judges the claim before it acts on what
    /// that read found: a claim that is settled says so also while the Homeserver doesn't
    /// answer. An alarm in it has stopped the app, as one from [`App::refresh_identity`] does.
    ///
    /// # Errors
    ///
    /// As [`App::read_claim`]. The call then returns without waiting for the Homeserver. An
    /// answer of it that is there by then is taken all the same: what it shows, such as an alarm
    /// or an account that isn't erased (Dispatch spec 12.7), may not show again. An alarm it
    /// raises, or a store failure while it is taken, is returned in place of the claim's error,
    /// unless that is one of the two itself.
    pub async fn read_claim_and_identity(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<(Option<ClaimRead>, Result<IdentityRefresh, AppError>), AppError> {
        Box::pin(async move {
            // The claim can wait for the store before it checks whether the app is
            // stopped. Check here too, before either server is asked (Dispatch spec 10.1).
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let (claim, answer) = {
                let identity = pin!(self.ask_own_identity());
                let claim = pin!(self.read_claim(claim_key));
                match select(claim, identity).await {
                    Either::Left((Ok(claim), identity)) => (Ok(claim), identity.await),
                    Either::Left((Err(error), identity)) => match identity.now_or_never() {
                        Some(answer) => (Err(error), answer),
                        None => return Err(error),
                    },
                    Either::Right((answer, claim)) => (claim.await, answer),
                }
            };
            self.take_identity_beside(claim, answer).await
        })
        .await
    }

    /// Take `answer`, the Homeserver's to the read of the own `identity.json` made beside that of
    /// the claim read as `claim` ([`App::read_claim_and_identity`]).
    pub(super) async fn take_identity_beside(
        &mut self,
        claim: Result<Option<ClaimRead>, AppError>,
        answer: OwnIdentityAnswer,
    ) -> Result<(Option<ClaimRead>, Result<IdentityRefresh, AppError>), AppError> {
        let error = match claim {
            Ok(claim) => return Ok((claim, self.take_own_identity(answer, false).await)),
            Err(error) => error,
        };
        // The state is as every call begins with it, also where the store failed the
        // claim, and the service is asked for nothing more.
        let taken = match self.reload_if_needed().await {
            Ok(()) => self.take_own_identity(answer, true).await,
            Err(error) => Err(error),
        };
        // An alarm or a store failure is this app's own, never hidden behind a
        // claim that couldn't be read.
        let is_own =
            |error: &AppError| matches!(error.unkept(), AppError::Alarm(_) | AppError::Store(_));
        Err(match taken {
            Err(own) if is_own(&own) && !is_own(&error) => own,
            _ => error,
        })
    }

    /// Ask the Homeserver for the own `identity.json`. The request holds nothing of the app
    /// and changes nothing in it: [`App::take_own_identity`] judges the answer.
    pub(super) fn ask_own_identity(
        &self,
    ) -> impl Future<Output = OwnIdentityAnswer> + Send + use<> {
        let homeserver = Arc::clone(&self.env.homeserver);
        let identity = self.state.meta.identity;
        let clock = Arc::clone(&self.clock);
        async move {
            let start = clock.sample();
            let read = read_homeserver(homeserver.as_ref(), &identity, None).await;
            // A clock that moved back during the read is noticed here, before it catches up.
            clock.now_ms();
            OwnIdentityAnswer { start, read }
        }
    }

    /// Take what [`App::ask_own_identity`] got: every check of the copy, and the confirmation.
    /// When `silent`, the own service is asked for nothing that the copy calls for
    /// ([`App::take_own_copy_in_silence`]).
    async fn take_own_identity(
        &mut self,
        answer: OwnIdentityAnswer,
        silent: bool,
    ) -> Result<IdentityRefresh, AppError> {
        let OwnIdentityAnswer { start, read } = answer;
        self.identity.own_doc_tried = Some(start.clone());
        let doc = match read {
            Ok(Some(doc)) => doc,
            Ok(None) => return Ok(IdentityRefresh::Missing),
            Err(AppError::Transport(_)) => return Ok(IdentityRefresh::Unavailable),
            Err(error) => return Err(error),
        };
        // The read's own time: taking the copy may commit and fetch keys first, and the
        // confirmation is only as fresh as the read (Dispatch spec 12.6).
        let served = doc.version();
        let before = self.state.own_doc.version();
        if silent {
            self.take_own_copy_in_silence(doc).await?;
        } else {
            self.take_own_copy(doc).await?;
        }
        let held = self.state.own_doc.version();
        let newer = held > before;
        if served != held {
            return Ok(IdentityRefresh::Older { served });
        }
        if self.clock.elapsed(&start).is_none() {
            return Ok(IdentityRefresh::ClockMovedBack { newer });
        }
        let confirmed_at = start.at_ms;
        self.identity.confirmed = Some(Confirmed {
            version: held,
            start,
        });
        Ok(if newer {
            IdentityRefresh::Newer {
                version: held,
                confirmed_at,
            }
        } else {
            IdentityRefresh::Current { confirmed_at }
        })
    }

    /// Read the own `identity.json` from the Homeserver, noted as tried now
    /// ([`App::own_look_due`]). The request holds nothing of the app.
    pub(super) fn read_own_doc(
        &mut self,
    ) -> impl Future<Output = Result<Option<IdentityDoc>, AppError>> + Send + use<> {
        self.identity.own_doc_tried = Some(self.clock.sample());
        let homeserver = Arc::clone(&self.env.homeserver);
        let identity = self.state.meta.identity;
        async move { read_homeserver(homeserver.as_ref(), &identity, None).await }
    }

    /// Whether a read of the feed has the Homeserver asked for the own `identity.json`: the
    /// service didn't answer the last call, so the account may have started again elsewhere,
    /// and no such read was tried within [`DOC_CACHE_MS`] (Dispatch spec 12.6 "A service that
    /// doesn't answer").
    pub(super) fn own_look_due(&self) -> bool {
        self.state.health.unanswered()
            && self.refuse_when_stopped().is_ok()
            && self.not_current_here().is_none()
            && self
                .identity
                .own_doc_tried
                .as_ref()
                .and_then(|tried| self.clock.elapsed(tried))
                .is_none_or(|age| age >= DOC_CACHE_MS)
    }

    /// When a Homeserver read last confirmed the own `identity.json` the app holds now, on
    /// the app's clock, in Unix milliseconds ([`App::refresh_identity`]). `None` when none
    /// has since the app was loaded, or the app took a newer copy from another source since,
    /// or the device clock has moved backwards since the read began.
    pub fn identity_confirmed_at(&self) -> Option<u64> {
        self.confirmed_read().map(|(read, _)| read.start.at_ms)
    }

    /// Age of the last exact own Homeserver observation on the current run of the
    /// device clock. A backwards sample invalidates the observation, even after
    /// the device clock catches up. Compare this age with [`REVALIDATION_MS`].
    pub fn identity_confirmation_age_ms(&self) -> Option<u64> {
        self.confirmed_read().map(|(_, age)| age)
    }

    /// Whether a Homeserver read of the own `identity.json` was tried within [`DOC_CACHE_MS`]
    /// on the current run of the device clock.
    pub(super) fn own_doc_paced(&self) -> bool {
        self.identity
            .own_doc_tried
            .as_ref()
            .and_then(|tried| self.clock.elapsed(tried))
            .is_some_and(|age| age < DOC_CACHE_MS)
    }

    /// Whether the most recent own `identity.json` read confirmed the currently held copy
    /// on the current run of the device clock (Dispatch spec 10.3).
    pub(super) fn last_try_confirmed(&self) -> bool {
        let Some((confirmed, _)) = self.confirmed_read() else {
            return false;
        };
        self.identity
            .own_doc_tried
            .as_ref()
            .is_some_and(|tried| tried.same(&confirmed.start))
    }

    fn confirmed_read(&self) -> Option<(&Confirmed, u64)> {
        let read = self.identity.confirmed.as_ref()?;
        if read.version != self.state.own_doc.version() {
            return None;
        }
        Some((read, self.clock.elapsed(&read.start)?))
    }
}

/// Reads a public file of an identity's Homeserver.
///
/// Object-safe; the app holds an `Arc<dyn HomeserverReader>`. The host implements it on its
/// Pubky client; tests fake it.
pub trait HomeserverReader: Send + Sync {
    /// The bytes at `path` on `identity`'s Homeserver, `None` when there is no such file.
    ///
    /// The app may have several reads of different identities under way at the same time
    /// ([`super::App::flush_outbox`]), and a host may run some beside the app's other calls
    /// ([`super::PeerAsk`]). The app itself reads its own identity's beside a call to its
    /// Dispatch, and drops the read when that call fails
    /// ([`super::App::read_claim_and_identity`], [`super::App::read_record_claim_and_identity`])
    /// or is answered ([`super::App::receive`]).
    ///
    /// With `limit_ms` the read has to end by itself after so many milliseconds, as
    /// [`TransportError::Timeout`], whether the app still waits for it or not. Many people's
    /// Homeservers may be silent at the same time, and until a read ends, another person's has to
    /// wait for its turn ([`super::App::work_due`]). Without it the read has the host's own limit.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when the Homeserver can't be read now.
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>>;
}

/// What own identity copies contribute to the rest of a read.
#[derive(Default)]
pub(super) struct OwnCopies {
    /// Fetch the bundle after the page if any copy raised the data epoch and the app is still
    /// listed.
    pub(super) epoch_rose: bool,
    /// Earlier service keys needed to check subsequent items before this page commits.
    pub(super) kept_keys: BTreeMap<u64, [u8; 32]>,
}

/// What a verified own copy changed (Dispatch spec 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdentityUpdate {
    Unchanged,
    Current,
    Stop,
}

/// Whether a verified own identity copy triggers certificate renewal adoption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RenewalAction {
    /// No renewal adoption is triggered.
    None,
    /// Adopt the kept listed renewal, using this feed position when known.
    Adopt(Option<(u64, u64)>),
}

/// Follow-up work required after staging a verified own `identity.json` copy
/// (Dispatch spec 3.2, 3.5, 4.3).
///
/// Returned as plain data so [`App::stage_own_identity`] never invokes renewal adoption,
/// key fetches, `ProtocolOrder`, `key::CURSOR`, or `FeedRuntime` directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IdentityFollowUp {
    pub(super) update: IdentityUpdate,
    pub(super) epoch_rose: bool,
    pub(super) renewal: RenewalAction,
}

/// Pure inputs to [`classify_own_follow_up`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FollowUpCheck {
    update: IdentityUpdate,
    doc_version: u64,
    held_version: u64,
    at: Option<(u64, u64)>,
    current_here: bool,
    has_alarm: bool,
    renewal_listed: bool,
    epoch_rose: bool,
}

/// Decide whether a staged own identity copy triggers certificate renewal adoption and/or a
/// data-epoch key fetch. Pure decision with zero dependency on `App` or storage.
fn classify_own_follow_up(check: FollowUpCheck) -> IdentityFollowUp {
    // A nested mid-page refresh may have already committed this same document version while
    // deferring renewal adoption; when the feed's own identity item arrives on the same page
    // with `at = Some(...)`, adopt at that feed position.
    let adopt_same = matches!(check.update, IdentityUpdate::Unchanged)
        && check.at.is_some()
        && check.doc_version == check.held_version
        && check.current_here;
    let renewal_ready = (matches!(check.update, IdentityUpdate::Current) || adopt_same)
        && !check.has_alarm
        && check.renewal_listed;
    let renewal = if renewal_ready {
        RenewalAction::Adopt(check.at)
    } else {
        RenewalAction::None
    };
    IdentityFollowUp {
        update: check.update,
        epoch_rose: check.epoch_rose,
        renewal,
    }
}

/// Losing standing takes precedence even when the same document changes the
/// provider (Dispatch wire 3.8, Dispatch spec 3.4, 12.5).
fn stop_for_identity(doc: &IdentityDoc, me: &[u8; 16], generation: u64) -> Option<AppEvent> {
    if App::own_unlisted_in(doc, me) {
        return Some(AppEvent::Removed);
    }
    (doc.generation() != generation).then(|| AppEvent::ProviderChanged {
        generation: doc.generation(),
    })
}

impl App {
    /// Stage the identity itself, including older service keys and any change in
    /// standing (Dispatch spec 4.3). Even a silent read must check for equivocation.
    async fn stage_own_copy(
        &mut self,
        doc: IdentityDoc,
        tx: &mut Tx,
        copies: &mut OwnCopies,
    ) -> Result<IdentityUpdate, AppError> {
        let held = self.state.own_doc.clone();
        if held.compare(&doc) == VersionOrder::Newer
            && let Err(alarm) = check_own_successor(&held, &doc)
        {
            return Err(self.raise(alarm).await);
        }
        let reader = self.reader();
        let taken = take_copy(&reader, tx, &doc, Some(&held)).await?;
        let doc = match taken {
            Err(equivocation) => {
                return Err(self
                    .raise(Alarm::Equivocation {
                        version: equivocation.version,
                    })
                    .await);
            }
            Ok(Taken::Newer) => doc,
            Ok(Taken::Older) => {
                // An earlier generation's own copy, of one the app holds no key for, such as
                // one a key change in place passed while the app was away and that the newest
                // copy no longer lists: the key it names is that generation's one service key,
                // which verifies the generation's service items read after it (Dispatch wire
                // 3.3, 6.6).
                if doc.generation() < held.generation()
                    && doc.inbox().url == self.state.meta.origin
                    && !copies.kept_keys.contains_key(&doc.generation())
                    && self.service_key_of(doc.generation()).await?.is_none()
                {
                    self.keep_generation(&doc, tx)?;
                    copies
                        .kept_keys
                        .insert(doc.generation(), doc.inbox().service_key);
                }
                return Ok(IdentityUpdate::Unchanged);
            }
            Ok(Taken::Same) => return Ok(IdentityUpdate::Unchanged),
        };
        Box::pin(self.note_roster_removals(&doc, tx)).await?;
        if doc.data_epoch() > held.data_epoch() {
            copies.epoch_rose = true;
        }
        if doc.generation() != held.generation() {
            // The last copy of the generation left, for its service key and the uploads of
            // a recovery (`provider.rs`).
            self.keep_generation(&held, tx)?;
        }
        self.state.own_doc = doc;
        self.events.push(AppEvent::IdentityUpdated {
            version: self.state.own_doc.version(),
        });
        if let Some(stop) = self.not_current_here() {
            if matches!(stop, AppEvent::Removed) {
                // It gets no key of the epoch that began with its removal, and the service
                // would refuse the request (Dispatch spec 12.2).
                copies.epoch_rose = false;
                self.feed.note_read_short();
            }
            self.events.push_once(stop);
            return Ok(IdentityUpdate::Stop);
        }
        Ok(IdentityUpdate::Current)
    }

    /// Stage a verified own copy and, when a kept renewal is now listed at feed position `at`,
    /// stage `renewal.at` in `tx`. Returns [`IdentityFollowUp`] so the caller owns transaction
    /// flushing, renewal adoption, and key-bundle fetches.
    pub(super) async fn stage_own_identity(
        &mut self,
        doc: IdentityDoc,
        at: Option<(u64, u64)>,
        tx: &mut Tx,
        copies: &mut OwnCopies,
    ) -> Result<IdentityFollowUp, AppError> {
        let doc_version = doc.version();
        let update = self.stage_own_copy(doc, tx, copies).await?;
        let me = self.state.meta.app_id;
        let renewal_listed = self.state.renewal.as_ref().is_some_and(|renewal| {
            self.state.own_doc.listed_cert(&me) == Some(renewal.cert.hash())
        });
        let follow_up = classify_own_follow_up(FollowUpCheck {
            update,
            doc_version,
            held_version: self.state.own_doc.version(),
            at,
            current_here: self.not_current_here().is_none(),
            has_alarm: self.state.commit.alarm.is_some(),
            renewal_listed,
            epoch_rose: copies.epoch_rose,
        });
        if let RenewalAction::Adopt(Some(at)) = follow_up.renewal
            && let Some(renewal) = self.state.renewal.as_mut()
        {
            // If taking the certificate fails after the document is committed, a
            // reopened app owes the widened listing at the same position.
            renewal.at = at;
            renewal.keep(tx)?;
        }
        Ok(follow_up)
    }

    /// Whether `doc` gives app `me` no current standing: it lists the app in `removed` or in
    /// neither `apps` nor `removed` (standing "none", Dispatch wire 3.8, Dispatch spec 3.4).
    pub(crate) fn own_unlisted_in(doc: &IdentityDoc, me: &[u8; 16]) -> bool {
        doc.lists_removed(me) || doc.listed_cert(me).is_none()
    }

    /// Whether the newest own `identity.json` says the app isn't current at this service:
    /// removed or unlisted (standing "none", Dispatch wire 3.8), or the identity moved to
    /// another generation, which the provider-change flow follows.
    pub(crate) fn not_current_here(&self) -> Option<AppEvent> {
        stop_for_identity(
            &self.state.own_doc,
            &self.state.meta.app_id,
            self.state.meta.generation,
        )
    }

    /// Take an own copy outside the feed and commit what it changed.
    pub(crate) async fn take_own_copy(&mut self, doc: IdentityDoc) -> Result<bool, AppError> {
        self.take_own_copy_with(doc, None, None, |_| Ok(())).await
    }

    /// [`App::take_own_copy`], with `also` in the final commit even for an unchanged copy.
    /// Any listed renewal is taken first (Dispatch spec 3.2, 3.5).
    pub(crate) async fn take_own_copy_with(
        &mut self,
        doc: IdentityDoc,
        at: Option<(u64, u64)>,
        serving_generation: Option<u64>,
        also: impl FnOnce(&mut Tx) -> Result<(), AppError>,
    ) -> Result<bool, AppError> {
        let version = self.state.own_doc.version();
        let epoch_rose = self.commit_own_copy(doc, at, also).await?;
        // Only a verified answer from a later generation precludes the ordinary key read.
        // A published identity can change before the service followed has changed. A stopped
        // app reads the keys where it goes on (Dispatch spec 10.1).
        if epoch_rose
            && self.state.commit.alarm.is_none()
            && serving_generation.is_none_or(|g| g <= self.state.meta.generation)
        {
            if self.session.page_open() {
                self.feed.note_page_epoch_rose();
            } else {
                self.fetch_key_bundle().await?;
            }
        }
        Ok(self.state.own_doc.version() > version)
    }

    /// Take an own copy outside the feed, commit what it changed, with `also` in the final
    /// commit, and say whether the data epoch rose, whose keys are the caller's to read.
    ///
    /// Outside an open feed page, any listed renewal is flushed with the cursor and protocol
    /// positions and adopted before `also` is staged and committed. Inside an open feed page,
    /// renewal adoption is deferred until after the page commits.
    pub(crate) async fn commit_own_copy(
        &mut self,
        doc: IdentityDoc,
        at: Option<(u64, u64)>,
        also: impl FnOnce(&mut Tx) -> Result<(), AppError>,
    ) -> Result<bool, AppError> {
        // A published `identity.json`: the erasure wait starts over (Dispatch spec 12.7).
        self.clear_erasing().await?;
        let mut tx = self.tx()?;
        let mut copies = OwnCopies::default();
        let guard = self.guard_step();
        // While a feed page holds an open uncommitted transaction, never write `CURSOR` or
        // protocol positions, stage `renewal.at`, or adopt a renewal inside this nested commit:
        // stage only the identity update here and defer renewal adoption until after the page
        // commits.
        let in_page = self.session.page_open();
        let staged_at = if in_page { None } else { at };
        let result: Result<IdentityFollowUp, AppError> = async {
            let follow_up = self
                .stage_own_identity(doc, staged_at, &mut tx, &mut copies)
                .await?;
            if !in_page && let RenewalAction::Adopt(adopt_at) = follow_up.renewal {
                // Everything read so far first, so the delivery is in the store.
                tx.put(key::CURSOR, &self.state.cursor)?;
                self.order.stage(&mut tx)?;
                let before = self.replace_tx(&mut tx);
                self.commit(before).await?;
                self.adopt_renewal(adopt_at).await?;
            }
            also(&mut tx)?;
            Ok(follow_up)
        }
        .await;
        let follow_up = guard.finish(result)?;
        self.commit(tx).await?;
        if in_page && matches!(follow_up.renewal, RenewalAction::Adopt(_)) {
            self.feed.note_page_renewal_due();
        }
        Ok(follow_up.epoch_rose)
    }

    /// [`App::take_own_copy`] while the service doesn't answer. The keys of a later data epoch
    /// and a listed renewal are left to the next read that has an answer, which asks for what
    /// is missing ([`App::ensure_scope_keys`], [`App::adopt_renewal`]).
    pub(crate) async fn take_own_copy_in_silence(
        &mut self,
        doc: IdentityDoc,
    ) -> Result<(), AppError> {
        self.clear_erasing().await?;
        let mut tx = self.tx()?;
        let guard = self.guard_step();
        guard.finish(
            self.stage_own_copy(doc, &mut tx, &mut OwnCopies::default())
                .await,
        )?;
        self.commit(tx).await
    }
}

/// What taking a copy did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    /// A newer copy, now the one held.
    Newer,
    /// The copy held already, or the same body.
    Same,
    /// Below the floor: ignored.
    Older,
}

/// Another body at a version seen (Dispatch wire 3.3 "Equivocation").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Equivocation {
    pub(crate) version: u64,
}

/// Take a verified copy of the own `identity.json` against what the store holds of it, and add
/// the records it changes to `tx`. `held` is the newest copy held, if any.
///
/// # Errors
///
/// [`Equivocation`] for another body at a version seen; nothing is written then but the
/// mark.
pub(crate) async fn take_copy(
    reader: &Reader,
    tx: &mut Tx,
    doc: &IdentityDoc,
    held: Option<&IdentityDoc>,
) -> Result<Result<Taken, Equivocation>, AppError> {
    let identity = doc.identity();
    let version = doc.version();
    if let Some(seen) = reader
        .get::<String>(&key::ident_body(&identity, version))
        .await?
        && seen != pubky_dispatch_core::enc::b64(&doc.body_hash())
    {
        tx.put(&key::ident_equivocated(&identity), &version)?;
        return Ok(Err(Equivocation { version }));
    }
    if let Some(held) = held {
        match held.compare(doc) {
            VersionOrder::Equivocation => {
                tx.put(&key::ident_equivocated(&identity), &version)?;
                return Ok(Err(Equivocation { version }));
            }
            VersionOrder::Same | VersionOrder::SameBody => return Ok(Ok(Taken::Same)),
            VersionOrder::Older => return Ok(Ok(Taken::Older)),
            VersionOrder::Newer => {}
        }
    }
    let floor = reader
        .get::<Floor>(&key::ident_floor(&identity))
        .await?
        .unwrap_or_default();
    if version < floor.version || doc.generation() < floor.generation {
        return Ok(Ok(Taken::Older));
    }
    tx.put(
        &key::ident_body(&identity, version),
        &pubky_dispatch_core::enc::b64(&doc.body_hash()),
    )?;
    tx.put(
        &key::ident_floor(&identity),
        &Floor {
            version: version.max(floor.version),
            generation: doc.generation().max(floor.generation),
        },
    )?;
    tx.put(
        &key::ident_doc(&identity),
        &CachedDoc {
            doc: doc.signed().clone(),
            reads: SourceReads::default(),
        },
    )?;
    Ok(Ok(Taken::Newer))
}

/// Take a verified copy of another identity's document against the newest one held, and return
/// the newest then, with when it was read. Source times stay with the version that supplied them
/// (Dispatch spec 4.3), whichever of its bodies is held. Directory answers carry empty
/// observations. An older version only caps the held times if the device clock moved back,
/// whatever its body.
///
/// Also returned is whether the identity is seen equivocating (Dispatch spec 11): by another body
/// at the version held, and from then on (`equivocated`) until a newer copy, which ends it. The
/// copy held then only says when to look again, so the other body counts as a read of it.
pub(crate) fn take_peer_read(
    tx: &mut Tx,
    doc: IdentityDoc,
    held: Option<(IdentityDoc, SourceReads)>,
    equivocated: bool,
    observed: SourceReads,
    now: u64,
) -> Result<(IdentityDoc, SourceReads, bool), AppError> {
    let order = held
        .as_ref()
        .map_or(VersionOrder::Newer, |(held, _)| held.compare(&doc));
    // Of two bodies at one version the higher generation is held, whichever came first: no later
    // document of a lower one counts (Dispatch spec 4.3).
    let is_higher = |(held, _): &(IdentityDoc, _)| doc.generation() > held.generation();
    let replaces = match order {
        VersionOrder::Newer => true,
        VersionOrder::Equivocation => held.as_ref().is_some_and(is_higher),
        _ => false,
    };
    let (newest, previous) = match held {
        Some((held, previous)) if !replaces => (held, previous),
        Some((_, previous)) if order == VersionOrder::Equivocation => (doc, previous),
        _ => (doc, SourceReads::default()),
    };
    let latest = |prior: Option<u64>, read: Option<u64>| {
        let read = read.filter(|_| order != VersionOrder::Older);
        prior.max(read).map(|at| at.min(now))
    };
    let reads = SourceReads {
        homeserver_ms: latest(previous.homeserver_ms, observed.homeserver_ms),
        dispatch_ms: latest(previous.dispatch_ms, observed.dispatch_ms),
    };
    if replaces || previous != reads {
        tx.put(
            &key::ident_doc(&newest.identity()),
            &CachedDoc {
                doc: newest.signed().clone(),
                reads,
            },
        )?;
    }
    let mark = key::ident_equivocated(&newest.identity());
    let equivocates = match order {
        VersionOrder::Equivocation => {
            tx.put(&mark, &newest.version())?;
            true
        }
        VersionOrder::Newer if equivocated => {
            tx.delete(&mark)?;
            false
        }
        _ => equivocated,
    };
    Ok((newest, reads, equivocates))
}

/// The newest copy held for `identity`, verified, with when it was read.
pub(crate) async fn held_copy(
    reader: &Reader,
    identity: &[u8; 32],
) -> Result<Option<(IdentityDoc, SourceReads)>, AppError> {
    let Some(cached) = reader.get::<CachedDoc>(&key::ident_doc(identity)).await? else {
        return Ok(None);
    };
    let doc = IdentityDoc::verify(&cached.doc, identity)
        .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
    Ok(Some((doc, cached.reads)))
}

/// Read `identity`'s `identity.json` from its Homeserver: `Ok(None)` when it publishes
/// none, an error when it can't be read or doesn't verify.
pub(crate) async fn read_homeserver(
    homeserver: &dyn HomeserverReader,
    identity: &[u8; 32],
    limit_ms: Option<u64>,
) -> Result<Option<IdentityDoc>, AppError> {
    let bytes = homeserver.get(*identity, IDENTITY_PATH.to_owned(), limit_ms);
    let Some(bytes) = bytes.await? else {
        return Ok(None);
    };
    let signed: SignedDoc = pubky_dispatch_core::json::parse_json(&bytes)?;
    Ok(Some(IdentityDoc::verify(&signed, identity)?))
}

/// The checks of a newer own copy beyond the floor (Dispatch spec 4.3): it may follow the
/// copy held, and lists no App ID the held copy removed.
pub(crate) fn check_own_successor(held: &IdentityDoc, newer: &IdentityDoc) -> Result<(), Alarm> {
    held.check_successor(newer)
        .map_err(|error| Alarm::IdentityRollback {
            reason: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{MemoryStore, StoreHandle};
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{
        IdentityBody, IdentityPolicy, Inbox, ListedApp, RemovedApp,
    };

    fn doc(version: u64, change: impl Fn(&mut IdentityBody)) -> IdentityDoc {
        let key = IdentityKey::from_secret([1; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.version = version;
        change(&mut body);
        IdentityDoc::sign(&key, body).unwrap()
    }

    #[test]
    fn test_identity_removal_precedes_a_provider_change() {
        let listed = [1; 16];
        let removed = [2; 16];
        let absent = [3; 16];
        let copy = doc(3, |body| {
            body.generation = 2;
            body.apps.push(ListedApp {
                app_id: listed,
                cert: [4; 32],
            });
            body.removed.push(RemovedApp {
                app_id: removed,
                distrust_from: 5,
            });
        });
        for me in [removed, absent] {
            for generation in [1, 2, 3] {
                assert_eq!(
                    stop_for_identity(&copy, &me, generation),
                    Some(AppEvent::Removed)
                );
            }
        }
        assert_eq!(stop_for_identity(&copy, &listed, 2), None);
        for generation in [1, 3] {
            assert_eq!(
                stop_for_identity(&copy, &listed, generation),
                Some(AppEvent::ProviderChanged { generation: 2 })
            );
        }
    }

    fn reader() -> (Reader, StoreHandle) {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        (Reader::new("client/a", store.clone()), store)
    }

    async fn take(
        reader: &Reader,
        store: &StoreHandle,
        d: &IdentityDoc,
    ) -> Result<Taken, Equivocation> {
        let held = held_copy(reader, &d.identity())
            .await
            .unwrap()
            .map(|(d, _)| d);
        let mut tx = Tx::new("client/a");
        let taken = take_copy(reader, &mut tx, d, held.as_ref()).await.unwrap();
        tx.commit(store).await.unwrap();
        taken
    }

    #[tokio::test]
    async fn test_take_copy_keeps_the_newest_and_ignores_older() {
        let (reader, store) = reader();
        let v1 = doc(1, |_| {});
        let v2 = doc(2, |_| {});
        assert!(matches!(take(&reader, &store, &v1).await, Ok(Taken::Newer)));
        assert!(matches!(take(&reader, &store, &v2).await, Ok(Taken::Newer)));
        assert_eq!(take(&reader, &store, &v1).await, Ok(Taken::Older));
        assert_eq!(take(&reader, &store, &v2).await, Ok(Taken::Same));
        let held = held_copy(&reader, &v2.identity()).await.unwrap().unwrap();
        assert_eq!(held.0.version(), 2);
    }

    #[tokio::test]
    async fn test_take_copy_finds_equivocation_even_below_the_newest() {
        let (reader, store) = reader();
        let v1 = doc(1, |_| {});
        let v2 = doc(2, |_| {});
        take(&reader, &store, &v1).await.unwrap();
        take(&reader, &store, &v2).await.unwrap();
        // Another body at version 1, seen after version 2: still equivocation.
        let other = doc(1, |b| {
            b.removed.push(RemovedApp {
                app_id: [3; 16],
                distrust_from: 5,
            })
        });
        assert_eq!(
            take(&reader, &store, &other).await,
            Err(Equivocation { version: 1 })
        );
        assert!(
            reader
                .exists(&key::ident_equivocated(&v1.identity()))
                .await
                .unwrap()
        );
    }

    /// Another body at the version held of another identity's document is equivocation, and
    /// only a higher version at no lower generation ends it (Dispatch spec 11). Another body at
    /// an earlier version is an older copy, whichever came first.
    #[tokio::test]
    async fn test_take_peer_read_goes_by_the_version_held() {
        let (reader, store) = reader();
        let of = |version, generation, max_age| {
            doc(version, move |b| {
                (b.generation, b.record_max_age) = (generation, max_age);
            })
        };
        let mark = key::ident_equivocated(&of(1, 1, None).identity());
        let take = async |d: IdentityDoc, at: u64| {
            let held = held_copy(&reader, &d.identity()).await.unwrap();
            let mut tx = Tx::new("client/a");
            let read = SourceReads {
                homeserver_ms: Some(at),
                dispatch_ms: None,
            };
            let marked = reader.exists(&mark).await.unwrap();
            let (newest, reads, equivocates) =
                take_peer_read(&mut tx, d, held, marked, read, at).unwrap();
            tx.commit(&store).await.unwrap();
            assert_eq!(reader.exists(&mark).await.unwrap(), equivocates);
            (newest.version(), reads.homeserver_ms.unwrap(), equivocates)
        };
        let other = |version| of(version, 2, Some(86_400));
        assert_eq!(take(of(1, 2, None), 1).await, (1, 1, false));
        assert_eq!(take(of(4, 2, None), 2).await, (4, 2, false));
        assert_eq!(take(other(1), 3).await, (4, 2, false));

        assert_eq!(take(other(4), 4).await, (4, 4, true));
        for (at, not_later, read) in [
            (5, of(2, 2, None), 4),
            (6, of(3, 3, None), 4),
            (7, of(4, 2, None), 7),
            (8, of(5, 1, None), 7),
            (9, other(4), 9),
        ] {
            assert_eq!(take(not_later, at).await, (4, read, true));
        }
        assert_eq!(take(of(5, 2, None), 10).await, (5, 10, false));
        assert_eq!(take(other(4), 11).await, (5, 10, false));
        assert_eq!(take(other(5), 12).await, (5, 12, true));
        assert_eq!(take(of(6, 3, None), 13).await, (6, 13, false));
    }

    /// Two bodies at one version may be of different generations. Whichever came first, only a
    /// higher version at no lower generation than either ends the equivocation (Dispatch spec
    /// 11).
    #[tokio::test]
    async fn test_take_peer_read_ends_at_no_lower_generation_than_either_body() {
        for [first, second] in [[2, 3], [3, 2]] {
            let (reader, store) = reader();
            let take = async |version, generation| {
                let doc = doc(version, move |b| b.generation = generation);
                let mark = key::ident_equivocated(&doc.identity());
                let held = held_copy(&reader, &doc.identity()).await.unwrap();
                let marked = reader.exists(&mark).await.unwrap();
                let mut tx = Tx::new("client/a");
                let read = SourceReads::default();
                let (newest, _, equivocates) =
                    take_peer_read(&mut tx, doc, held, marked, read, 1).unwrap();
                tx.commit(&store).await.unwrap();
                (newest.version(), newest.generation(), equivocates)
            };
            assert_eq!(take(4, first).await, (4, first, false));
            for (version, generation) in [(4, second), (5, 2), (4, first), (4, second), (6, 2)] {
                assert_eq!(take(version, generation).await, (4, 3, true), "{first}");
            }
            assert_eq!(take(5, 3).await, (5, 3, false), "{first}");
        }
    }

    #[test]
    fn test_own_successor_refuses_a_removed_app_listed_again() {
        let removed = doc(2, |b| {
            b.removed.push(RemovedApp {
                app_id: [3; 16],
                distrust_from: 5,
            })
        });
        let listed_again = doc(3, |b| {
            b.apps.push(ListedApp {
                app_id: [3; 16],
                cert: [4; 32],
            })
        });
        assert!(check_own_successor(&removed, &listed_again).is_err());
        assert!(check_own_successor(&removed, &doc(3, |_| {})).is_ok());
    }

    #[test]
    fn test_classify_own_follow_up_renewal_and_mid_page_same_version_adoption() {
        // Current copy with listed renewal and raised epoch triggers both follow-ups.
        let current = classify_own_follow_up(FollowUpCheck {
            update: IdentityUpdate::Current,
            doc_version: 5,
            held_version: 5,
            at: Some((2, 10)),
            current_here: true,
            has_alarm: false,
            renewal_listed: true,
            epoch_rose: true,
        });
        assert_eq!(current.update, IdentityUpdate::Current);
        assert!(current.epoch_rose);
        assert_eq!(current.renewal, RenewalAction::Adopt(Some((2, 10))));

        // Outside the feed (`at = None`), a current copy listing a renewal adopts without `at`.
        let outside_feed = classify_own_follow_up(FollowUpCheck {
            update: IdentityUpdate::Current,
            doc_version: 5,
            held_version: 5,
            at: None,
            current_here: true,
            has_alarm: false,
            renewal_listed: true,
            epoch_rose: false,
        });
        assert_eq!(outside_feed.renewal, RenewalAction::Adopt(None));

        // Raised alarm or stopped standing suppresses renewal adoption.
        let alarmed = classify_own_follow_up(FollowUpCheck {
            update: IdentityUpdate::Current,
            doc_version: 5,
            held_version: 5,
            at: None,
            current_here: true,
            has_alarm: true,
            renewal_listed: true,
            epoch_rose: true,
        });
        assert_eq!(alarmed.renewal, RenewalAction::None);
        let stopped = classify_own_follow_up(FollowUpCheck {
            update: IdentityUpdate::Stop,
            doc_version: 5,
            held_version: 5,
            at: Some((2, 10)),
            current_here: false,
            has_alarm: false,
            renewal_listed: true,
            epoch_rose: false,
        });
        assert_eq!(stopped.renewal, RenewalAction::None);

        // Same-version feed item after a mid-page refresh adopts at the feed position.
        let same_on_feed = classify_own_follow_up(FollowUpCheck {
            update: IdentityUpdate::Unchanged,
            doc_version: 5,
            held_version: 5,
            at: Some((2, 14)),
            current_here: true,
            has_alarm: false,
            renewal_listed: true,
            epoch_rose: false,
        });
        assert_eq!(same_on_feed.renewal, RenewalAction::Adopt(Some((2, 14))));

        // Unchanged outside feed, mismatched version, or non-current standing does not adopt.
        for case in [
            FollowUpCheck {
                at: None,
                ..FollowUpCheck {
                    update: IdentityUpdate::Unchanged,
                    doc_version: 5,
                    held_version: 5,
                    at: Some((2, 14)),
                    current_here: true,
                    has_alarm: false,
                    renewal_listed: true,
                    epoch_rose: false,
                }
            },
            FollowUpCheck {
                doc_version: 4,
                held_version: 5,
                update: IdentityUpdate::Unchanged,
                at: Some((2, 14)),
                current_here: true,
                has_alarm: false,
                renewal_listed: true,
                epoch_rose: false,
            },
            FollowUpCheck {
                current_here: false,
                update: IdentityUpdate::Unchanged,
                doc_version: 5,
                held_version: 5,
                at: Some((2, 14)),
                has_alarm: false,
                renewal_listed: true,
                epoch_rose: false,
            },
        ] {
            assert_eq!(classify_own_follow_up(case).renewal, RenewalAction::None);
        }
    }

    #[test]
    fn test_identity_tracker_records_confirmation_and_clears_on_leave() {
        use crate::clock::{AppClock, TestClock};

        let clock = AppClock::new(Arc::new(TestClock::new(1_000)));
        let mut tracker = IdentityTracker::default();
        assert!(tracker.confirmed.is_none());
        assert!(tracker.own_doc_tried.is_none());

        let sample = clock.sample();
        tracker.own_doc_tried = Some(sample.clone());
        tracker.confirmed = Some(Confirmed {
            version: 7,
            start: sample,
        });
        assert_eq!(tracker.confirmed.as_ref().map(|c| c.version), Some(7));
        assert_eq!(tracker.own_doc_tried.as_ref().map(|s| s.at_ms), Some(1_000));

        tracker.clear_on_leave();
        assert!(tracker.confirmed.is_none());
        assert!(tracker.own_doc_tried.is_none());
    }
}
