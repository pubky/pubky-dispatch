//! The operator's retirement of a generation (Dispatch spec 6.5, "Retiring a generation";
//! Dispatch wire 7.3, Table 3, "The operator retires a generation"):
//! `pubky-dispatch retire <identity> <generation>`.
//!
//! A retirement says the loss is permanent: the operator can no longer bring back a state
//! at or past the identity's mark, so its notice carries `permanent: true` from then on. It
//! is one-way: nothing removes it but a rebuilt mark store (Dispatch wire 7.3, Table 3).
//!
//! The step refuses, and records nothing, unless the generation is above 0 and the target
//! is a failing account that its newest `identity.json` names (serving or frozen), or a
//! lost identity: no account, with a mark that records a head or a count. Every staged account and
//! every healthy one is refused: a staged account's ways out stay the abort and the erasure
//! (Dispatch wire 7.3, Table 2). The generation retired is the mark's, or the account's
//! (Dispatch wire 7.6) where the mark is lost; the one given must be that one.
//!
//! **Order.** It takes the key store's directory lock ([`FileKeyStore::lock_dir`]), so it
//! refuses while the service runs on that key store, whose mark store keeps the
//! retirements in memory. Under the lock it judges the identity reading only, as
//! `check-marks` does ([`crate::check_marks`]) and so as the service does at a request,
//! and only then writes the retirement ([`MarkStore::retire`]).

use std::{fmt, path::PathBuf};

use pubky_dispatch_core::http::RecoveryNotice;
use serde::Serialize;
use sqlx::postgres::PgConnectOptions;

use crate::{
    check_marks::{self, CheckError, CheckOptions, Judged},
    config::Config,
    keys::{FileKeyStore, KeyStoreError, KeyStoreView},
    marks::{MarkStore, MarkStoreError, MarkView},
    service::verdict::{AccountState, MarkInput, Verdict},
    store::heads,
};

/// What the retirement reads and writes.
#[derive(Clone, Debug)]
pub struct RetireOptions {
    /// The database to read.
    pub database: PgConnectOptions,
    /// The key store's directory, where the marks and retirements lie.
    pub key_dir: PathBuf,
    /// This service's origin (`server.origin`), to tell serving accounts.
    pub origin: String,
    /// The identity's Pubky ID.
    pub identity: String,
    /// The generation to retire.
    pub generation: u64,
}

impl RetireOptions {
    /// The options `config` gives, for `identity` and `generation`.
    pub fn from_config(
        config: &Config,
        identity: &str,
        generation: u64,
    ) -> Result<Self, RetireError> {
        let check = CheckOptions::from_config(config, None, false)?;
        Ok(Self {
            database: check.database,
            key_dir: check.key_dir,
            origin: check.origin,
            identity: identity.to_string(),
            generation,
        })
    }
}

/// Why a retirement is refused. Nothing is recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Generation 0 is never retired.
    GenerationZero,
    /// No key store lies at the configured directory.
    NoKeyStore(String),
    /// The service runs on the key store: it holds the directory's lock.
    ServiceRunning(String),
    /// The identity isn't one a mark can be kept for.
    InvalidIdentity,
    /// No account and no mark that records a head or a count, or only an erasure's leftover.
    NotHosted,
    /// The account was created at or before an erasure's record: the service erases it
    /// again.
    ErasedAgain,
    /// The account's state is at or past its mark.
    Healthy,
    /// The account is staged: its newest `identity.json` doesn't name this service.
    Staged,
    /// The mark store can't be read.
    MarkStoreUnreadable,
    /// The generation given isn't the one the identity's retirement is of.
    WrongGeneration {
        /// The generation given.
        given: u64,
        /// The generation the account's verdict reads its retirement of
        /// ([`crate::account::retirement_generation`]).
        retirable: u64,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenerationZero => f.write_str("generation 0 is never retired"),
            Self::NoKeyStore(path) => write!(f, "no key store at {path}"),
            Self::ServiceRunning(path) => write!(
                f,
                "the service holds the key store at {path}: stop it first, then retire, then \
                 start it again"
            ),
            Self::InvalidIdentity => f.write_str("not a Pubky ID a mark is kept for"),
            Self::NotHosted => f.write_str(
                "the service doesn't host the identity: no account, and no mark that records a \
                 head or a count",
            ),
            Self::ErasedAgain => f.write_str(
                "the account was created at or before an erasure's record, and is erased again \
                 at the next request or start",
            ),
            Self::Healthy => {
                f.write_str("the account is healthy: its state is at or past its mark")
            }
            Self::Staged => f.write_str(
                "the account is staged (its newest identity.json doesn't name this service): \
                 its ways out are the abort and the erasure",
            ),
            Self::MarkStoreUnreadable => f.write_str("the mark store can't be read"),
            Self::WrongGeneration { given, retirable } => write!(
                f,
                "generation {given} isn't the one to retire: the identity's is {retirable}"
            ),
        }
    }
}

/// What the retirement can fail at.
#[derive(Debug, thiserror::Error)]
pub enum RetireError {
    /// Refused: nothing is recorded.
    #[error("refused: {0}")]
    Refused(Refusal),
    /// The configuration, the key store or the database failed to read.
    #[error(transparent)]
    Check(#[from] CheckError),
    /// The key store failed.
    #[error("key store: {0}")]
    Keys(#[from] KeyStoreError),
    /// The mark store failed, to read or to record the retirement.
    #[error("mark store: {0}")]
    Marks(#[from] MarkStoreError),
    /// The result didn't encode.
    #[error("writing the result: {0}")]
    Encode(#[from] serde_json::Error),
}

/// A recorded retirement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Retired {
    /// The identity's Pubky ID.
    pub account: String,
    /// The generation retired.
    pub retired: u64,
    /// The generation was retired already: nothing changed.
    pub already_retired: bool,
    /// The recovery notice the identity's requests now get (Dispatch wire 7.6).
    pub notice: RecoveryNotice,
}

impl Retired {
    /// The result as one JSON line.
    pub fn to_json_line(&self) -> Result<String, RetireError> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }
}

/// The generation the identity's retirement is of, where it may be retired (Dispatch wire
/// 7.3, Table 3): a failing account its newest `identity.json` names, or a lost identity,
/// at the generation whose retirement the verdict reads
/// ([`crate::account::retirement_generation`]). With it, the notice the identity answers.
pub(crate) fn retirable(
    judged: &Judged,
    mark: &MarkInput,
) -> Result<(u64, RecoveryNotice), Refusal> {
    if judged.judgement.decision.erase_account_again {
        return Err(Refusal::ErasedAgain);
    }
    let mark = match mark {
        MarkInput::Mark(mark) => Some(mark),
        MarkInput::Missing | MarkInput::NotAMark | MarkInput::StoreUnreadable => None,
    };
    let generation = match judged.judgement.decision.verdict {
        Verdict::Unknown => return Err(Refusal::MarkStoreUnreadable),
        Verdict::NotHosted { .. } => return Err(Refusal::NotHosted),
        Verdict::Healthy => return Err(Refusal::Healthy),
        Verdict::Staged | Verdict::Bounded { .. } => return Err(Refusal::Staged),
        Verdict::Failing { .. } => {
            let Some(account) = judged.account else {
                return Err(Refusal::NotHosted);
            };
            match account.model.state {
                AccountState::Serving(_) | AccountState::Frozen(_) => {}
                AccountState::StagedNoChain | AccountState::StagedImport(_) => {
                    return Err(Refusal::Staged);
                }
            }
            judged
                .judgement
                .decision
                .retirement_generation
                .ok_or(Refusal::NotHosted)?
        }
        Verdict::Lost { .. } => match mark {
            Some(mark) if mark.records_acknowledged() => judged
                .judgement
                .decision
                .retirement_generation
                .ok_or(Refusal::NotHosted)?,
            _ => return Err(Refusal::NotHosted),
        },
    };
    let notice =
        check_marks::notice_of(&judged.judgement.decision.verdict).ok_or(Refusal::Healthy)?;
    Ok((generation, notice))
}

/// Retire the generation for the identity, under the key store's lock: the judgement
/// first, reading only, then the write.
pub async fn run(options: &RetireOptions) -> Result<Retired, RetireError> {
    if options.generation == 0 {
        return Err(RetireError::Refused(Refusal::GenerationZero));
    }
    let key_dir = &options.key_dir;
    // The lock would make the directory.
    if !key_dir.is_dir() {
        return Err(RetireError::Refused(Refusal::NoKeyStore(
            key_dir.display().to_string(),
        )));
    }
    let _lock = match FileKeyStore::lock_dir(key_dir) {
        Ok(lock) => lock,
        Err(KeyStoreError::InUse(path)) => {
            return Err(RetireError::Refused(Refusal::ServiceRunning(path)));
        }
        Err(error) => return Err(error.into()),
    };
    let keys = KeyStoreView::open(key_dir)?;
    let view = MarkView::open(key_dir)?;
    if matches!(
        view.read(&options.identity),
        Err(MarkStoreError::InvalidIdentity)
    ) {
        return Err(RetireError::Refused(Refusal::InvalidIdentity));
    }
    let keys = check_marks::ServiceKeys::read(&keys)?;
    let mut conn = heads::open_read_only_with(&options.database)
        .await
        .map_err(CheckError::from)?;
    let read = check_marks::read_identity(&mut conn, &view, &options.identity).await;
    let _ = sqlx::Connection::close(conn).await;
    let read = read?;
    let mut retired = view.retired(&options.identity)?;
    let judge = |retired: &[u64]| {
        check_marks::judge_identity(
            &options.identity,
            read.head.as_ref(),
            &read.mark,
            read.evidence,
            &view,
            retired,
            &options.origin,
            &keys,
        )
    };
    let (generation, notice) =
        retirable(&judge(&retired)?, &read.mark).map_err(RetireError::Refused)?;
    if generation != options.generation {
        return Err(RetireError::Refused(Refusal::WrongGeneration {
            given: options.generation,
            retirable: generation,
        }));
    }
    let already_retired = retired.contains(&generation);
    if !already_retired {
        // The view found the store, so opening it for the write makes none.
        MarkStore::open(key_dir.clone())?
            .retire(&options.identity, generation)
            .await?;
        retired.push(generation);
        retired.sort_unstable();
    }
    // The retirement changes only `permanent` (Dispatch wire 7.3, Table 1).
    let notice =
        check_marks::notice_of(&judge(&retired)?.judgement.decision.verdict).unwrap_or(notice);
    Ok(Retired {
        account: options.identity.clone(),
        retired: generation,
        already_retired,
        notice,
    })
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::chain::{ChainTip, ZERO_HASH};

    use super::*;
    use crate::{
        marks::AccountMark,
        service::verdict::{self, Account, Inputs},
    };

    const KEY: [u8; 32] = [7; 32];

    fn mark(generation: u64, seq: u64) -> MarkInput {
        MarkInput::Mark(AccountMark {
            state_tag: [0; 16],
            generation,
            seq,
            chain_hash: [1; 32],
            key: KEY,
            creation_anchor: Default::default(),
            state_version: 0,
            time_floor_ms: 0,
            created_at_ms: 10,
        })
    }

    fn account(state: AccountState) -> Account {
        Account {
            model: crate::account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state,
                count: crate::account::Count {
                    version: 0,
                    tag: [0; 16],
                },
                created_at_ms: 10,
                document_generation: Some(2),
                enrolled_generation: 2,
            },
            named_key: Some(KEY),
            unheld_key: false,
        }
    }

    fn tip(seq: u64) -> ChainTip {
        ChainTip {
            generation: 2,
            seq,
            chain_hash: [1; 32],
        }
    }

    fn judged(account: Option<Account>, mark: &MarkInput) -> Judged {
        Judged {
            judgement: verdict::judge(&Inputs {
                account: account.as_ref(),
                mark,
                stub_at_mark: None,
                tag_at_mark: None,
                erasure_at_ms: None,
                retired: &[],
                current_key: KEY,
            }),
            account,
            serving: account.is_some_and(|account| account.named_key.is_some()),
        }
    }

    #[test]
    fn test_retire_failing_frozen_account_is_retirable() {
        // A frozen account behind its mark fails stop, and is retired at the mark's
        // generation; at its mark it is healthy, and refused.
        let behind = mark(2, 5);
        let frozen = account(AccountState::Frozen(tip(3)));
        assert_eq!(
            retirable(&judged(Some(frozen), &behind), &behind).map(|(generation, _)| generation),
            Ok(2)
        );
        let at = mark(2, 3);
        assert_eq!(
            retirable(&judged(Some(frozen), &at), &at),
            Err(Refusal::Healthy)
        );
    }

    #[test]
    fn test_retire_mark_lost_takes_the_account_generation() {
        let serving = account(AccountState::Serving(tip(3)));
        assert_eq!(
            retirable(
                &judged(Some(serving), &MarkInput::Missing),
                &MarkInput::Missing
            )
            .map(|(generation, _)| generation),
            Ok(2)
        );
    }

    /// A newer account beside an older readable mark judges by the lost-mark column at its
    /// own generation: that is the one to retire, and retiring it makes the loss permanent
    /// (Dispatch account binding 1.1, Dispatch wire 7.3 Table 3).
    #[test]
    fn test_retire_newer_account_beside_older_mark_takes_the_account_generation() {
        let mut newer = account(AccountState::Serving(tip(3)));
        newer.model.created_at_ms = 20;
        let older = mark(1, 5);
        let (generation, notice) =
            retirable(&judged(Some(newer), &older), &older).expect("retirable");
        assert_eq!(generation, 2);
        assert!(!notice.permanent);
        let retired = verdict::judge(&Inputs {
            account: Some(&newer),
            mark: &older,
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: None,
            retired: &[generation],
            current_key: KEY,
        });
        assert_eq!(
            check_marks::notice_of(&retired.decision.verdict).map(|notice| notice.permanent),
            Some(true)
        );
    }

    /// The generation `retire` names is the one the verdict selects, the MARK's where the
    /// mark is selected and differs from the account's: a state behind a mark of a later
    /// generation (failing, `behind`), and an account created before a newer mark (lost).
    #[test]
    fn test_retire_mark_generation_selected_beside_another_account_generation() {
        let later = mark(3, 1);
        let behind = account(AccountState::Serving(tip(3)));
        assert_eq!(
            retirable(&judged(Some(behind), &later), &later).map(|(generation, _)| generation),
            Ok(3)
        );
        let newer = MarkInput::Mark(AccountMark {
            state_tag: [0; 16],
            generation: 3,
            seq: 1,
            chain_hash: [1; 32],
            key: KEY,
            creation_anchor: Default::default(),
            state_version: 0,
            time_floor_ms: 0,
            created_at_ms: 20,
        });
        let older = account(AccountState::Serving(tip(3)));
        let lost_older = judged(Some(older), &newer);
        assert!(matches!(
            lost_older.judgement.decision.verdict,
            Verdict::Lost { .. }
        ));
        assert_eq!(
            retirable(&lost_older, &newer).map(|(generation, _)| generation),
            Ok(3)
        );
        // The older account at a HIGHER generation than the newer mark: still the mark's.
        let mut higher = account(AccountState::Serving(ChainTip {
            generation: 5,
            seq: 3,
            chain_hash: [1; 32],
        }));
        higher.model.document_generation = Some(5);
        let lost_higher = judged(Some(higher), &newer);
        assert!(matches!(
            lost_higher.judgement.decision.verdict,
            Verdict::Lost { .. }
        ));
        assert_eq!(
            retirable(&lost_higher, &newer).map(|(generation, _)| generation),
            Ok(3)
        );
    }

    #[test]
    fn test_retire_staged_failing_account_is_refused() {
        let behind = mark(2, 5);
        let staged = account(AccountState::StagedImport(tip(3)));
        assert_eq!(
            retirable(&judged(Some(staged), &behind), &behind),
            Err(Refusal::Staged)
        );
    }

    /// A lost identity whose mark records only a count (`seq` 0, count above 0) is retirable
    /// at the mark's generation (Dispatch wire 7.3, Tables 1 and 3).
    #[test]
    fn test_retire_count_only_lost_identity_is_retirable() {
        let count_only = MarkInput::Mark(AccountMark {
            state_tag: [9; 16],
            generation: 2,
            seq: 0,
            chain_hash: ZERO_HASH,
            key: KEY,
            creation_anchor: Default::default(),
            state_version: 1,
            time_floor_ms: 0,
            created_at_ms: 10,
        });
        let lost = judged(None, &count_only);
        assert!(matches!(
            lost.judgement.decision.verdict,
            Verdict::Lost { .. }
        ));
        let (generation, notice) = retirable(&lost, &count_only).expect("retirable");
        assert_eq!(generation, 2);
        assert_eq!(notice.generation, 2);
        assert_eq!(
            notice.reason,
            pubky_dispatch_core::http::NoticeReason::Behind
        );
        assert!(!notice.permanent);
    }
}
