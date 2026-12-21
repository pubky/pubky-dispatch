//! The operator's check of every account against its mark, after a database restore or
//! before a failover (Dispatch spec 6.5, Dispatch wire 7.3 "Accounts and marks"):
//! `pubky-dispatch check-marks`.
//!
//! Each account and each mark without an account is judged as the service judges it at a
//! request ([`crate::service`]'s verdict of Table 1), and reported by its verdict. The check
//! reads the database on one read-only connection ([`heads`]) and the key store through a
//! [`KeyStoreView`] and a [`MarkView`], and writes nothing to either, so it runs beside a
//! running service, or against a standby to choose the database to fail over to.
//!
//! **No false `behind` beside a running service.** A mark moves only after the head it
//! names is committed (Dispatch wire 7.3, "Moving it"), so the check reads each account's mark
//! before its head: a head read after its mark is at the mark or past it, unless state was
//! lost.

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    str::FromStr,
};

use pubky_dispatch_core::{http::RecoveryNotice, records::IdentityBody, sig::SignedDoc};
use serde::Serialize;
use sqlx::{PgConnection, postgres::PgConnectOptions};

use crate::{
    config::Config,
    keys::{KeyStoreError, KeyStoreView},
    marks::{MarkRead, MarkStoreError, MarkView},
    service::verdict::{self, Account, AccountState, Inputs, Judgement, MarkInput, Verdict},
    store::{
        StoreError,
        heads::{self, MarkEvidence, StoredHead},
    },
};

/// The environment variable that names the replica `--replica` checks.
pub const REPLICA_URL_ENV: &str = "PUBKY_DISPATCH_REPLICA_URL";

/// How many accounts one page reads. A page holds each account's `identity.json`, so it
/// stays small.
const PAGE: u32 = 100;

/// An account's or a mark's state, by the verdict of Table 1 (Dispatch wire 7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkState {
    /// The state is at or past the mark.
    Healthy,
    /// A staged account at its (0, 0) mark.
    Staged,
    /// A staged account holding no chain, bounded by its mark.
    Bounded,
    /// The state is behind the mark.
    Behind,
    /// The state is at the mark's pair, or past it, with another chain hash.
    Fork,
    /// The account's mark is missing or doesn't read as a mark.
    MarkLost,
    /// The available account and mark do not identify the account lifetime.
    Unknown,
    /// A mark that records a head, with no account and no erasure's record covering it.
    Lost,
    /// A mark an erasure's record covers, with no account: deleted at the next request or
    /// start.
    Leftover,
    /// An account created at or before an erasure's record: erased again at the next
    /// request or start.
    ErasedAgain,
}

impl MarkState {
    /// Every state, in the order the summary lists them.
    pub const ALL: [Self; 10] = [
        Self::Healthy,
        Self::Staged,
        Self::Bounded,
        Self::Behind,
        Self::Fork,
        Self::MarkLost,
        Self::Unknown,
        Self::Lost,
        Self::Leftover,
        Self::ErasedAgain,
    ];
}

/// Whether a state needs the operator: every one but `healthy` and `staged`. A database to
/// fail over to must hold what the service signed for every account (Dispatch spec 6.5).
pub fn needs_attention(state: MarkState) -> bool {
    !matches!(state, MarkState::Healthy | MarkState::Staged)
}

/// Which database the check read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseChoice {
    /// The configured one (`database.url`, or `PUBKY_DISPATCH_DATABASE_URL`).
    Configured,
    /// The one `--replica` named.
    Replica,
}

/// The service keys the key store holds: the current one, and the earlier ones a key change
/// kept (Dispatch spec 12.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceKeys {
    /// The current key.
    pub current: [u8; 32],
    /// The earlier keys, ascending, the current one left out.
    pub earlier: Vec<[u8; 32]>,
}

impl ServiceKeys {
    /// The keys `view`'s store holds, each once: a copy of the current key under `earlier/`
    /// is the current key.
    pub fn read(view: &KeyStoreView) -> Result<Self, CheckError> {
        let current = view.service_key()?.ok_or(CheckError::NoServiceKey)?;
        let mut earlier = view.earlier_keys()?;
        earlier.retain(|key| *key != current);
        Ok(Self { current, earlier })
    }

    /// Whether the store holds `key`.
    pub fn holds(&self, key: &[u8; 32]) -> bool {
        self.current == *key || self.earlier.contains(key)
    }
}

/// How many accounts name one service key (Dispatch spec 12.5): an operator changing the
/// key sees how many have yet to move to the new one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyUse {
    /// The key, in hex.
    pub key: String,
    /// Whether it is the current key.
    pub current: bool,
    /// The accounts whose newest `identity.json` names it at this origin.
    pub documents: u64,
    /// The marks that hold it, the key the account is answered with until a generation
    /// start there names another (Dispatch wire 7.3, Table 3).
    pub marks: u64,
}

/// What the check reads.
#[derive(Clone, Debug)]
pub struct CheckOptions {
    /// The database to read.
    pub database: PgConnectOptions,
    /// Which one it is, for the summary.
    pub choice: DatabaseChoice,
    /// The key store's directory.
    pub key_dir: PathBuf,
    /// This service's origin (`server.origin`), to tell serving accounts.
    pub origin: String,
    /// Report every account, not only those that need attention.
    pub all: bool,
}

impl CheckOptions {
    /// The options `config` gives, reading `replica` instead of the configured database
    /// when one is named.
    pub fn from_config(
        config: &Config,
        replica: Option<&str>,
        all: bool,
    ) -> Result<Self, CheckError> {
        let key_dir = config.keys.path.clone().ok_or(CheckError::NoKeyStore)?;
        // Without it no account reads as serving.
        let origin = config.server.origin.clone().ok_or(CheckError::NoOrigin)?;
        let (url, choice) = match replica.filter(|url| !url.is_empty()) {
            Some(url) => (url.to_string(), DatabaseChoice::Replica),
            None => (
                config.database.effective_url().ok_or(StoreError::NoUrl)?,
                DatabaseChoice::Configured,
            ),
        };
        Ok(Self {
            database: PgConnectOptions::from_str(&url).map_err(StoreError::from)?,
            choice,
            key_dir,
            origin,
            all,
        })
    }
}

/// What the check can fail at.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// No key store is configured.
    #[error("no key store: set keys.path")]
    NoKeyStore,
    /// No origin is configured, so serving accounts can't be told.
    #[error("no origin: set server.origin, which tells serving accounts")]
    NoOrigin,
    /// The key store failed to read.
    #[error("key store: {0}")]
    Keys(#[from] KeyStoreError),
    /// The mark store failed to read.
    #[error("mark store: {0}")]
    Marks(#[from] MarkStoreError),
    /// The key store holds no service key.
    #[error("the key store holds no service key")]
    NoServiceKey,
    /// The database failed to read.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The report didn't encode.
    #[error("writing the report: {0}")]
    Encode(#[from] serde_json::Error),
}

/// One line of the report: an account, or a mark without one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountReport {
    /// The identity's Pubky ID.
    pub account: String,
    /// Whether the database holds an account for it.
    pub hosted: bool,
    /// Whether the account serves: its newest `identity.json` names this service.
    pub serving: bool,
    /// Its state.
    pub state: MarkState,
    /// The generation the recovery notice names, where the verdict gives one (Dispatch wire
    /// 7.6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// The operator retired that generation (Dispatch spec 6.5).
    pub permanent: bool,
    /// The generations the operator retired for the identity, ascending (Dispatch spec 6.5,
    /// `pubky-dispatch retire`).
    pub retired: Vec<u64>,
    /// The head's `seq`; `None` without an account or before the first chain item.
    pub head_seq: Option<u64>,
    /// The mark's `seq`; `None` without a mark.
    pub mark_seq: Option<u64>,
    /// The account's count of changed commits; `None` without an account (Dispatch wire 7.3,
    /// "The state").
    pub head_count: Option<u64>,
    /// The tag of that count, in hex; `None` without an account.
    pub head_tag: Option<String>,
    /// The count the mark covers; `None` without a mark.
    pub mark_count: Option<u64>,
    /// The tag of that count, in hex; `None` without a mark.
    pub mark_tag: Option<String>,
    /// The service key its newest `identity.json` names at this origin, in hex, where the
    /// key store holds it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_key: Option<String>,
    /// The service key its mark holds, in hex; `None` without a mark.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark_key: Option<String>,
}

impl AccountReport {
    /// Whether the line needs attention ([`needs_attention`]).
    pub fn needs_attention(&self) -> bool {
        needs_attention(self.state)
    }
}

/// The counts of a check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// The database read.
    pub database: DatabaseChoice,
    /// The accounts checked.
    pub accounts: u64,
    /// Of them, the serving ones.
    pub serving: u64,
    /// The lines that need attention, marks without an account included.
    pub needs_attention: u64,
    /// The lines in each state, every state listed.
    pub states: BTreeMap<MarkState, u64>,
    /// How many accounts name each service key the store holds, the current one first.
    pub service_keys: Vec<KeyUse>,
}

/// The result of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The lines reported: those that need attention, or every one with
    /// [`CheckOptions::all`]; the accounts in the order of their IDs, then the marks without
    /// one.
    pub accounts: Vec<AccountReport>,
    /// The counts over every line checked.
    pub summary: Summary,
}

impl Report {
    fn new(database: DatabaseChoice, keys: &ServiceKeys) -> Self {
        let service_keys = std::iter::once(&keys.current)
            .chain(&keys.earlier)
            .map(|key| KeyUse {
                key: hex::encode(key),
                current: *key == keys.current,
                documents: 0,
                marks: 0,
            })
            .collect();
        Self {
            accounts: Vec::new(),
            summary: Summary {
                database,
                accounts: 0,
                serving: 0,
                needs_attention: 0,
                states: MarkState::ALL.iter().map(|state| (*state, 0)).collect(),
                service_keys,
            },
        }
    }

    /// Whether any line needs attention.
    pub fn needs_attention(&self) -> bool {
        self.summary.needs_attention > 0
    }

    /// The report as JSON lines: one object per line reported, then the summary.
    pub fn to_json_lines(&self) -> Result<String, CheckError> {
        #[derive(Serialize)]
        struct SummaryLine<'a> {
            summary: &'a Summary,
        }
        let mut out = String::new();
        for account in &self.accounts {
            out.push_str(&serde_json::to_string(account)?);
            out.push('\n');
        }
        out.push_str(&serde_json::to_string(&SummaryLine {
            summary: &self.summary,
        })?);
        out.push('\n');
        Ok(out)
    }

    fn add(&mut self, line: AccountReport, all: bool) {
        let summary = &mut self.summary;
        if line.hosted {
            summary.accounts = summary.accounts.saturating_add(1);
        }
        if line.serving {
            summary.serving = summary.serving.saturating_add(1);
        }
        let attention = line.needs_attention();
        if attention {
            summary.needs_attention = summary.needs_attention.saturating_add(1);
        }
        let count = summary.states.entry(line.state).or_insert(0);
        *count = count.saturating_add(1);
        self.count_keys(line.named_key.as_deref(), line.mark_key.as_deref());
        if attention || all {
            self.accounts.push(line);
        }
    }

    /// Add `line`, judged with `mark`, where the identity reports one; a mark of an identity
    /// that reports nothing, such as one an enrollment wrote before a crash left no account,
    /// still counts for its key, which the operator must keep while any mark holds it
    /// (Dispatch spec 12.5).
    fn add_judged(&mut self, line: Option<AccountReport>, mark: &MarkInput, all: bool) {
        match (line, mark) {
            (Some(line), _) => self.add(line, all),
            (None, MarkInput::Mark(mark)) => self.count_keys(None, Some(&hex::encode(mark.key))),
            (None, _) => {}
        }
    }

    /// Count a document naming `named` and a mark holding `marked`, each a key in hex.
    fn count_keys(&mut self, named: Option<&str>, marked: Option<&str>) {
        for used in &mut self.summary.service_keys {
            if named == Some(used.key.as_str()) {
                used.documents = used.documents.saturating_add(1);
            }
            if marked == Some(used.key.as_str()) {
                used.marks = used.marks.saturating_add(1);
            }
        }
    }
}

/// The state a verdict reports; `None` for a verdict that reports nothing: an identity
/// the service doesn't host, with no leftover.
pub fn state_of(verdict: &Verdict, erased_again: bool) -> Option<MarkState> {
    use pubky_dispatch_core::http::NoticeReason;
    if erased_again {
        return Some(MarkState::ErasedAgain);
    }
    let reason = |reason| match reason {
        NoticeReason::Behind => MarkState::Behind,
        NoticeReason::Fork => MarkState::Fork,
        NoticeReason::MarkLost => MarkState::MarkLost,
    };
    match verdict {
        Verdict::NotHosted { delete_mark: true } => Some(MarkState::Leftover),
        Verdict::NotHosted { delete_mark: false } => None,
        Verdict::Unknown => Some(MarkState::Unknown),
        Verdict::Staged => Some(MarkState::Staged),
        Verdict::Healthy => Some(MarkState::Healthy),
        Verdict::Bounded { .. } => Some(MarkState::Bounded),
        Verdict::Failing { notice, .. } => Some(reason(notice.reason)),
        Verdict::Lost { .. } => Some(MarkState::Lost),
    }
}

/// The account the verdict judges, as the service judges it ([`Account::judged`]): its
/// newest `identity.json` naming `origin` and a key the key store holds, one of `keys`.
/// Returns it and whether it serves.
fn account_of(head: &StoredHead, origin: &str, keys: &ServiceKeys) -> (Account, bool) {
    let body = head
        .identity_doc
        .as_deref()
        .and_then(|bytes| serde_json::from_slice::<SignedDoc>(bytes).ok())
        .and_then(|doc| doc.peek::<IdentityBody>().ok());
    let account = Account::judged(
        origin,
        |key| keys.holds(key),
        head.generation,
        head.chain,
        head.count(),
        head.created_at_ms,
        body.as_ref(),
        head.activation,
    );
    let serving = matches!(account.model.state, AccountState::Serving(_));
    (account, serving)
}

/// One identity as the check judges it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Judged {
    /// The verdict's judgement.
    pub(crate) judgement: Judgement,
    /// The account, as the verdict took it, if the database holds one.
    pub(crate) account: Option<Account>,
    /// Whether the account serves: its newest `identity.json` names this service.
    pub(crate) serving: bool,
}

/// Judge one identity as the service does at a request: `head` its account, if the
/// database holds one, read after `mark`; `stub_at_mark` the hash of the stub it holds at
/// the mark's `seq`, if any; `retired` its retired generations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge_identity(
    identity: &str,
    head: Option<&StoredHead>,
    mark: &MarkInput,
    evidence: MarkEvidence,
    marks: &MarkView,
    retired: &[u64],
    origin: &str,
    keys: &ServiceKeys,
) -> Result<Judged, MarkStoreError> {
    let judged = head.map(|head| account_of(head, origin, keys));
    let judgement = verdict::judge(&Inputs {
        account: judged.as_ref().map(|(account, _)| account),
        mark,
        stub_at_mark: evidence.stub,
        tag_at_mark: evidence.tag,
        erasure_at_ms: marks.erasure(identity)?,
        retired,
        current_key: keys.current,
    });
    Ok(Judged {
        judgement,
        account: judged.map(|(account, _)| account),
        serving: judged.is_some_and(|(_, serving)| serving),
    })
}

/// The notice a verdict answers, where it gives one.
pub(crate) fn notice_of(verdict: &Verdict) -> Option<RecoveryNotice> {
    match *verdict {
        Verdict::Bounded { notice, .. }
        | Verdict::Failing { notice, .. }
        | Verdict::Lost { notice } => Some(notice),
        _ => None,
    }
}

/// Judge one identity into its report line ([`judge_identity`]).
#[allow(clippy::too_many_arguments)]
fn judge_line(
    identity: &str,
    head: Option<&StoredHead>,
    mark: &MarkInput,
    evidence: MarkEvidence,
    marks: &MarkView,
    origin: &str,
    keys: &ServiceKeys,
) -> Result<Option<AccountReport>, MarkStoreError> {
    let retired = marks.retired(identity)?;
    let judged = judge_identity(
        identity, head, mark, evidence, marks, &retired, origin, keys,
    )?;
    let Some(state) = state_of(
        &judged.judgement.decision.verdict,
        judged.judgement.decision.erase_account_again,
    ) else {
        return Ok(None);
    };
    let notice = notice_of(&judged.judgement.decision.verdict);
    let marked = match mark {
        MarkInput::Mark(mark) => Some(mark),
        _ => None,
    };
    Ok(Some(AccountReport {
        account: identity.to_string(),
        hosted: head.is_some(),
        serving: judged.serving,
        state,
        generation: notice.map(|notice| notice.generation),
        permanent: notice.is_some_and(|notice| notice.permanent),
        retired,
        head_seq: head.and_then(|head| head.chain.map(|(seq, _)| seq)),
        mark_seq: marked.map(|mark| mark.seq),
        head_count: head.map(|head| head.state_version),
        head_tag: head.map(|head| hex::encode(head.state_tag)),
        mark_count: marked.map(|mark| mark.state_version),
        mark_tag: marked.map(|mark| hex::encode(mark.state_tag)),
        named_key: judged
            .account
            .and_then(|account| account.named_key)
            .map(hex::encode),
        mark_key: marked.map(|mark| hex::encode(mark.key)),
    }))
}

/// One identity as the check reads it ([`read_identity`]).
#[derive(Clone, Debug)]
pub(crate) struct IdentityRead {
    /// Its mark.
    pub(crate) mark: MarkInput,
    /// Its account, read after the mark, if the database holds one.
    pub(crate) head: Option<StoredHead>,
    pub(crate) evidence: MarkEvidence,
}

/// Read one identity: its mark, then its account, then the stub at the mark.
pub(crate) async fn read_identity(
    conn: &mut PgConnection,
    marks: &MarkView,
    identity: &str,
) -> Result<IdentityRead, CheckError> {
    let mark = mark_input(marks, identity)?;
    let head = heads::heads(conn, &[identity.to_string()])
        .await?
        .into_iter()
        .find(|head| head.id == identity);
    let evidence = match &head {
        Some(head) => evidence_at(conn, marks, head, &mark).await?,
        None => MarkEvidence::default(),
    };
    Ok(IdentityRead {
        mark,
        head,
        evidence,
    })
}

/// Run the check. It writes nothing: the key store is opened as a [`KeyStoreView`] and the
/// mark store as a [`MarkView`], before the database.
pub async fn run(options: &CheckOptions) -> Result<Report, CheckError> {
    let keys = KeyStoreView::open(&options.key_dir)?;
    let marks = MarkView::open(&options.key_dir)?;
    let keys = ServiceKeys::read(&keys)?;
    let mut conn = heads::open_read_only_with(&options.database).await?;
    let report = check(&mut conn, &marks, &options.origin, &keys, options).await;
    let _ = sqlx::Connection::close(conn).await;
    report
}

async fn check(
    conn: &mut PgConnection,
    marks: &MarkView,
    origin: &str,
    keys: &ServiceKeys,
    options: &CheckOptions,
) -> Result<Report, CheckError> {
    let mut report = Report::new(options.choice, keys);
    let mut seen = HashSet::new();
    let mut after: Option<String> = None;
    loop {
        let ids = heads::ids_after(conn, after.as_deref(), PAGE).await?;
        let Some(last) = ids.last().cloned() else {
            break;
        };
        // Each mark before its head.
        let mut read = Vec::with_capacity(ids.len());
        for id in &ids {
            read.push(mark_input(marks, id)?);
        }
        let found = heads::heads(conn, &ids).await?;
        for (id, mark) in ids.iter().zip(&read) {
            seen.insert(id.clone());
            // An account gone since the page was read is judged with the marks below.
            let Some(head) = found.iter().find(|head| head.id == *id) else {
                seen.remove(id);
                continue;
            };
            let evidence = evidence_at(conn, marks, head, mark).await?;
            let line = judge_line(id, Some(head), mark, evidence, marks, origin, keys)?;
            report.add_judged(line, mark, options.all);
        }
        after = Some(last);
    }
    // The marks without an account: lost accounts and erasures' leftovers.
    for identity in marks.list()? {
        if seen.contains(&identity) {
            continue;
        }
        // Read again: one made meanwhile is a new account's.
        let read = read_identity(conn, marks, &identity).await?;
        let line = judge_line(
            &identity,
            read.head.as_ref(),
            &read.mark,
            read.evidence,
            marks,
            origin,
            keys,
        )?;
        report.add_judged(line, &read.mark, options.all);
    }
    Ok(report)
}

/// The stub `head`'s account holds at the mark's generation and `seq`, where its state is
/// past the mark, whatever the state's generation, as the service reads it
/// ([`verdict::stub_for_fork_rule`]).
async fn evidence_at(
    conn: &mut PgConnection,
    marks: &MarkView,
    head: &StoredHead,
    mark: &MarkInput,
) -> Result<MarkEvidence, CheckError> {
    let MarkInput::Mark(held) = mark else {
        return Ok(MarkEvidence::default());
    };
    if held.created_at_ms != head.created_at_ms {
        return Ok(MarkEvidence::default());
    }
    let state = head.chain.map(|(seq, _)| (head.generation, seq));
    let stub = verdict::stub_for_fork_rule(state, held);
    let evidence = heads::evidence_at(conn, &head.id, stub, held).await?;
    if held.state_version > 0 && evidence.tag.is_none() && mark_input(marks, &head.id)? != *mark {
        return Err(
            StoreError::Raced("the mark advanced during the check; run check-marks again").into(),
        );
    }
    Ok(evidence)
}

/// The identity's mark as the verdict takes it.
fn mark_input(marks: &MarkView, identity: &str) -> Result<MarkInput, CheckError> {
    Ok(match marks.read(identity) {
        Ok(MarkRead::Mark(mark)) => MarkInput::Mark(mark),
        Ok(MarkRead::NotAMark) => MarkInput::NotAMark,
        Ok(MarkRead::Missing) | Err(MarkStoreError::InvalidIdentity) => MarkInput::Missing,
        Err(error) => return Err(error.into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marks::AccountMark;
    use pubky_dispatch_core::chain::ChainTip;

    const KEY: [u8; 32] = [7; 32];

    fn mark(generation: u64, seq: u64, hash: u8) -> MarkInput {
        MarkInput::Mark(AccountMark {
            state_tag: [0; 16],
            generation,
            seq,
            chain_hash: [hash; 32],
            key: KEY,
            creation_anchor: Default::default(),
            state_version: 0,
            time_floor_ms: 0,
            created_at_ms: 10,
        })
    }

    fn serving(seq: u64, hash: u8) -> Account {
        Account {
            model: crate::account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state: AccountState::Serving(ChainTip {
                    generation: 1,
                    seq,
                    chain_hash: [hash; 32],
                }),
                count: crate::account::Count {
                    version: 0,
                    tag: [0; 16],
                },
                created_at_ms: 10,
                document_generation: Some(1),
                enrolled_generation: 1,
            },
            named_key: Some(KEY),
            unheld_key: false,
        }
    }

    fn state(
        account: Option<Account>,
        mark: &MarkInput,
        erasure: Option<u64>,
    ) -> Option<MarkState> {
        let judgement = verdict::judge(&Inputs {
            account: account.as_ref(),
            mark,
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: erasure,
            retired: &[],
            current_key: KEY,
        });
        state_of(
            &judgement.decision.verdict,
            judgement.decision.erase_account_again,
        )
    }

    #[test]
    fn test_check_marks_states_follow_the_verdict() {
        assert_eq!(
            state(Some(serving(5, 1)), &mark(1, 5, 1), None),
            Some(MarkState::Healthy)
        );
        assert_eq!(
            state(Some(serving(6, 2)), &mark(1, 5, 1), None),
            Some(MarkState::Healthy)
        );
        assert_eq!(
            state(Some(serving(4, 1)), &mark(1, 5, 1), None),
            Some(MarkState::Behind)
        );
        assert_eq!(
            state(Some(serving(5, 2)), &mark(1, 5, 1), None),
            Some(MarkState::Fork)
        );
        assert_eq!(
            state(Some(serving(5, 1)), &MarkInput::Missing, None),
            Some(MarkState::MarkLost)
        );
        assert_eq!(state(None, &mark(1, 5, 1), None), Some(MarkState::Lost));
        assert_eq!(
            state(None, &mark(1, 5, 1), Some(20)),
            Some(MarkState::Leftover)
        );
        assert_eq!(state(None, &MarkInput::Missing, None), None);
        assert_eq!(
            state(Some(serving(5, 1)), &mark(1, 5, 1), Some(20)),
            Some(MarkState::ErasedAgain)
        );
    }

    #[test]
    fn test_check_marks_needs_attention() {
        for state in MarkState::ALL {
            assert_eq!(
                needs_attention(state),
                !matches!(state, MarkState::Healthy | MarkState::Staged),
                "{state:?}"
            );
        }
    }
    #[tokio::test]
    async fn test_check_marks_live_ledger_loss_is_not_a_clean_report() {
        for (directory, name) in [("erasures", "alice"), ("retired", "alice.1")] {
            let dir = tempfile::tempdir().expect("directory");
            let store = crate::marks::MarkStore::open(dir.path()).expect("store");
            store.record_erasure("alice", 100).await.expect("record");
            store.retire("alice", 1).await.expect("retire");
            let view = MarkView::open(dir.path()).expect("view");
            assert!(
                judge_line(
                    "alice",
                    None,
                    &MarkInput::Missing,
                    MarkEvidence::default(),
                    &view,
                    "https://dispatch.example",
                    &ServiceKeys {
                        current: KEY,
                        earlier: Vec::new(),
                    }
                )
                .expect("known absence")
                .is_none()
            );
            std::fs::write(
                dir.path().join("accounts").join(directory).join(name),
                b"invalid",
            )
            .expect("corrupt");
            assert!(
                judge_line(
                    "alice",
                    None,
                    &MarkInput::Missing,
                    MarkEvidence::default(),
                    &view,
                    "https://dispatch.example",
                    &ServiceKeys {
                        current: KEY,
                        earlier: Vec::new(),
                    }
                )
                .is_err()
            );
        }
    }
}
