//! The account model's stored inputs and response signing keys (Dispatch wire 7.3,
//! Tables 1 and 2; Dispatch spec 6.5).
//!
//! The shared [`crate::account`] model decides the verdict and route. These adapters read
//! the held document and persisted mark, and select the key of Table 2's "Signed with"
//! column without changing that decision.

use pubky_dispatch_core::{
    chain::{ChainTip, ZERO_HASH},
    records::{AccountActivation, AccountAssociation, AccountBinding, IdentityBody},
};

pub(super) use crate::account::recovery_starts_above;
pub use crate::account::{AccountState, MoveStep, RequestClass, Route, Verdict};
use crate::{
    account,
    marks::{AccountMark, MarkRead, MarkStoreError},
};

/// The held account and the service key its newest document names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    /// The account state the shared model judges.
    pub model: account::Account,
    /// The key named at this origin, where the service holds it.
    pub named_key: Option<[u8; 32]>,
    /// Whether the newest document of an ordinary account names this origin and a key the
    /// key store doesn't hold, such as an earlier key removed while still in use: [`judge`]
    /// then reads the account as behind a store that can't be read (Dispatch wire 7.3,
    /// Table 1).
    pub unheld_key: bool,
}

impl Account {
    /// The account as the verdict judges it (Dispatch wire 7.3, "The state"), in one place
    /// for the service and its offline check: serving at its chain head once its newest
    /// `identity.json`, `doc`, names `origin` and a key the service's key store holds, as
    /// `holds` says; else staged, judged by its chain where it holds one (an activated
    /// import), else holding none. `generation` is its row's: that of the `identity.json` it
    /// was enrolled with, or 1 for one enrolled without a document, until a generation
    /// starts there, which makes it serve. `count` is its row's count of changed
    /// commits with its tag, which its state compares with the mark's (Dispatch wire 7.3, "The
    /// state").
    #[allow(clippy::too_many_arguments)]
    pub fn judged(
        origin: &str,
        holds: impl Fn(&[u8; 32]) -> bool,
        generation: u64,
        chain: Option<(u64, [u8; 32])>,
        count: account::Count,
        created_at_ms: u64,
        doc: Option<&IdentityBody>,
        activation: AccountActivation,
    ) -> Self {
        let here = doc.filter(|body| body.inbox.url == origin);
        let named_key = here
            .filter(|body| holds(&body.inbox.service_key))
            .map(|body| body.inbox.service_key);
        // Only the key the document names: a mark holding a key the store lacks, at a staged
        // account, is left to the signer's next enrollment, which gives it the current key,
        // so such an account keeps its way out (Dispatch wire 7.3, Table 3).
        let unheld_key =
            activation != AccountActivation::Recovery && here.is_some() && named_key.is_none();
        let (seq, chain_hash) = chain.unwrap_or((0, ZERO_HASH));
        let tip = ChainTip {
            generation,
            seq,
            chain_hash,
        };
        let state = if activation == AccountActivation::Recovery {
            AccountState::StagedNoChain
        } else if named_key.is_some() {
            AccountState::Serving(tip)
        } else if chain.is_some() {
            AccountState::StagedImport(tip)
        } else {
            AccountState::StagedNoChain
        };
        Self {
            model: account::Account {
                activation,
                state,
                count,
                created_at_ms,
                document_generation: doc.map(|body| body.generation),
                enrolled_generation: generation,
            },
            named_key,
            unheld_key,
        }
    }
}

/// The identity's mark, as the request finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkInput {
    /// The mark store can't be read.
    StoreUnreadable,
    /// No mark.
    Missing,
    /// A file that doesn't read as a mark.
    NotAMark,
    /// The mark.
    Mark(AccountMark),
}

impl From<&Result<MarkRead, MarkStoreError>> for MarkInput {
    /// A read of the mark store: any failure is a store that can't be read.
    fn from(read: &Result<MarkRead, MarkStoreError>) -> Self {
        match read {
            Ok(MarkRead::Missing) => Self::Missing,
            Ok(MarkRead::NotAMark) => Self::NotAMark,
            Ok(MarkRead::Mark(mark)) => Self::Mark(*mark),
            Err(_) => Self::StoreUnreadable,
        }
    }
}

impl MarkInput {
    fn model(&self) -> account::MarkInput {
        match self {
            Self::StoreUnreadable => account::MarkInput::StoreUnreadable,
            Self::Missing => account::MarkInput::Missing,
            Self::NotAMark => account::MarkInput::NotAMark,
            Self::Mark(mark) => account::MarkInput::Mark(mark.into()),
        }
    }

    fn mark(&self) -> Option<&AccountMark> {
        match self {
            Self::Mark(mark) => Some(mark),
            Self::StoreUnreadable | Self::Missing | Self::NotAMark => None,
        }
    }
}

/// The checked current lifetime, without removing either physical input (Dispatch account
/// binding 1.1).
pub(super) fn account_binding(
    account: Option<&Account>,
    mark: &MarkInput,
) -> pubky_dispatch_core::Result<AccountBinding> {
    account::account_binding(account.map(|account| &account.model), &mark.model())
}

/// The generation whose retirement the verdict reads for these persisted inputs: the
/// shared model's one rule ([`account::retirement_generation`]).
pub fn retirement_generation(
    account: Option<&Account>,
    mark: &MarkInput,
    erasure_at_ms: Option<u64>,
) -> Option<u64> {
    account::retirement_generation(
        account.map(|account| &account.model),
        &mark.model(),
        erasure_at_ms,
    )
}

/// Everything [`judge`] reads.
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// The identity's account, if the service holds one.
    pub account: Option<&'a Account>,
    /// The identity's mark.
    pub mark: &'a MarkInput,
    /// The chain hash of the stub the service still holds at the mark's generation and
    /// `seq`, if it holds one.
    pub stub_at_mark: Option<[u8; 32]>,
    /// The tag retained at the mark's positive count (Dispatch wire 7.3).
    pub tag_at_mark: Option<[u8; 16]>,
    /// The time of the erasure's record for the identity, in Unix milliseconds, if there is
    /// one (Dispatch wire 7.4.16).
    pub erasure_at_ms: Option<u64>,
    /// The identity's retired generations (Dispatch spec 6.5).
    pub retired: &'a [u64],
    /// The service's current key.
    pub current_key: [u8; 32],
}

/// The shared model's decision and its response signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// The account model's verdict, erasure duty and recovery floor.
    pub decision: account::Judgement,
    /// The key for responses other than enrollment (Dispatch wire 7.3, Table 2).
    pub key: [u8; 32],
}

/// Judge the persisted inputs with the shared model and select the response key.
pub fn judge(inputs: &Inputs<'_>) -> Judgement {
    // The account's own key missing from the key store is a store that can't be read: every
    // request is answered `503 unavailable` and nothing is committed or signed for the
    // account until the key is back (Dispatch wire 7.3, Table 1; spec 12.5). It reads the
    // store column of the account's own row, so it comes after what Table 1 reads before
    // that row: the first row, which erases a restored account again whatever its document
    // names, and the common association, which may leave the account apart from its mark.
    // It can't come before the recovery-activation row, which `unheld_key` never marks, nor
    // the rows "None", which have no account. Within the row the columns are read from the
    // right, so it precedes the retired column as a store that can't be read does.
    let unheld = !account::erased_again(
        inputs.account.map(|account| &account.model),
        inputs.erasure_at_ms,
    ) && inputs.account.is_some_and(|account| account.unheld_key)
        && account_binding(inputs.account, inputs.mark)
            .is_ok_and(|binding| binding.association() == AccountAssociation::Account);
    let mark = if unheld {
        account::MarkInput::StoreUnreadable
    } else {
        inputs.mark.model()
    };
    let decision = account::judge(&account::Inputs {
        account: inputs.account.map(|account| &account.model),
        mark: &mark,
        stub_at_mark: inputs.stub_at_mark,
        tag_at_mark: inputs.tag_at_mark,
        erasure_at_ms: inputs.erasure_at_ms,
        retired: inputs.retired,
    });
    let binding = account_binding(inputs.account, inputs.mark);
    let named_key = inputs
        .account
        .filter(|_| !decision.erase_account_again)
        .filter(|_| {
            !binding
                .as_ref()
                .is_ok_and(|binding| binding.association() != AccountAssociation::Account)
        })
        .and_then(|account| account.named_key);
    let mark_key = inputs
        .mark
        .mark()
        .filter(|mark| {
            binding
                .as_ref()
                .is_ok_and(|binding| binding.created() == Some(mark.created_at_ms))
        })
        .map(|mark| mark.key);
    let key = match decision.verdict {
        Verdict::NotHosted { .. } => inputs.current_key,
        Verdict::Unknown => named_key.unwrap_or(inputs.current_key),
        Verdict::Staged | Verdict::Healthy => named_key.or(mark_key).unwrap_or(inputs.current_key),
        Verdict::Bounded { .. } | Verdict::Failing { .. } | Verdict::Lost { .. } => {
            mark_key.or(named_key).unwrap_or(inputs.current_key)
        }
    };
    Judgement { decision, key }
}

/// The historical stub the model needs to compare a persisted mark (Dispatch wire 7.3).
pub fn stub_for_fork_rule(state: Option<(u64, u64)>, mark: &AccountMark) -> Option<(u64, u64)> {
    account::stub_for_fork_rule(state, &mark.into())
}

/// A request's route and the key its response uses (Dispatch wire 7.3, Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The route.
    pub route: Route,
    /// The key.
    pub key: [u8; 32],
}

/// What a request of `class` gets under `judgement` (Dispatch wire 7.3, Table 2). An
/// enrollment's answer is always signed with `current_key`, the key it names (Dispatch wire
/// 7.4.1); any other with the judgement's key. A delivery's own answer is signed as the
/// account stands once the delivery is committed, which the caller judges again.
pub fn answer(judgement: &Judgement, class: &RequestClass, current_key: [u8; 32]) -> Answer {
    let key = match class {
        RequestClass::Enroll => current_key,
        RequestClass::Ordinary
        | RequestClass::PutIdentity { .. }
        | RequestClass::Move(_)
        | RequestClass::Erase => judgement.key,
    };
    Answer {
        route: account::request_route(&judgement.decision, class),
        key,
    }
}

#[cfg(test)]
fn activation_clears_mark(
    import_head: ChainTip,
    hash_at_mark: Option<[u8; 32]>,
    mark: Option<&AccountMark>,
    retired: &[u64],
) -> bool {
    account::activation_clears_mark(
        import_head,
        hash_at_mark,
        mark.map(Into::into).as_ref(),
        retired,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

    const MARK_KEY: [u8; 32] = [1; 32];
    const DOC_KEY: [u8; 32] = [2; 32];
    const CURRENT: [u8; 32] = [3; 32];
    /// The state of every row with one: generation 2, `seq` 10.
    const STATE: ChainTip = tip(2, 10, 1);
    /// The time of the erasure's record of the erased rows; their marks were made before.
    const ERASED_AT: u64 = 200;

    const fn tip(generation: u64, seq: u64, hash: u8) -> ChainTip {
        ChainTip {
            generation,
            seq,
            chain_hash: [hash; 32],
        }
    }

    fn mark(generation: u64, seq: u64, hash: u8) -> MarkInput {
        MarkInput::Mark(mark_created(generation, seq, hash, 100))
    }

    fn mark_created(generation: u64, seq: u64, hash: u8, created_at_ms: u64) -> AccountMark {
        AccountMark {
            state_tag: [0; 16],
            generation,
            seq,
            chain_hash: if generation == 0 { [0; 32] } else { [hash; 32] },
            key: MARK_KEY,
            creation_anchor: Default::default(),
            state_version: 0,
            time_floor_ms: 0,
            created_at_ms,
        }
    }

    #[derive(Clone, Copy)]
    enum Row {
        ErasedAgain,
        None,
        StagedNoChain,
        StagedImport,
        Serving,
    }

    fn account(row: Row) -> Option<Account> {
        let staged = |state| Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state,
                count: crate::account::Count {
                    version: 0,
                    tag: [0; 16],
                },
                created_at_ms: 100,
                document_generation: None,
                enrolled_generation: 2,
            },
            named_key: None,
            unheld_key: false,
        };
        let serving = |state| Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state,
                count: crate::account::Count {
                    version: 0,
                    tag: [0; 16],
                },
                created_at_ms: 100,
                document_generation: Some(2),
                enrolled_generation: 2,
            },
            named_key: Some(DOC_KEY),
            unheld_key: false,
        };
        match row {
            Row::None => None,
            Row::ErasedAgain | Row::Serving => Some(serving(AccountState::Serving(STATE))),
            Row::StagedNoChain => Some(staged(AccountState::StagedNoChain)),
            Row::StagedImport => Some(staged(AccountState::StagedImport(STATE))),
        }
    }

    fn judged(row: Row, mark: MarkInput, retired: &[u64]) -> Judgement {
        judged_with(row, mark, None, retired)
    }

    fn judged_with(
        row: Row,
        mark: MarkInput,
        stub: Option<[u8; 32]>,
        retired: &[u64],
    ) -> Judgement {
        let account = account(row);
        let erasure_at_ms = match row {
            Row::ErasedAgain => Some(ERASED_AT),
            _ => None,
        };
        judge(&Inputs {
            account: account.as_ref(),
            mark: &mark,
            stub_at_mark: stub,
            tag_at_mark: None,
            erasure_at_ms,
            retired,
            current_key: CURRENT,
        })
    }

    fn verdict(row: Row, mark: MarkInput, retired: &[u64]) -> Verdict {
        judged(row, mark, retired).decision.verdict
    }

    fn notice(generation: u64, reason: NoticeReason, permanent: bool) -> RecoveryNotice {
        RecoveryNotice {
            generation,
            reason,
            permanent,
        }
    }

    fn failing(
        generation: u64,
        reason: NoticeReason,
        permanent: bool,
        abort_allowed: bool,
    ) -> Verdict {
        Verdict::Failing {
            notice: notice(generation, reason, permanent),
            abort_allowed,
        }
    }

    fn lost(generation: u64, permanent: bool) -> Verdict {
        Verdict::Lost {
            notice: notice(generation, NoticeReason::Behind, permanent),
        }
    }

    const NOT_HOSTED: Verdict = Verdict::NotHosted { delete_mark: false };

    // The rule sentences under Table 1.

    #[test]
    fn test_verdict_hands_every_input_to_the_shared_model() {
        // The rules of Tables 1 and 2 are the model's and are tested there ([`crate::account`]):
        // here, each input reaches it unchanged and its decision and route come back unchanged
        // (Dispatch wire 7.3).
        let modelled = |mark: &AccountMark| account::Mark {
            generation: mark.generation,
            seq: mark.seq,
            chain_hash: mark.chain_hash,
            count: account::Count {
                version: mark.state_version,
                tag: mark.state_tag,
            },
            created_at_ms: mark.created_at_ms,
        };
        let mut accounts = vec![None];
        for state in [
            AccountState::StagedNoChain,
            AccountState::StagedImport(STATE),
            AccountState::Serving(STATE),
            AccountState::Frozen(STATE),
        ] {
            for activation in [AccountActivation::Ordinary, AccountActivation::Recovery] {
                let mut account = account(Row::Serving).expect("account");
                account.model.activation = activation;
                account.model.state = state;
                account.model.count.version = 5;
                account.model.count.tag = [4; 16];
                accounts.push(Some(account));
            }
        }
        let mut marks = vec![
            (
                MarkInput::StoreUnreadable,
                account::MarkInput::StoreUnreadable,
            ),
            (MarkInput::Missing, account::MarkInput::Missing),
            (MarkInput::NotAMark, account::MarkInput::NotAMark),
        ];
        // At the state and past it, behind it in each way, forked at it, and made later.
        for (generation, seq, hash, version, created_at_ms) in [
            (0, 0, 0, 0, 100),
            (2, 10, 1, 5, 100),
            (2, 8, 7, 4, 100),
            (2, 12, 7, 5, 100),
            (3, 1, 7, 5, 100),
            (2, 10, 1, 6, 100),
            (2, 10, 9, 5, 100),
            (2, 10, 1, 5, 300),
        ] {
            let mark = AccountMark {
                state_version: version,
                state_tag: [if version == 0 { 0 } else { 4 }; 16],
                ..mark_created(generation, seq, hash, created_at_ms)
            };
            marks.push((
                MarkInput::Mark(mark),
                account::MarkInput::Mark(modelled(&mark)),
            ));
            for state in [None, Some((2, 10)), Some((3, 1))] {
                assert_eq!(
                    stub_for_fork_rule(state, &mark),
                    account::stub_for_fork_rule(state, &modelled(&mark))
                );
            }
        }
        let classes = [
            RequestClass::Enroll,
            RequestClass::Ordinary,
            RequestClass::Erase,
            RequestClass::Move(MoveStep::Activate { clears_mark: true }),
            put(3, None),
            put(4, Some(3)),
        ];
        let mut healthy_at_state = false;
        for account in &accounts {
            for (mark, model_mark) in &marks {
                let at_state = mark
                    .mark()
                    .is_some_and(|mark| mark.head() == STATE && mark.state_version == 5);
                for erasure_at_ms in [None, Some(200)] {
                    assert_eq!(
                        retirement_generation(account.as_ref(), mark, erasure_at_ms),
                        account::retirement_generation(
                            account.as_ref().map(|account| &account.model),
                            model_mark,
                            erasure_at_ms
                        )
                    );
                    for stub_at_mark in [None, Some([7; 32]), Some([9; 32])] {
                        for tag_at_mark in [None, Some([4; 16]), Some([6; 16])] {
                            for retired in [&[][..], &[2], &[3]] {
                                let judgement = judge(&Inputs {
                                    account: account.as_ref(),
                                    mark,
                                    stub_at_mark,
                                    tag_at_mark,
                                    erasure_at_ms,
                                    retired,
                                    current_key: CURRENT,
                                });
                                let model = account::judge(&account::Inputs {
                                    account: account.as_ref().map(|account| &account.model),
                                    mark: model_mark,
                                    stub_at_mark,
                                    tag_at_mark,
                                    erasure_at_ms,
                                    retired,
                                });
                                assert_eq!(judgement.decision, model, "{account:?} {mark:?}");
                                healthy_at_state |=
                                    at_state && judgement.decision.verdict == Verdict::Healthy;
                                for class in &classes {
                                    assert_eq!(
                                        answer(&judgement, class, CURRENT).route,
                                        account::request_route(&model, class)
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(healthy_at_state);
    }

    #[test]
    fn test_verdict_rule_activated_import_without_a_document_has_its_chain_generation() {
        let import = Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state: AccountState::StagedImport(tip(3, 7, 1)),
                count: crate::account::Count {
                    version: 0,
                    tag: [0; 16],
                },
                created_at_ms: 100,
                document_generation: None,
                enrolled_generation: 3,
            },
            named_key: None,
            unheld_key: false,
        };
        assert_eq!(import.model.generation(), 3);
        let at = |account: &Account, mark: MarkInput, retired: &[u64]| {
            judge(&Inputs {
                account: Some(account),
                mark: &mark,
                stub_at_mark: None,
                tag_at_mark: None,
                erasure_at_ms: None,
                retired,
                current_key: CURRENT,
            })
        };
        let judgement = at(&import, MarkInput::Missing, &[]);
        assert_eq!(
            judgement.decision.verdict,
            failing(3, NoticeReason::MarkLost, false, true)
        );
        assert_eq!(judgement.key, CURRENT);
        assert_eq!(
            at(&import, MarkInput::NotAMark, &[3]).decision.verdict,
            failing(3, NoticeReason::MarkLost, true, true)
        );
        assert_eq!(
            at(&import, mark(3, 9, 7), &[]).decision.verdict,
            failing(3, NoticeReason::Behind, false, true)
        );
        // Its chain's generation, also above the document it holds.
        let with_document = Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                document_generation: Some(2),
                ..import.model
            },
            ..import
        };
        assert_eq!(with_document.model.generation(), 3);
        assert_eq!(
            at(&with_document, MarkInput::Missing, &[2])
                .decision
                .verdict,
            failing(3, NoticeReason::MarkLost, false, true)
        );
        // Holding no chain, its document's; 0 while it holds neither.
        let staged = Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                state: AccountState::StagedNoChain,
                ..with_document.model
            },
            ..with_document
        };
        assert_eq!(staged.model.generation(), 2);
        let empty = Account {
            model: account::Account {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                document_generation: None,
                ..staged.model
            },
            ..staged
        };
        assert_eq!(empty.model.generation(), 0);
    }

    #[test]
    fn test_verdict_rule_staged_no_chain_retired_with_the_mark_lost_fails() {
        // The retirement is of the account's generation, 0 while it holds neither chain nor
        // document: it fails stop as one that lost its mark, signed with failing's
        // mark-lost key.
        for mark in [MarkInput::Missing, MarkInput::NotAMark] {
            let judgement = judged(Row::StagedNoChain, mark, &[0]);
            assert_eq!(
                judgement.decision.verdict,
                failing(0, NoticeReason::MarkLost, true, true)
            );
            assert_eq!(judgement.key, CURRENT);
            assert_eq!(
                verdict(Row::StagedNoChain, mark, &[1]),
                failing(0, NoticeReason::MarkLost, false, true)
            );
        }
        let mut named = account(Row::StagedNoChain).expect("account");
        named.named_key = Some(DOC_KEY);
        let judgement = judge(&Inputs {
            account: Some(&named),
            mark: &MarkInput::Missing,
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: None,
            retired: &[0],
            current_key: CURRENT,
        });
        assert_eq!(judgement.key, DOC_KEY);
    }

    #[test]
    fn test_verdict_rule_mark_input_from_a_store_read() {
        let missing: Result<MarkRead, MarkStoreError> = Ok(MarkRead::Missing);
        assert_eq!(MarkInput::from(&missing), MarkInput::Missing);
        let not_a_mark: Result<MarkRead, MarkStoreError> = Ok(MarkRead::NotAMark);
        assert_eq!(MarkInput::from(&not_a_mark), MarkInput::NotAMark);
        let failed: Result<MarkRead, MarkStoreError> = Err(MarkStoreError::Random);
        assert_eq!(MarkInput::from(&failed), MarkInput::StoreUnreadable);
    }

    fn put(generation: u64, recovery_from: Option<u64>) -> RequestClass {
        RequestClass::PutIdentity {
            generation,
            recovery_from,
        }
    }

    #[test]
    fn test_account_judged_serves_on_a_held_key_at_this_origin() {
        // Serving once the newest document names this origin and a key the store holds;
        // another origin, or a key it doesn't hold, leaves it staged, judged by its chain
        // where it holds one (Dispatch wire 7.3, "The state").
        let body = |origin: &str, key: [u8; 32]| IdentityBody {
            generation: 2,
            ..IdentityBody::first(
                [9; 32],
                [4; 16],
                pubky_dispatch_core::records::Inbox::new(origin, key),
                pubky_dispatch_core::records::IdentityPolicy::default(),
            )
        };
        let holds = |key: &[u8; 32]| *key == DOC_KEY || *key == CURRENT;
        let judged = |doc: Option<&IdentityBody>, chain| {
            Account::judged(
                "https://dispatch.example",
                holds,
                2,
                chain,
                account::Count::default(),
                5,
                doc,
                AccountActivation::Ordinary,
            )
        };
        let here = body("https://dispatch.example", DOC_KEY);
        let served = judged(Some(&here), Some((10, [1; 32])));
        assert_eq!(served.model.state, AccountState::Serving(tip(2, 10, 1)));
        assert_eq!(served.named_key, Some(DOC_KEY));
        assert_eq!(served.model.document_generation, Some(2));
        let unheld = body("https://dispatch.example", [7; 32]);
        let elsewhere = body("https://other.example", DOC_KEY);
        for doc in [&unheld, &elsewhere] {
            let staged = judged(Some(doc), Some((10, [1; 32])));
            assert_eq!(
                staged.model.state,
                AccountState::StagedImport(tip(2, 10, 1))
            );
            assert_eq!(staged.named_key, None);
            assert_eq!(staged.unheld_key, std::ptr::eq(doc, &unheld));
            assert_eq!(
                judged(Some(doc), None).model.state,
                AccountState::StagedNoChain
            );
        }
        assert_eq!(judged(None, None).model.document_generation, None);
        assert!(!served.unheld_key);
    }

    #[test]
    fn test_verdict_named_key_the_store_lacks_is_unknown() {
        // An ordinary account whose newest document names this origin and a key the key store
        // doesn't hold is judged as behind a store that can't be read: unknown, answered with
        // the current key, every route refused (Dispatch wire 7.3, Tables 1 and 2). With the
        // key held it serves.
        let doc = |key: [u8; 32]| IdentityBody {
            generation: 2,
            ..IdentityBody::first(
                [9; 32],
                [4; 16],
                pubky_dispatch_core::records::Inbox::new("https://dispatch.example", key),
                pubky_dispatch_core::records::IdentityPolicy::default(),
            )
        };
        let holds = |key: &[u8; 32]| *key == DOC_KEY || *key == CURRENT;
        let account = |activation, key| {
            Account::judged(
                "https://dispatch.example",
                holds,
                2,
                Some((STATE.seq, STATE.chain_hash)),
                account::Count::default(),
                100,
                Some(&doc(key)),
                activation,
            )
        };
        let at = |account: &Account| {
            judge(&Inputs {
                account: Some(account),
                mark: &mark(2, 10, 1),
                stub_at_mark: Some(STATE.chain_hash),
                tag_at_mark: None,
                erasure_at_ms: None,
                retired: &[],
                current_key: CURRENT,
            })
        };
        let removed = account(AccountActivation::Ordinary, [7; 32]);
        assert!(removed.unheld_key);
        let judged = at(&removed);
        assert_eq!(judged.decision.verdict, Verdict::Unknown);
        assert_eq!(judged.key, CURRENT);
        for class in [
            RequestClass::Enroll,
            RequestClass::Ordinary,
            RequestClass::Erase,
        ] {
            assert_eq!(answer(&judged, &class, CURRENT).route, Route::Unavailable);
        }
        let held = at(&account(AccountActivation::Ordinary, DOC_KEY));
        assert_eq!(held.decision.verdict, Verdict::Healthy);
        assert_eq!(held.key, DOC_KEY);
        // An account requiring recovery activation isn't named by its retained baseline.
        assert!(!account(AccountActivation::Recovery, [7; 32]).unheld_key);
    }

    #[test]
    fn test_verdict_erased_again_comes_before_a_key_the_store_lacks() {
        // An erased account that a database restore brings back, whose newest document names
        // a key removed since, is erased again: Table 1's first row comes before every other,
        // the store column the key's absence reads as included. Without the account the
        // identity is judged as the rows "None" give (Dispatch wire 7.3, Table 1).
        let doc = IdentityBody {
            generation: 2,
            ..IdentityBody::first(
                [9; 32],
                [4; 16],
                pubky_dispatch_core::records::Inbox::new("https://dispatch.example", [7; 32]),
                pubky_dispatch_core::records::IdentityPolicy::default(),
            )
        };
        let restored = Account::judged(
            "https://dispatch.example",
            |key: &[u8; 32]| *key == CURRENT,
            2,
            Some((STATE.seq, STATE.chain_hash)),
            account::Count::default(),
            100,
            Some(&doc),
            AccountActivation::Ordinary,
        );
        assert!(restored.unheld_key);
        let at = |mark: &MarkInput| {
            judge(&Inputs {
                account: Some(&restored),
                mark,
                stub_at_mark: Some(STATE.chain_hash),
                tag_at_mark: None,
                erasure_at_ms: Some(ERASED_AT),
                retired: &[],
                current_key: CURRENT,
            })
        };
        // The erasure deleted the mark; a restore of the mark store too leaves its leftover.
        for (mark, delete_mark) in [(MarkInput::Missing, false), (mark(2, 10, 1), true)] {
            let judged = at(&mark);
            assert!(judged.decision.erase_account_again);
            assert_eq!(judged.decision.verdict, Verdict::NotHosted { delete_mark });
            assert_eq!(judged.key, CURRENT);
        }
        // A mark store that can't be read still judges unknown, and erases nothing.
        let unreadable = at(&MarkInput::StoreUnreadable);
        assert!(!unreadable.decision.erase_account_again);
        assert_eq!(unreadable.decision.verdict, Verdict::Unknown);
    }

    #[test]
    fn test_answer_staged_activation_of_a_retired_generation_is_refused() {
        // At a staged account at its (0, 0) mark, an import of a generation the operator
        // retired for the identity doesn't clear the mark, and its activation is refused.
        let zero = AccountMark::zero(MARK_KEY, 100);
        let head = ChainTip {
            generation: 3,
            seq: 9,
            chain_hash: [1; 32],
        };
        let clears_mark = activation_clears_mark(head, None, Some(&zero), &[3]);
        assert!(!clears_mark);
        assert!(activation_clears_mark(head, None, Some(&zero), &[2]));
        let judgement = judged(Row::StagedNoChain, MarkInput::Mark(zero), &[3]);
        let class = RequestClass::Move(MoveStep::Activate { clears_mark });
        assert_eq!(
            answer(&judgement, &class, CURRENT),
            Answer {
                route: Route::Conflict,
                key: MARK_KEY,
            }
        );
    }

    // Table 2, "Signed with", and the enrollment's answer with the current key.

    /// The key of `judgement` for every class but an enrollment, whose is the current key.
    fn assert_key(judgement: &Judgement, key: [u8; 32]) {
        assert_eq!(judgement.key, key);
        for class in [
            RequestClass::Ordinary,
            put(5, Some(4)),
            RequestClass::Move(MoveStep::Abort),
            RequestClass::Erase,
        ] {
            assert_eq!(answer(judgement, &class, CURRENT).key, key);
        }
        assert_eq!(
            answer(judgement, &RequestClass::Enroll, CURRENT).key,
            CURRENT
        );
    }

    #[test]
    fn test_answer_not_hosted_key() {
        let judgement = judged(Row::None, MarkInput::Missing, &[]);
        assert_eq!(judgement.decision.verdict, NOT_HOSTED);
        assert_key(&judgement, CURRENT);
        // Erased again: the account's document no longer counts.
        let judgement = judged(Row::ErasedAgain, MarkInput::Missing, &[]);
        assert_key(&judgement, CURRENT);
    }

    #[test]
    fn test_answer_staged_key() {
        // No document names this service: the key in its mark.
        let judgement = judged(Row::StagedNoChain, mark(0, 0, 0), &[]);
        assert_eq!(judgement.decision.verdict, Verdict::Staged);
        assert_key(&judgement, MARK_KEY);
        let mut named = account(Row::StagedNoChain).expect("account");
        named.named_key = Some(DOC_KEY);
        let judgement = judge(&Inputs {
            account: Some(&named),
            mark: &mark(0, 0, 0),
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: None,
            retired: &[],
            current_key: CURRENT,
        });
        assert_key(&judgement, DOC_KEY);
    }

    #[test]
    fn test_answer_healthy_key() {
        // The key its newest identity.json names; while none names this service, the mark's.
        let judgement = judged(Row::Serving, mark(2, 10, 1), &[]);
        assert_eq!(judgement.decision.verdict, Verdict::Healthy);
        assert_key(&judgement, DOC_KEY);
        let judgement = judged(Row::StagedImport, mark(2, 10, 1), &[]);
        assert_eq!(judgement.decision.verdict, Verdict::Healthy);
        assert_key(&judgement, MARK_KEY);
    }

    #[test]
    fn test_answer_bounded_key() {
        let judgement = judged(Row::StagedNoChain, mark(2, 12, 7), &[]);
        assert!(matches!(
            judgement.decision.verdict,
            Verdict::Bounded { .. }
        ));
        assert_key(&judgement, MARK_KEY);
    }

    #[test]
    fn test_answer_failing_key() {
        // The key in its mark.
        let judgement = judged(Row::Serving, mark(2, 12, 7), &[]);
        assert!(matches!(
            judgement.decision.verdict,
            Verdict::Failing { .. }
        ));
        assert_key(&judgement, MARK_KEY);
        // With the mark lost, the key its newest identity.json names.
        let judgement = judged(Row::Serving, MarkInput::Missing, &[]);
        assert_key(&judgement, DOC_KEY);
        // Or the current key when no document names this service.
        let judgement = judged(Row::StagedImport, MarkInput::NotAMark, &[]);
        assert_key(&judgement, CURRENT);
    }

    #[test]
    fn test_answer_lost_account_routes_enrollment_and_erasure_with_their_keys() {
        let judgement = judged(Row::None, mark(2, 12, 7), &[]);
        assert!(matches!(judgement.decision.verdict, Verdict::Lost { .. }));
        assert_key(&judgement, MARK_KEY);
        assert_eq!(
            answer(&judgement, &RequestClass::Enroll, CURRENT),
            Answer {
                route: Route::TakeOverMark,
                key: CURRENT,
            }
        );
        assert_eq!(
            answer(&judgement, &RequestClass::Erase, CURRENT),
            Answer {
                route: Route::EraseLost,
                key: MARK_KEY,
            }
        );
    }

    #[test]
    fn test_answer_unknown_key() {
        // The key its newest identity.json names where an account holds one naming this
        // service, else the current key.
        let judgement = judged(Row::Serving, MarkInput::StoreUnreadable, &[]);
        assert_eq!(judgement.decision.verdict, Verdict::Unknown);
        assert_key(&judgement, DOC_KEY);
        assert_key(
            &judged(Row::StagedImport, MarkInput::StoreUnreadable, &[]),
            CURRENT,
        );
        assert_key(&judged(Row::None, MarkInput::StoreUnreadable, &[]), CURRENT);
    }

    #[test]
    fn test_account_association_older_mark_uses_sql_key() {
        let held = account(Row::Serving).expect("account");
        let judgement = judge(&Inputs {
            account: Some(&held),
            mark: &MarkInput::Mark(mark_created(2, 10, 1, 50)),
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: None,
            retired: &[],
            current_key: CURRENT,
        });
        assert_eq!(judgement.key, DOC_KEY);
        assert_eq!(
            judgement.decision.verdict,
            failing(2, NoticeReason::MarkLost, false, false)
        );
    }

    #[test]
    fn test_account_association_older_sql_uses_mark_key() {
        let held = account(Row::Serving).expect("account");
        let judgement = judge(&Inputs {
            account: Some(&held),
            mark: &MarkInput::Mark(mark_created(2, 10, 1, 200)),
            stub_at_mark: None,
            tag_at_mark: None,
            erasure_at_ms: None,
            retired: &[],
            current_key: CURRENT,
        });
        assert_eq!(judgement.key, MARK_KEY);
        assert_eq!(judgement.decision.verdict, lost(2, false));
    }
}
