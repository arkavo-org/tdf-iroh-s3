//! Deleted accounts: the sweep asks identity's account table about each
//! account with stored files ([`Reader::first`]), and erases what a deleted
//! one left ([`request`]), as if an operator had asked for everything the
//! account published (`request-deletion --all`), but on identity's word in
//! place of a catalog block and a suspension, and with no grace.
//!
//! A deletion is final at identity, so an account found deleted once needs
//! no other proof; it is looked up again before each delete all the same.
//! No row and any error are never read as deleted: the first keeps the
//! files and is reported, the second stops the run.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Context;
use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::error::ProvideErrorMetadata;
use aws_sdk_dynamodb::types::AttributeValue;
use futures::future::BoxFuture;

use super::due::{envelope_owner, everything_requested};
use super::operator::deletes;
use super::snapshot::{self, Requests, Snapshot, StoredBy};
use super::{
    DOCUMENTS, EnvelopeRequest, OperatorRequest, Scope, State, SubjectRequest, TRANSITIONS,
    envelope_key, operator_key, subject_key,
};
use crate::catalog_scan::{Catalogs, POINTERS};
use crate::moderation::{canonical_subject, is_canonical_subject, valid_subject};
use crate::object_store::ObjectStore;

/// The reason on the requests a deleted account's erasure writes.
const REASON: &str = "account deleted";

/// How long one lookup may take, its retries included.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);

const USER_ID: &str = "user_id";
const DELETED_AT: &str = "deleted_at";

/// What identity's account table says of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    /// Its row carries no `deleted_at`.
    Live,
    /// Its row's `deleted_at` (Unix seconds). Final: identity never undoes
    /// a deletion, and never removes the row.
    Deleted(i64),
    /// There is no row: a subject that was never an account (a service
    /// client, an agent), or a row removed by hand.
    NoRecord,
}

/// Identity's account table, as the sweep reads it.
pub trait Accounts: Send + Sync {
    /// The account whose id is `sub` (canonical). `Err` whenever the table
    /// doesn't clearly say: never taken for an answer.
    fn account<'a>(&'a self, sub: &'a str) -> BoxFuture<'a, anyhow::Result<Account>>;
}

/// The table in DynamoDB: key `user_id` (S), and `deleted_at` (N) on the
/// row of a deleted account, which is all the sweep reads. The rest of a
/// row is the person's (passkeys, username): the sweep's role is granted
/// `GetItem` on these two attributes only, so the projection is required.
pub struct AccountTable {
    client: Client,
    table: String,
}

impl AccountTable {
    /// `table` in `region`, with the default AWS credential chain.
    pub async fn connect(region: &str, table: &str) -> Self {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_sdk_dynamodb::config::Region::new(region.to_string()))
            .load()
            .await;
        Self::new(Client::new(&config), table)
    }

    fn new(client: Client, table: &str) -> Self {
        Self {
            client,
            table: table.to_string(),
        }
    }
}

impl Accounts for AccountTable {
    fn account<'a>(&'a self, sub: &'a str) -> BoxFuture<'a, anyhow::Result<Account>> {
        Box::pin(async move {
            let call = format!("account {sub}: dynamodb GetItem on {} failed", self.table);
            let lookup = self
                .client
                .get_item()
                .table_name(&self.table)
                .key(USER_ID, AttributeValue::S(sub.to_string()))
                .projection_expression(format!("{USER_ID}, {DELETED_AT}"))
                .consistent_read(true)
                .send();
            let answer = tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
                .await
                .map_err(|_| {
                    anyhow::anyhow!("{call}: no answer in {} s", LOOKUP_TIMEOUT.as_secs())
                })?
                .map_err(|e| {
                    // Never the error's debug form: it holds the response.
                    match e.code() {
                        Some(code) => anyhow::anyhow!("{call}: {code}"),
                        None => anyhow::Error::new(e).context(call.clone()),
                    }
                })?;
            let Some(row) = answer.item else {
                return Ok(Account::NoRecord);
            };
            let unclear = || format!("account {sub}: its row is unreadable");
            anyhow::ensure!(
                row.get(USER_ID)
                    .and_then(|v| v.as_s().ok())
                    .map(String::as_str)
                    == Some(sub),
                unclear()
            );
            let Some(at) = row.get(DELETED_AT) else {
                return Ok(Account::Live);
            };
            let at: i64 = at
                .as_n()
                .ok()
                .and_then(|n| n.parse().ok())
                .filter(|at| *at > 0)
                .with_context(unclear)?;
            Ok(Account::Deleted(at))
        })
    }
}

/// Reads the bucket for one run, each time with which accounts are deleted.
pub struct Reader<'a, O> {
    pub store: &'a O,
    /// `None`: the check is off, and no account reads deleted.
    accounts: Option<&'a dyn Accounts>,
    /// Every account the first read looked up.
    looked_up: BTreeSet<String>,
    /// The accounts the first read found deleted: all that later reads look
    /// up again. One deleted meanwhile is the next run's.
    deleted: BTreeSet<String>,
    /// Those of them, and of the accounts looked up later
    /// ([`Reader::on_hold`]), that read otherwise since, once: not deleted
    /// for the rest of the run, whatever they read next.
    doubted: Mutex<BTreeSet<String>>,
    /// The accounts whose hold ended because they read deleted
    /// ([`Reader::on_hold`]), with their `deleted_at`.
    released: Mutex<BTreeMap<String, i64>>,
}

impl<'a, O: ObjectStore> Reader<'a, O> {
    pub fn new(store: &'a O, accounts: Option<&'a dyn Accounts>) -> Self {
        Self {
            store,
            accounts,
            looked_up: BTreeSet::new(),
            deleted: BTreeSet::new(),
            doubted: Mutex::default(),
            released: Mutex::default(),
        }
    }

    /// Whether it looks accounts up.
    pub fn checks(&self) -> bool {
        self.accounts.is_some()
    }

    /// The accounts that read deleted first and otherwise later.
    pub fn doubted(&self) -> BTreeSet<String> {
        self.doubted.lock().expect("no panic holds it").clone()
    }

    /// The accounts whose hold ended because they read deleted, with their
    /// `deleted_at`: the first read had no reason to look them up. Doubted
    /// ones too.
    pub fn released(&self) -> BTreeMap<String, i64> {
        self.released.lock().expect("no panic holds it").clone()
    }

    fn doubt(&self, sub: &str) {
        let mut doubted = self.doubted.lock().expect("no panic holds it");
        doubted.insert(sub.to_string());
    }

    /// The run's first read, and what the table says of each account with
    /// anything stored ([`holders`]), by id.
    pub async fn first(&mut self) -> anyhow::Result<(Snapshot, Vec<(String, Account)>)> {
        let mut snapshot = snapshot::read(self.store).await?;
        let mut found = Vec::new();
        if let Some(accounts) = self.accounts {
            snapshot.once_published = once_published(self.store).await?;
            for sub in holders(&snapshot) {
                let account = accounts.account(&sub).await?;
                if let Account::Deleted(_) = account {
                    self.deleted.insert(sub.clone());
                }
                self.looked_up.insert(sub.clone());
                found.push((sub, account));
            }
            let unknown = |(_, account): &(String, Account)| *account == Account::NoRecord;
            anyhow::ensure!(
                found.is_empty() || !found.iter().all(unknown),
                "none of the {} accounts with stored files has a row in the account table: \
                 is [deletion] accounts_table the right one?",
                found.len()
            );
        }
        snapshot.moderation.deleted = self.deleted.iter().cloned().collect();
        Ok((snapshot, found))
    }

    /// Read everything again, and look up again each account every read so
    /// far found deleted.
    pub async fn again(&self) -> anyhow::Result<Snapshot> {
        let mut snapshot = snapshot::read(self.store).await?;
        if let Some(accounts) = self.accounts {
            for sub in self.deleted.difference(&self.doubted()) {
                if let Account::Deleted(_) = accounts.account(sub).await? {
                    snapshot.moderation.deleted.insert(sub.clone());
                } else {
                    self.doubt(sub);
                }
            }
            let owners = document_owners(self.store, &snapshot, &snapshot.requests).await?;
            snapshot.document_owners = owners;
        }
        Ok(snapshot)
    }

    /// Whether envelope `hash`, due on `read` and `requests`, waits for a
    /// hold on the catalog of a live account that its index record or its
    /// document names, whoever its request names. An operator asking for
    /// everything that account published lifts the hold. Never with the
    /// check off.
    pub(super) async fn on_hold(
        &self,
        read: &Snapshot,
        requests: &Requests,
        hash: &str,
    ) -> anyhow::Result<bool> {
        let moderation = &read.moderation;
        if !self.checks() || moderation.hidden.is_empty() {
            return Ok(false);
        }
        let holds = |owner: &str| {
            moderation.hidden.contains(owner)
                && !moderation.deleted.contains(owner)
                && !everything_requested(requests, moderation, owner)
        };
        if index_owner(&read.catalogs, hash).is_some_and(holds) {
            return Ok(true);
        }
        let document = match read.document_owners.get(hash) {
            Some(owner) => owner.clone(),
            None => document_stored_by(self.store, hash).await?,
        };
        match document {
            Some(StoredBy::Account(owner)) if holds(&owner) => {
                Ok(self.looked_up.contains(&owner) || !self.twice_deleted(&owner).await?)
            }
            _ => Ok(false),
        }
    }

    /// Whether `sub`, which the first read had no reason to look up, reads
    /// deleted twice: one wrong answer is not enough. One that then reads
    /// otherwise, for this envelope or a later one, is doubted, and not deleted for the rest of the run.
    async fn twice_deleted(&self, sub: &str) -> anyhow::Result<bool> {
        let Some(accounts) = self.accounts else {
            return Ok(false);
        };
        if self.doubted().contains(sub) {
            return Ok(false);
        }
        if !matches!(accounts.account(sub).await?, Account::Deleted(_)) {
            if self.released().contains_key(sub) {
                self.doubt(sub);
            }
            return Ok(false);
        }
        let Account::Deleted(at) = accounts.account(sub).await? else {
            self.doubt(sub);
            return Ok(false);
        };
        let mut released = self.released.lock().expect("no panic holds it");
        released.insert(sub.to_string(), at);
        Ok(true)
    }
}

/// Whose catalog was ever published, canonical, by every version still
/// stored of a pointer or a transition: a delete marker hides an object from
/// the snapshot, not its versions from the bucket.
async fn once_published<O: ObjectStore>(store: &O) -> anyhow::Result<BTreeSet<String>> {
    let mut subjects = BTreeSet::new();
    for prefix in [POINTERS, TRANSITIONS] {
        let listed = store
            .list_versions(prefix)
            .await
            .with_context(|| format!("listing the versions under {prefix}"))?;
        for v in &listed {
            let name = v.key.strip_prefix(prefix).unwrap_or(&v.key);
            let name = name.split('/').next().unwrap_or(name);
            // A folder placeholder names nobody.
            let sub = canonical_subject(name);
            if is_canonical_subject(sub) {
                subjects.insert(sub.to_string());
            }
        }
    }
    Ok(subjects)
}

/// [`Snapshot::document_owners`], for `requests`. Only reads.
pub(super) async fn document_owners<O: ObjectStore>(
    store: &O,
    snapshot: &Snapshot,
    requests: &Requests,
) -> anyhow::Result<BTreeMap<String, Option<StoredBy>>> {
    let mut owners = BTreeMap::new();
    for (hash, r) in &requests.envelopes {
        let asked = r.state == State::Deleted || erased(snapshot, r);
        if asked && snapshot.envelope_objects.contains(hash) {
            owners.insert(hash.clone(), document_stored_by(store, hash).await?);
        }
    }
    Ok(owners)
}

/// Whether `r`'s envelope goes with no 7 days: its owner reads deleted.
fn erased(read: &Snapshot, r: &EnvelopeRequest) -> bool {
    let owner = envelope_owner(r, &read.catalogs);
    owner.is_some_and(|o| read.moderation.deleted.contains(o))
}

/// Whose envelope `hash`, which no request tracks, is, canonical: its
/// document's owner's, but when that one reads deleted, its index record's
/// if that one doesn't: its publish stores the document next.
pub(super) async fn observed_owner<O: ObjectStore>(
    store: &O,
    snapshot: &Snapshot,
    hash: &str,
) -> anyhow::Result<Option<String>> {
    let deleted = &snapshot.moderation.deleted;
    let Some(document) = document_owner(store, hash).await? else {
        return Ok(None);
    };
    let index = index_owner(&snapshot.catalogs, hash);
    let publishing = index.filter(|owner| deleted.contains(&document) && !deleted.contains(*owner));
    Ok(Some(publishing.map_or(document, str::to_string)))
}

/// Whom the index record of envelope `hash` names, canonical.
fn index_owner<'a>(catalogs: &'a Catalogs, hash: &str) -> Option<&'a str> {
    let index = catalogs.indexes.get(hash)?;
    Some(canonical_subject(&index.owner))
}

/// Who stored envelope `hash`, which `requests` name, as far as `read` says
/// ([`Snapshot::document_owners`]), and whether that is another than its
/// request's owner: then it is not the request's to delete. Its index record
/// and its document each name an account, and a publish stores the index
/// record first. Either one keeps the envelope when it is neither the
/// request's nor deleted. For a request with no owner, that is the one named
/// beside a deleted account. An owner that is no subject comes first. When
/// neither names anyone, it is the request's owner's.
pub(super) fn stored_by(
    read: &Snapshot,
    requests: &Requests,
    hash: &str,
) -> Option<(StoredBy, bool)> {
    let request = requests.envelopes.get(hash)?;
    let document = match read.document_owners.get(hash)? {
        Some(StoredBy::Account(owner)) => Some(owner.as_str()),
        Some(unreadable) => return Some((unreadable.clone(), true)),
        None => None,
    };
    let index = index_owner(&read.catalogs, hash);
    let named = || index.into_iter().chain(document);
    let deleted = |owner: &&str| read.moderation.deleted.contains(*owner);
    let requested = request.owner.as_deref().map(canonical_subject);
    let requested = requested.or_else(|| named().find(deleted));
    let another = requested.and_then(|r| named().find(|o| *o != r && !deleted(o)));
    let owner = another.or(document).or(index).or(requested)?;
    Some((StoredBy::Account(owner.to_string()), another.is_some()))
}

/// Who else than its request's owner stored envelope `hash` ([`stored_by`]).
pub(super) fn stored_by_another(
    read: &Snapshot,
    requests: &Requests,
    hash: &str,
) -> Option<StoredBy> {
    let (owner, another) = stored_by(read, requests, hash)?;
    another.then_some(owner)
}

/// Take back, from `requests`, the pending envelope requests the account
/// check has due at once ([`erased`]) for what another account stored since:
/// observed anew, as that account's, each has its 7 days. Their envelopes.
pub fn hand_over(snapshot: &Snapshot, requests: &mut Requests) -> Vec<String> {
    let pending = |r: &EnvelopeRequest| r.state == State::Pending && erased(snapshot, r);
    let marked = requests.envelopes.values().filter(|r| pending(r));
    let theirs: Vec<String> = marked
        .map(|r| r.hash.clone())
        .filter(|hash| {
            let another = stored_by_another(snapshot, requests, hash);
            matches!(another, Some(StoredBy::Account(_)))
        })
        .collect();
    requests.envelopes.retain(|hash, _| !theirs.contains(hash));
    theirs
}

/// Whom catalog document `hash` names in its owner metadata, if anyone.
async fn document_stored_by<O: ObjectStore>(
    store: &O,
    hash: &str,
) -> anyhow::Result<Option<StoredBy>> {
    let key = format!("{DOCUMENTS}{hash}");
    let owner = store.head_owner(&key).await;
    let owner = owner
        .with_context(|| format!("{key} unreadable"))?
        .flatten();
    Ok(owner.map(|owner| {
        if valid_subject(&owner) {
            StoredBy::Account(canonical_subject(&owner).to_string())
        } else {
            StoredBy::Unreadable(owner)
        }
    }))
}

/// The owner, canonical, that catalog document `hash` names in its metadata.
/// `Err` for one that is no subject.
pub(super) async fn document_owner<O: ObjectStore>(
    store: &O,
    hash: &str,
) -> anyhow::Result<Option<String>> {
    match document_stored_by(store, hash).await? {
        None => Ok(None),
        Some(StoredBy::Account(owner)) => Ok(Some(owner)),
        Some(StoredBy::Unreadable(owner)) => Err(unreadable_owner(hash, &owner)),
    }
}

/// Catalog document `hash` names `owner`, which is no subject.
pub(super) fn unreadable_owner(hash: &str, owner: &str) -> anyhow::Error {
    anyhow::anyhow!("{DOCUMENTS}{hash} unreadable: its owner {owner:?} is not a subject")
}

/// Every account the bucket holds anything of, canonical: the subjects of
/// its pointers and transitions (old versions too), index records and owner
/// records, and those deletion requests name.
fn holders(snapshot: &Snapshot) -> BTreeSet<String> {
    let requests = &snapshot.requests;
    let published = snapshot.once_published.iter();
    published
        .chain(snapshot.catalogs.indexes.values().map(|i| &i.owner))
        .chain(snapshot.owners.values())
        .chain(requests.recordings.keys().map(|(sub, _)| sub))
        .chain(requests.operator.keys().map(|(sub, _)| sub))
        .chain(requests.subjects.keys())
        .chain(requests.envelopes.values().filter_map(|r| r.owner.as_ref()))
        .map(|sub| canonical_subject(sub).to_string())
        .collect()
}

/// Ask, in `requests`, for everything the deleted account `sub` still has
/// in `snapshot` to go: a scope-`subject` request for each recording its
/// owner record gives `sub`, and each its catalog lists that has no owner
/// record (kept for that, and so reported); and a `subjects/` request while
/// it has any version of a pointer or a transition. They are marked
/// `account_deleted`: only an account that reads deleted has them due. A
/// tombstone is asked for again: what is stored now came after it. Its
/// envelopes need no new request: the sweep observes them once their
/// pointer is going; one that came back after its deletion has its
/// tombstone set pending again, unless another account stored it. How many
/// recordings.
pub fn request(snapshot: &Snapshot, requests: &mut Requests, sub: &str, now: i64) -> usize {
    let catalogs = &snapshot.catalogs;
    let mut hashes: BTreeSet<&String> = snapshot
        .owners
        .iter()
        .filter(|(_, owner)| *owner == sub)
        .map(|(hash, _)| hash)
        .collect();
    for p in catalogs.pointers.iter().filter(|p| p.subject == sub) {
        let listed = catalogs.live_hashes(p).into_iter().flatten();
        hashes.extend(listed.filter(|hash| !snapshot.owners.contains_key(*hash)));
    }
    let published = snapshot.once_published.contains(sub);

    for hash in &hashes {
        let key = (sub.to_string(), hash.to_string());
        let stands = requests.operator.get(&key).is_some_and(|r| {
            r.state == State::Pending
                && (r.scope == Scope::Subject
                    || deletes(r.scope, hash, &snapshot.moderation.blocked))
        });
        if !stands {
            let r = OperatorRequest {
                hash: hash.to_string(),
                subject: sub.to_string(),
                requested_at: now,
                reason: REASON.to_string(),
                scope: Scope::Subject,
                state: State::Pending,
                deleted_at: None,
                account_deleted: true,
            };
            requests.operator.insert(key, r);
        }
    }
    let pending = |r: &SubjectRequest| r.state == State::Pending;
    if published && !requests.subjects.get(sub).is_some_and(pending) {
        let r = SubjectRequest {
            subject: sub.to_string(),
            requested_at: now,
            reason: REASON.to_string(),
            state: State::Pending,
            deleted_at: None,
            account_deleted: true,
        };
        requests.subjects.insert(sub.to_string(), r);
    }
    let ours = StoredBy::Account(sub.to_string());
    let deleted = requests.envelopes.values();
    let deleted = deleted.filter(|r| r.state == State::Deleted);
    let back: Vec<String> = deleted
        .filter(|r| stored_by(snapshot, requests, &r.hash).is_some_and(|(by, _)| by == ours))
        .map(|r| r.hash.clone())
        .collect();
    for hash in back {
        if let Some(r) = requests.envelopes.get_mut(&hash) {
            (r.state, r.deleted_at) = (State::Pending, None);
            (r.owner, r.account_deleted) = (Some(sub.to_string()), true);
        }
    }
    hashes.len()
}

/// Whether anything [`request`] asked for in an earlier run for `sub` is
/// still pending: the account read deleted then.
pub fn asked(requests: &Requests, sub: &str) -> bool {
    let subject = requests.subjects.get(sub);
    let operator = requests.operator.iter().filter(|((of, _), _)| of == sub);
    let envelopes = requests.envelopes.values();
    let envelopes = envelopes.filter(|r| r.owner.as_deref() == Some(sub));
    subject
        .map(|r| (r.account_deleted, r.state))
        .into_iter()
        .chain(operator.map(|(_, r)| (r.account_deleted, r.state)))
        .chain(envelopes.map(|r| (r.account_deleted, r.state)))
        .any(|marked| marked == (true, State::Pending))
}

/// Take back, from `requests`, what [`request`] asked for in an earlier run
/// for `sub`, which reads live now (or for which an operator now asks,
/// `operator::request_all`): its pending requests marked `account_deleted`.
/// An operator's stay. An envelope without one is observed anew, its grace
/// starting now. The keys of their records.
///
/// Identity never undoes a deletion, so this is the trace of a run that read
/// the wrong table.
pub fn withdraw(requests: &mut Requests, sub: &str) -> Vec<String> {
    let mut keys = Vec::new();
    requests.operator.retain(|(owner, hash), r| {
        let ours = owner == sub && r.account_deleted && r.state == State::Pending;
        if ours {
            keys.push(operator_key(owner, hash));
        }
        !ours
    });
    let subject = requests.subjects.get(sub);
    if subject.is_some_and(|r| r.account_deleted && r.state == State::Pending) {
        requests.subjects.remove(sub);
        keys.push(subject_key(sub));
    }
    requests.envelopes.retain(|hash, r| {
        let ours =
            r.owner.as_deref() == Some(sub) && r.account_deleted && r.state == State::Pending;
        if ours {
            keys.push(envelope_key(hash));
        }
        !ours
    });
    keys
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::collections::HashMap;

    /// An account table in memory. An account not in it has no record.
    #[derive(Default)]
    pub struct FakeAccounts {
        rows: Mutex<HashMap<String, Account>>,
        /// Once this many lookups were answered, every other one fails.
        fail_after: Option<usize>,
        /// What an account's first lookups say, before its row does.
        first: Mutex<HashMap<String, Vec<Account>>>,
        asked: Mutex<Vec<String>>,
    }

    impl FakeAccounts {
        pub fn new(rows: &[(&str, Account)]) -> Self {
            let rows = rows.iter().map(|(sub, a)| (sub.to_string(), *a)).collect();
            Self {
                rows: Mutex::new(rows),
                ..Self::default()
            }
        }

        pub fn failing_after(mut self, answered: usize) -> Self {
            self.fail_after = Some(answered);
            self
        }

        /// `sub`'s first lookups say `answers`, in order; later ones, its row.
        pub fn first(self, sub: &str, answers: &[Account]) -> Self {
            let answers = answers.iter().rev().copied().collect();
            self.first.lock().unwrap().insert(sub.to_string(), answers);
            self
        }

        /// Every account looked up, in order.
        pub fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Accounts for FakeAccounts {
        fn account<'a>(&'a self, sub: &'a str) -> BoxFuture<'a, anyhow::Result<Account>> {
            Box::pin(async move {
                let mut asked = self.asked.lock().unwrap();
                anyhow::ensure!(
                    self.fail_after.is_none_or(|n| asked.len() < n),
                    "the account table is down"
                );
                asked.push(sub.to_string());
                let mut first = self.first.lock().unwrap();
                if let Some(answer) = first.get_mut(sub).and_then(Vec::pop) {
                    return Ok(answer);
                }
                let rows = self.rows.lock().unwrap();
                Ok(rows.get(sub).copied().unwrap_or(Account::NoRecord))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::asked as asked_for;
    use super::*;
    use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region, retry::RetryConfig};
    use axum::http::{HeaderMap, StatusCode};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const U: &str = "550e8400-e29b-41d4-a716-446655440000";

    /// The answer for `U` from a table that sends `status` and `body`, and
    /// the one request it got: its operation and its body.
    async fn asked(status: u16, body: Value) -> (anyhow::Result<Account>, (String, Value)) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let app = axum::Router::new().fallback(move |headers: HeaderMap, sent: String| {
            let target = headers["x-amz-target"].to_str().unwrap().to_string();
            let sent = serde_json::from_str(&sent).unwrap();
            record.lock().unwrap().push((target, sent));
            let status = StatusCode::from_u16(status).unwrap();
            let kind = [("content-type", "application/x-amz-json-1.0")];
            let answer = (status, kind, body.to_string());
            async move { answer }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("k", "s", None, None, "test"))
            .retry_config(RetryConfig::disabled())
            .endpoint_url(url)
            .build();
        let table = AccountTable::new(Client::from_conf(config), "test-accounts");
        let answer = table.account(U).await;
        let mut seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        (answer, seen.remove(0))
    }

    /// Whose an envelope is, and whether another's than its request's, by
    /// the request's owner, the document's and the index record's.
    #[test]
    fn whose_an_envelope_is() {
        const GONE: &str = U;
        const GONE_TOO: &str = "650e8400-e29b-41d4-a716-446655440000";
        const LIVE: &str = "750e8400-e29b-41d4-a716-446655440000";
        for (request, document, index, whose) in [
            (Some(GONE), Some(GONE), Some(LIVE), Some((LIVE, true))),
            (Some(GONE), Some(LIVE), Some(GONE), Some((LIVE, true))),
            (Some(LIVE), Some(GONE), Some(LIVE), Some((GONE, false))),
            (None, Some(GONE), Some(LIVE), Some((LIVE, true))),
            (None, Some(LIVE), Some(GONE), Some((LIVE, true))),
            (Some(GONE), None, Some(GONE_TOO), Some((GONE_TOO, false))),
            (Some(GONE), None, Some(LIVE), Some((LIVE, true))),
            (Some(GONE), None, None, Some((GONE, false))),
            (None, None, None, None),
        ] {
            let hash = "ab".repeat(32);
            let mut read = Snapshot::default();
            read.moderation.deleted = [GONE, GONE_TOO].map(str::to_string).into();
            let owner = document.map(|d| StoredBy::Account(d.to_string()));
            read.document_owners.insert(hash.clone(), owner);
            if let Some(owner) = index {
                let record = crate::catalog_scan::ScannedIndex {
                    owner: owner.to_string(),
                    hashes: BTreeSet::new(),
                };
                read.catalogs.indexes.insert(hash.clone(), record);
            }
            let mut requests = Requests::default();
            let r = json!({"hash": hash, "owner": request, "supersededAt": 1,
                           "source": "observed", "state": "deleted", "deletedAt": 1});
            requests
                .envelopes
                .insert(hash.clone(), serde_json::from_value(r).unwrap());
            let whose = whose.map(|(who, other)| (StoredBy::Account(who.to_string()), other));
            let case = format!("{request:?} {document:?} {index:?}");
            assert_eq!(stored_by(&read, &requests, &hash), whose, "{case}");
        }
    }

    /// Only the account's own marked, pending requests count, and are taken
    /// back: another account's, an operator's and every tombstone stay.
    #[test]
    fn only_its_own_pending_marked_requests_count() {
        let other = "650e8400-e29b-41d4-a716-446655440000";
        let of = |sub: &str, state: &str, marked: bool| {
            let mut requests = Requests::default();
            let hash = "ab".repeat(32);
            let mut body = json!({"hash": hash, "subject": sub, "owner": sub, "requestedAt": 1,
                "supersededAt": 1, "reason": "r", "scope": "subject", "source": "observed",
                "state": state, "accountDeleted": marked});
            let object = body.as_object_mut().unwrap();
            let only = |names: &[&str]| {
                let mut kept = object.clone();
                kept.retain(|k, _| {
                    names.contains(&k.as_str()) || k == "state" || k == "accountDeleted"
                });
                Value::Object(kept)
            };
            let operator = only(&["hash", "subject", "requestedAt", "reason", "scope"]);
            let subject = only(&["subject", "requestedAt", "reason"]);
            let envelope = only(&["hash", "owner", "supersededAt", "source"]);
            let key = (sub.to_string(), hash.clone());
            requests
                .operator
                .insert(key, serde_json::from_value(operator).unwrap());
            requests
                .subjects
                .insert(sub.to_string(), serde_json::from_value(subject).unwrap());
            requests
                .envelopes
                .insert(hash, serde_json::from_value(envelope).unwrap());
            requests
        };
        for (sub, state, marked) in [
            (U, "pending", true),
            (U, "pending", false),
            (U, "deleted", true),
            (other, "pending", true),
        ] {
            let mut requests = of(sub, state, marked);
            let before = requests.clone();
            let ours = (sub, state, marked) == (U, "pending", true);
            assert_eq!(asked_for(&requests, U), ours, "{sub} {state} {marked}");
            assert_eq!(withdraw(&mut requests, U).len(), if ours { 3 } else { 0 });
            assert_eq!(requests == before, !ours);
        }
    }

    /// The role is granted exactly this read: `GetItem`, these
    /// two attributes.
    #[tokio::test]
    async fn only_the_id_and_the_deletion_time_are_read() {
        let row = json!({"Item": {"user_id": {"S": U}, "deleted_at": {"N": "1791200000"}}});
        let (answer, (operation, sent)) = asked(200, row).await;
        assert_eq!(answer.unwrap(), Account::Deleted(1_791_200_000));
        assert_eq!(operation, "DynamoDB_20120810.GetItem");
        assert_eq!(
            sent,
            json!({
                "TableName": "test-accounts",
                "Key": {"user_id": {"S": U}},
                "ProjectionExpression": "user_id, deleted_at",
                "ConsistentRead": true,
            })
        );
    }

    #[tokio::test]
    async fn a_row_without_the_time_is_live_and_no_row_is_no_record() {
        let live = json!({"Item": {"user_id": {"S": U}}});
        assert_eq!(asked(200, live).await.0.unwrap(), Account::Live);
        assert_eq!(asked(200, json!({})).await.0.unwrap(), Account::NoRecord);
    }

    /// A failed lookup names the call and AWS's error code, so a broken
    /// grant is plain in the report, and nothing else of the response.
    #[tokio::test]
    async fn a_failure_names_the_call_and_the_code_alone() {
        let denied = json!({
            "__type": "com.amazonaws.dynamodb.v20120810#AccessDeniedException",
            "Message": "secret-in-response",
        });
        let error = asked(400, denied).await.0.unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!("account {U}: dynamodb GetItem on test-accounts failed: AccessDeniedException")
        );
        // Not a DynamoDB answer at all.
        let error = asked(500, json!("secret-in-response")).await.0.unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains("dynamodb GetItem on test-accounts failed"),
            "{error}"
        );
        assert!(!error.contains("secret-in-response"), "{error}");
    }

    /// Only a clear answer is one.
    #[tokio::test]
    async fn anything_else_is_an_error() {
        for (status, body) in [
            (
                400,
                json!({"__type": "com.amazonaws.dynamodb.v20120810#AccessDeniedException"}),
            ),
            (500, json!({})),
            (200, json!({"Item": {"deleted_at": {"N": "1791200000"}}})),
            (
                200,
                json!({"Item": {"user_id": {"S": "another"}, "deleted_at": {"N": "1791200000"}}}),
            ),
            (
                200,
                json!({"Item": {"user_id": {"S": U}, "deleted_at": {"S": "1791200000"}}}),
            ),
            (
                200,
                json!({"Item": {"user_id": {"S": U}, "deleted_at": {"N": "0"}}}),
            ),
            (
                200,
                json!({"Item": {"user_id": {"S": U}, "deleted_at": {"NULL": true}}}),
            ),
        ] {
            let (answer, _) = asked(status, body.clone()).await;
            let error = answer.expect_err(&format!("{status} {body}"));
            assert!(format!("{error:#}").contains(U), "{error:#}");
        }
    }

    /// A table that never answers is an error after 30 s, not a run that
    /// hangs with the lease held.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_without_an_answer_fails_after_30_s() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("k", "s", None, None, "test"))
            .timeout_config(aws_sdk_dynamodb::config::timeout::TimeoutConfig::disabled())
            .endpoint_url(format!("http://{}", listener.local_addr().unwrap()))
            .build();
        let table = AccountTable::new(Client::from_conf(config), "test-accounts");
        let start = tokio::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(300), table.account(U)).await;
        let error = answer.expect("no limit").unwrap_err();
        assert_eq!(start.elapsed().as_secs(), 30);
        assert_eq!(
            format!("{error:#}"),
            format!("account {U}: dynamodb GetItem on test-accounts failed: no answer in 30 s")
        );
    }
}
