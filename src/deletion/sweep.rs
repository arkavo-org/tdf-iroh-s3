//! `sweep-deletions` (spec 3.4): delete what owners and operators asked
//! to delete, every version, once it is due.
//!
//! A run reads everything strictly ([`snapshot::read`]), folds the
//! committed transitions ([`fold::fold`]), observes untracked envelopes
//! and decides what is due ([`due`]), all before it writes anything: any
//! unreadable record aborts the run with nothing written. A dry run stops
//! there and reports what it would delete, having listed each due
//! recording's pushed objects for its push check, and each unowned
//! recording's objects for its close (below): reads.
//!
//! With `delete`, it then writes, in this order:
//! 1. the requests the fold changed, then deletes the requests it
//!    cancelled, the transitions it folded (oldest first) and the lost
//!    ones. A failure here aborts the run; the transitions stay, so the
//!    next run folds them again;
//! 2. the observed envelopes' requests;
//! 3. each due item: subjects (their pointers, then their transitions),
//!    then recordings, then envelopes, so a subject's pointer goes before
//!    its envelope.
//!    Immediately before each, the run lists the item's versions, then
//!    reads everything again and decides again ([`take`]): an item no
//!    longer due is kept, and so is an envelope a stored pointer still
//!    names (its subject's pointer delete failed); one whose requester's
//!    catalog moved since the first read is deferred to the next run,
//!    which folds the new transitions first. A recording pushed again
//!    after the drops that have it due (its pushed objects listed again
//!    after the read) isn't deleted: every pending `recordings/` request
//!    of the hash older than the push restarts its grace from the push
//!    ([`pushed_again`]). Only a listing cancels a drop. Otherwise it
//!    deletes exactly the versions it listed, never one written since. A
//!    failure leaves the item pending, and the run goes on;
//! 4. each recording kept only for want of an owner record with nothing
//!    left but outboard versions older than `GRACE` ([`close`]): an
//!    earlier run deleted it but failed to write its tombstone, or a push
//!    failed after its outboard. After the same fresh re-check and a
//!    second listing, it deletes those outboard versions and the
//!    requests' records, writing no tombstone (`closed <id>`). A write
//!    meanwhile keeps them, and a push whose owner record names the
//!    requester restarts the grace next run. A dry run reports these too,
//!    from its listing alone.
//!
//! Then, in both modes, it verifies each tombstone at least
//! [`VERIFY_AFTER`] old ([`verify_tombstones`], spec 3.4 step 7): it
//! forgets one whose objects stay gone, or came back fresh or listed, and
//! deletes again exactly the versions it listed, before its fresh read,
//! that an in-flight write brought back.
//!
//! With an account table ([`accounts`]), the first read also asks identity
//! about each account with stored files. A deleted one's go in the same
//! run, with no grace: its pointers, transitions, recordings and envelopes,
//! but never a blocked one while its block stands. The account is looked
//! up again before each delete; a failed lookup aborts the run.
//!
//! A run that aborts part way ([`Aborted`]) still reports what it did
//! until then.
//!
//! Never delete what the owner didn't ask to delete; never leave a deleted
//! object to come back; never act on unreadable state; a dry run writes
//! nothing.

use anyhow::Context;
use bytes::Bytes;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::accounts::{self, Account, Accounts, Reader};
use super::due::{self, Decision, Item, View};
use super::fold::{self, Fold};
use super::snapshot::{ModerationView, Requests, Snapshot, StoredBy};
use super::{
    DOCUMENTS, ENVELOPE_OBJECTS, EnvelopeRequest, GRACE, RecordingRequest, State, TRANSITIONS,
    VERIFY_AFTER, envelope_key, operator_key, recording_key, subject_key,
};
use crate::catalog_scan::{Catalogs, INDEXES, POINTERS};
use crate::moderation::{canonical_subject, valid_subject};
use crate::object_store::{ObjectStore, VersionInfo};

/// A recording's objects, deleted in this order: the blob first, so
/// nothing is served once anything is gone, and its owner record last
/// (ownership ends, spec decision 10).
const RECORDING_OBJECTS: [&str; 4] = [
    "blobs/",
    "outboards/",
    "manifests/",
    "moderation/publishers/",
];

/// The objects of a recording a new push writes, and of an envelope a new
/// publish writes: what makes a tombstone fresh (spec 3.4 step 7, rule 1),
/// and what shows a recording pushed again since its drop
/// ([`newest_push`]). Never an outboard: the node writes one itself when
/// it serves a blob or envelope that lacks it.
const PUSHED_OBJECTS: [&str; 3] = ["blobs/", "manifests/", "moderation/publishers/"];
const PUBLISHED_OBJECTS: [&str; 2] = [DOCUMENTS, INDEXES];

/// Why an item due at the first read is kept when the fresh decision
/// names no reason for it.
const NO_LONGER_DUE: &str = "no longer due";

/// Why a due envelope is kept at its re-check: a stored pointer names it.
const POINTER_NAMES_IT: &str = "a pointer still names it";

/// Why an item is deferred: its requester's catalog moved.
const CATALOG_CHANGED: &str = "catalog changed";

/// Why a tombstone is forgotten with its objects kept (spec 3.4 step 7):
/// one was written more than [`VERIFY_AFTER`] after the delete; the
/// recording is listed; the envelope is current; another account stored the
/// envelope again.
const FRESH: &str = "fresh";
const LISTED_AGAIN: &str = "listed again";
const CURRENT_AGAIN: &str = "current again";
const ANOTHERS: &str = "stored by another account";

/// What a failed final read (spec 3.4 step 8) reports as failed.
const FINAL_READ: &str = "final read";

/// Why a transition no pointer reaches is deleted unfolded.
const LOST: &str = "lost its publish";

/// Why an envelope this run observed is kept ([`due::observe`]): no
/// request tracked it. With `--delete` the run records it, superseded now;
/// a dry run doesn't, so each one observes it again.
const OBSERVED: &str = "observed";

/// Why a subject's tombstone is kept: an envelope request of that owner is
/// pending, and the tombstone releases it while the owner's catalog block
/// and suspension stand (`due::everything_requested`).
const ENVELOPES_PENDING: &str = "envelopes pending";

/// Why an account's files are kept, whatever else holds: identity's table
/// has no row for it, so nothing says it was deleted.
const NO_ACCOUNT_RECORD: &str = "no account record";

/// What a run did, or in a dry run would do. [`fmt::Display`] prints
/// [`lines`](Self::lines), then `N deleted, N closed, N kept, N deferred,
/// N failed` (`N would delete, N would close` in a dry run).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// In order, for each account with stored files: `account <sub>:
    /// deleted (deletedAt <unix>), <n> recordings` when identity deleted it
    /// (not counted; its items follow as any others'), or `kept account
    /// <sub>: no account record`; then `deleted transition <sub>/<name>: lost its publish`
    /// (`would delete …` in a dry run) for each transition that lost its
    /// publish, not counted; then one line per due item, in the order the
    /// run takes them (`deleted <id>`, `would delete <id>`, `kept <id>:
    /// <why>`, `pushed again <id>` (in a dry run too), `deferred <id>:
    /// catalog changed`, `failed <id>: <error>`); then `closed <id>`
    /// (`would close <id>`), counted apart, or `failed <id>: <error>` for
    /// each recording whose requests [`close`] closed, by id: a request it
    /// closed, even one before a failure, isn't reported kept;
    /// then one line per tombstoned item verified, in the same order (`verified
    /// <id>`, `fresh <id>`, `listed again <id>`, `current again <id>`,
    /// `stored by another account <id>`, `recreated <id>`, `kept <id>: <why>`, `failed <id>: <error>`; in a
    /// dry run `would verify <id>`, `would forget <id>: <why>`, `would
    /// delete again <id>`); then `kept <id>: <why>` for each pending
    /// request not due (`observed` for an envelope this run observed,
    /// whose grace a dry run doesn't start), and for each transition the
    /// fold keeps that
    /// survives the run: not one the run deleted with its subject (in a
    /// dry run: would delete), whichever step of the subject's delete
    /// failed; then
    /// each deleted recording a catalog lists and each deleted envelope a
    /// pointer names (spec 3.4 step 8), or `failed final read: <error>`.
    /// `<id>` is [`Item::id`]: `<kind> <name>`.
    pub lines: Vec<String>,
    /// Items deleted, and tombstoned items deleted again (in a dry run:
    /// that would be).
    pub deleted: usize,
    /// Recordings whose stale requests were closed (in a dry run: would
    /// be). Apart from `deleted`: a close deletes no recording, which an
    /// earlier run deleted or no upload finished.
    pub closed: usize,
    /// Items, tombstoned items, requests and transitions kept, a recording
    /// pushed again among them.
    pub kept: usize,
    pub deferred: usize,
    /// Items that failed, and a failed final read. Any makes
    /// `sweep-deletions` exit nonzero.
    pub failures: usize,
    /// Accounts once read as deleted, in this run or an earlier one, that
    /// now read otherwise: the sign of a wrong table. Any makes
    /// `sweep-deletions` exit nonzero.
    pub doubtful: usize,
    pub dry_run: bool,
}

impl Report {
    fn deleted(&mut self, id: &str) {
        let verb = if self.dry_run {
            "would delete"
        } else {
            "deleted"
        };
        self.lines.push(format!("{verb} {id}"));
        self.deleted += 1;
    }

    fn kept(&mut self, id: &str, why: &str) {
        self.lines.push(format!("kept {id}: {why}"));
        self.kept += 1;
    }

    /// An account identity deleted, which this run erases: a line before
    /// its items', not counted. After them for one that had only a document
    /// left, whose hold ended.
    fn account_deleted(&mut self, sub: &str, at: i64, recordings: usize) {
        self.lines.push(format!(
            "account {sub}: deleted (deletedAt {at}), {recordings} recordings"
        ));
    }

    /// An account that reads live again, whose [`accounts::request`]s are
    /// taken back: not counted.
    fn withdrawn(&mut self, sub: &str, requests: usize) {
        self.lines.push(format!(
            "account {sub}: live, {requests} deletion requests withdrawn"
        ));
        self.doubtful += 1;
    }

    /// An account that read deleted first in this run and otherwise later (a
    /// line after the items'), or in an earlier run and has no row now.
    fn doubted(&mut self, sub: &str) {
        self.lines
            .push(format!("account {sub}: read as deleted, then not"));
        self.doubtful += 1;
    }

    /// A due recording pushed again since the drops that had it due
    /// ([`pushed_again`]): kept, and the grace of those drops restarted
    /// from the push (in a dry run: would be). The same line in both
    /// modes.
    fn pushed_again(&mut self, id: &str) {
        self.lines.push(format!("pushed again {id}"));
        self.kept += 1;
    }

    fn deferred(&mut self, id: &str) {
        self.lines.push(format!("deferred {id}: {CATALOG_CHANGED}"));
        self.deferred += 1;
    }

    fn failed(&mut self, id: &str, error: &anyhow::Error) {
        self.lines.push(format!("failed {id}: {error:#}"));
        self.failures += 1;
    }

    /// A transition that lost its publish, deleted unfolded: a line, not
    /// counted (it is no item).
    fn lost(&mut self, key: &str) {
        let verb = if self.dry_run {
            "would delete"
        } else {
            "deleted"
        };
        let name = key.strip_prefix(TRANSITIONS).unwrap_or(key);
        self.lines.push(format!("{verb} transition {name}: {LOST}"));
    }

    /// A recording's stale requests closed ([`close`]): counted apart from
    /// `deleted` (nothing of the recording was left to delete).
    fn closed(&mut self, id: &str) {
        self.lines.push(if self.dry_run {
            format!("would close {id}")
        } else {
            format!("closed {id}")
        });
        self.closed += 1;
    }

    /// A tombstone whose objects stayed gone, removed.
    fn verified(&mut self, id: &str) {
        self.lines.push(if self.dry_run {
            format!("would verify {id}")
        } else {
            format!("verified {id}")
        });
    }

    /// A tombstone removed with its objects kept, for `why`.
    fn forgot(&mut self, id: &str, why: &str) {
        self.lines.push(if self.dry_run {
            format!("would forget {id}: {why}")
        } else {
            format!("{why} {id}")
        });
    }

    /// A tombstoned item's objects, written back in flight, deleted again.
    fn recreated(&mut self, id: &str) {
        self.lines.push(if self.dry_run {
            format!("would delete again {id}")
        } else {
            format!("recreated {id}")
        });
        self.deleted += 1;
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            writeln!(f, "{line}")?;
        }
        let (deleted, closed) = if self.dry_run {
            ("would delete", "would close")
        } else {
            ("deleted", "closed")
        };
        write!(
            f,
            "{} {deleted}, {} {closed}, {} kept, {} deferred, {} failed",
            self.deleted, self.closed, self.kept, self.deferred, self.failures
        )
    }
}

/// A run that stopped part way.
#[derive(Debug)]
pub struct Aborted {
    /// What the run did before it stopped: its [`Report::lines`] so far,
    /// and their counts. Empty when the first read stopped it, before
    /// anything was written.
    pub report: Report,
    /// Why it stopped.
    pub error: anyhow::Error,
}

/// Run the sweep (see the module doc): with `delete`, write and delete;
/// without, report only. `now` is Unix seconds. [`Aborted`] when anything
/// read or listed is unreadable (before anything is written, at an item's
/// re-check, or at the tombstones' verification), or when a fold or
/// observe write fails, with what the run did until then; a failed item is
/// reported instead, in [`Report::failures`], and so is a failed final
/// read.
pub async fn sweep<O: ObjectStore>(
    store: &O,
    accounts: Option<&dyn Accounts>,
    delete: bool,
    now: i64,
) -> Result<Report, Aborted> {
    let mut report = Report {
        dry_run: !delete,
        ..Report::default()
    };
    let mut reader = Reader::new(store, accounts);
    let ran = run(&mut reader, delete, now, &mut report).await;
    let doubted = reader.doubted();
    for (sub, at) in reader.released() {
        if !doubted.contains(&sub) {
            report.account_deleted(&sub, at, 0);
        }
    }
    for sub in doubted {
        report.doubted(&sub);
    }
    match ran {
        Ok(()) => Ok(report),
        Err(error) => Err(Aborted { report, error }),
    }
}

/// [`sweep`], each line into `report` as it happens.
async fn run<O: ObjectStore>(
    reader: &mut Reader<'_, O>,
    delete: bool,
    now: i64,
    report: &mut Report,
) -> anyhow::Result<()> {
    // Read and decide. Nothing is written before all of this has read.
    let store = reader.store;
    let (mut snapshot, accounts) = reader.first().await?;
    let reader = &*reader;
    let mut fold = fold::fold(&snapshot, now);
    if reader.checks() {
        // Of the folded requests, as a `--delete` run's next reads find them.
        let owners = accounts::document_owners(store, &snapshot, &fold.requests).await?;
        snapshot.document_owners = owners;
    }
    let snapshot = snapshot;
    let mut withdrawn = Vec::new();
    for (sub, account) in &accounts {
        match account {
            Account::Live => {
                let keys = accounts::withdraw(&mut fold.requests, sub);
                if !keys.is_empty() {
                    report.withdrawn(sub, keys.len());
                    withdrawn.extend(keys);
                }
            }
            Account::NoRecord => {
                report.kept(&format!("account {sub}"), NO_ACCOUNT_RECORD);
                if accounts::asked(&fold.requests, sub) {
                    report.doubted(sub);
                }
            }
            Account::Deleted(at) => {
                let recordings = accounts::request(&snapshot, &mut fold.requests, sub, now);
                report.account_deleted(sub, *at, recordings);
            }
        }
    }
    for hash in accounts::hand_over(&snapshot, &mut fold.requests) {
        report.forgot(&Item::Envelope(hash.clone()).id(), ANOTHERS);
        withdrawn.push(envelope_key(&hash));
    }
    let view = due::view(&snapshot.catalogs, &fold.requests, &snapshot.moderation);
    let observed = observe(reader, &snapshot, &fold.requests, &view, now).await?;
    let mut requests = fold.requests.clone();
    for r in &observed {
        requests.envelopes.insert(r.hash.clone(), r.clone());
    }
    let decision = due::due(&snapshot, &requests, &view, now);

    let items = in_deletion_order(&decision.due);
    let mut baseline = Pointers::of(&snapshot.catalogs);
    // The keys this run deleted (in a dry run: the transitions it would
    // delete with their subjects): no transition among them is kept.
    let mut gone = BTreeSet::new();
    // The requests this run closed (in a dry run: would close): not kept.
    let mut closed = BTreeSet::new();
    // `requests` without the envelopes and recordings a dry run would delete.
    let mut left = requests.clone();
    if delete {
        write_fold(store, &snapshot.requests, &fold).await?;
        for key in &withdrawn {
            delete_record(store, key).await?;
        }
        for key in &fold.lost {
            delete_record(store, key).await?;
            report.lost(key);
        }
        for r in &observed {
            put_json(store, &envelope_key(&r.hash), r).await?;
        }
        for item in items {
            take(reader, item, &mut baseline, now, report, &mut gone).await?;
        }
        for item in &decision.unowned {
            closed.extend(close(reader, item, &baseline, now, report).await?);
        }
    } else {
        for key in &fold.lost {
            report.lost(key);
        }
        // Step 6 without its re-read: a recording's push check, on a
        // listing of its pushed objects. Reads only: no grace restarts.
        for item in items {
            let id = item.id();
            if let Some(owner) = unreadable(item, &snapshot, &requests) {
                report.failed(&id, &owner);
                continue;
            }
            if let Item::Envelope(hash) = item {
                if reader.on_hold(&snapshot, &requests, hash).await? {
                    report.kept(&id, due::OWNER_HIDDEN);
                    continue;
                }
                left.envelopes.remove(hash);
            }
            let mut pushed = false;
            if let Item::Recording { hash, .. } = item {
                let listed = list_keys(store, pushed_keys(hash))
                    .await
                    .with_context(|| format!("checking {id}"))?;
                let last = newest_push(&listed.versions);
                pushed = pushed_again(item, &snapshot, &requests, &view, last, now).is_some();
            }
            if pushed {
                report.pushed_again(&id);
            } else {
                report.deleted(&id);
                if let Item::Recording { hash, .. } = item {
                    left.recordings.retain(|(_, h), _| h != hash);
                    left.operator.retain(|(_, h), _| h != hash);
                }
                // Every transition of the subject would go with it.
                if let Item::Subject(sub) = item {
                    let of_subject = fold.kept.iter().map(|(key, _)| key).filter(|key| {
                        snapshot
                            .transitions
                            .get(*key)
                            .is_some_and(|t| canonical_subject(&t.subject) == sub)
                    });
                    gone.extend(of_subject.cloned());
                }
            }
        }
        // `close` without its re-read: the recording's listing.
        for item in &decision.unowned {
            let id = item.id();
            let listed = list_keys(store, object_keys(item))
                .await
                .with_context(|| format!("checking {id}"))?;
            if closable(&listed.versions, now.saturating_sub(GRACE)) {
                report.closed(&id);
                closed.extend(request_ids(&requests, item));
            }
        }
    }
    let forgotten = verify_tombstones(
        reader,
        delete,
        (&left, &snapshot.request_written),
        &mut baseline,
        now,
        report,
    )
    .await?;

    let observed: BTreeSet<String> = observed
        .iter()
        .map(|r| Item::Envelope(r.hash.clone()).id())
        .collect();
    for (id, why) in &decision.kept {
        if closed.contains(id) {
            continue;
        }
        // Within grace, as one superseded now is, but its grace starts
        // only once a `--delete` run records it.
        let why = if observed.contains(id) { OBSERVED } else { why };
        report.kept(id, why);
    }
    for (key, why) in &fold.kept {
        if gone.contains(key) {
            continue;
        }
        let name = key.strip_prefix(TRANSITIONS).unwrap_or(key);
        report.kept(&format!("transition {name}"), why);
    }
    // Spec 3.4 step 8, against what the bucket holds now. Every delete
    // is done by then: a failed read is a failure, not an abort.
    if delete {
        match reader.again().await {
            Ok(last) => {
                let view = due::view(&last.catalogs, &last.requests, &last.moderation);
                report
                    .lines
                    .extend(listed_tombstones(&last.requests, &view, &BTreeSet::new()));
            }
            Err(e) => report.failed(FINAL_READ, &e),
        }
    } else {
        report
            .lines
            .extend(listed_tombstones(&left, &view, &forgotten));
    }
    Ok(())
}

/// Spec 3.4 step 4: [`due::observe`], each request's `owner` read from its
/// document's `owner` metadata, canonical, or with the account check on
/// [`accounts::observed_owner`]. One whose owner's account reads deleted is
/// the check's, marked: were the reading wrong, it is withdrawn, and no 7
/// days have run. One of anyone else's that the stored pointer of such an
/// account names is left for the run after that pointer went, for the same
/// reason: no withdrawal would find it. Only reads.
async fn observe<O: ObjectStore>(
    reader: &Reader<'_, O>,
    snapshot: &Snapshot,
    requests: &Requests,
    view: &View,
    now: i64,
) -> anyhow::Result<Vec<EnvelopeRequest>> {
    let deleted = &snapshot.moderation.deleted;
    let pointers = snapshot.catalogs.pointers.iter();
    let named: BTreeSet<&String> = pointers
        .filter(|p| deleted.contains(&p.subject))
        .map(|p| &p.catalog_hash)
        .collect();
    let mut observed = Vec::new();
    for mut r in due::observe(snapshot, requests, view, now) {
        r.owner = if reader.checks() {
            accounts::observed_owner(reader.store, snapshot, &r.hash).await?
        } else {
            accounts::document_owner(reader.store, &r.hash).await?
        };
        let owner = due::envelope_owner(&r, &snapshot.catalogs);
        if let Some(owner) = owner.filter(|o| deleted.contains(*o)) {
            (r.owner, r.account_deleted) = (Some(owner.to_string()), true);
        } else if named.contains(&r.hash) {
            continue;
        }
        observed.push(r);
    }
    Ok(observed)
}

/// Write what the fold decided: each request that differs from what was
/// read, then delete the cancelled requests and the folded transitions in
/// the order folded (oldest first). Every write comes before any
/// transition is deleted, so a failure leaves them all for the next run
/// to fold again. The lost transitions are the caller's, each reported as
/// it goes.
async fn write_fold<O: ObjectStore>(
    store: &O,
    stored: &Requests,
    fold: &Fold,
) -> anyhow::Result<()> {
    let new = &fold.requests;
    for (names @ (sub, hash), r) in &new.recordings {
        if stored.recordings.get(names) != Some(r) {
            put_json(store, &recording_key(sub, hash), r).await?;
        }
    }
    for (hash, r) in &new.envelopes {
        if stored.envelopes.get(hash) != Some(r) {
            put_json(store, &envelope_key(hash), r).await?;
        }
    }
    for (names @ (sub, hash), r) in &new.operator {
        if stored.operator.get(names) != Some(r) {
            put_json(store, &operator_key(sub, hash), r).await?;
        }
    }
    for (sub, r) in &new.subjects {
        if stored.subjects.get(sub) != Some(r) {
            put_json(store, &subject_key(sub), r).await?;
        }
    }
    let cancelled = fold
        .cancelled
        .iter()
        .map(|(sub, hash)| recording_key(sub, hash));
    for key in cancelled.chain(fold.folded.iter().cloned()) {
        delete_record(store, &key).await?;
    }
    Ok(())
}

/// Subjects, then recordings, then envelopes, each by [`Item::id`]: a
/// subject's pointers go before its envelopes.
fn in_deletion_order(due: &[Item]) -> Vec<&Item> {
    let mut items: Vec<&Item> = due.iter().collect();
    items.sort_by_cached_key(|item| deletion_order(item));
    items
}

/// The sort key of [`in_deletion_order`].
fn deletion_order(item: &Item) -> (u8, String) {
    let rank = match item {
        Item::Subject(_) => 0,
        Item::Recording { .. } => 1,
        Item::Envelope(_) => 2,
    };
    (rank, item.id())
}

/// Each pointer as the first read saw it, less those this run deleted
/// since: `key → (canonical subject, seq, catalog hash)`.
struct Pointers(BTreeMap<String, (String, u64, String)>);

impl Pointers {
    fn of(catalogs: &Catalogs) -> Self {
        Pointers(
            catalogs
                .pointers
                .iter()
                .map(|p| {
                    let pointer = (
                        canonical_subject(&p.subject).to_string(),
                        p.seq,
                        p.catalog_hash.clone(),
                    );
                    (p.key.clone(), pointer)
                })
                .collect(),
        )
    }

    /// `subject`'s pointers, `key → (seq, catalog hash)`.
    fn of_subject(&self, subject: &str) -> BTreeMap<&str, (u64, &str)> {
        self.0
            .iter()
            .filter(|(_, (sub, ..))| sub == subject)
            .map(|(key, (_, seq, hash))| (key.as_str(), (*seq, hash.as_str())))
            .collect()
    }

    /// Whether any pointer of `subject` (canonical) in `now` differs from
    /// this one in seq or catalog hash, or is new, or is gone.
    fn moved(&self, subject: &str, now: &Pointers) -> bool {
        self.of_subject(subject) != now.of_subject(subject)
    }

    /// This run deleted `key`: no change of its subject's catalog.
    fn forget(&mut self, key: &str) {
        self.0.remove(key);
    }
}

/// Take one due item (spec 3.4 step 6): list its versions, re-check it on
/// a fresh read, check a recording wasn't pushed again since its drops
/// ([`pushed_again`]: restart their grace), then delete exactly the listed
/// versions, or report why not. Each key it deleted goes into `gone`, up
/// to a failure part way (reported); `Err` only when the fresh read or a
/// listing fails.
///
/// The versions are listed before the fresh read, so everything the delete
/// removes existed when that read judged the item; a version written after
/// the listing survives on every path. That alone would let a push landing
/// during the fresh read go unjudged: it survives the delete but predates
/// the tombstone, and verification would delete it again as an in-flight
/// write. So a recording's pushed objects are listed again after the read,
/// for the push check only (the delete still takes the first listing): a
/// push up to that second listing restarts the grace.
async fn take<O: ObjectStore>(
    reader: &Reader<'_, O>,
    item: &Item,
    baseline: &mut Pointers,
    now: i64,
    report: &mut Report,
    gone: &mut BTreeSet<String>,
) -> anyhow::Result<()> {
    let store = reader.store;
    let id = item.id();
    let listed = list_candidates(store, item)
        .await
        .with_context(|| format!("re-checking {id}"))?;
    let (item, fresh, view) = match recheck(reader, item, baseline, now)
        .await
        .with_context(|| format!("re-checking {id}"))?
    {
        Recheck::Kept(why) => {
            report.kept(&id, &why);
            return Ok(());
        }
        Recheck::Unreadable(e) => {
            report.failed(&id, &e);
            return Ok(());
        }
        Recheck::Deferred => {
            report.deferred(&id);
            return Ok(());
        }
        Recheck::Due { item, fresh, view } => (item, fresh, view),
    };
    let listed = Listed {
        keys: due_keys(&item, &fresh, &view, &listed.versions),
        versions: listed.versions,
    };
    if let Item::Recording { hash, .. } = &item {
        let since = list_keys(store, pushed_keys(hash))
            .await
            .with_context(|| format!("re-checking {id}"))?;
        let pushed = newest_push(listed.versions.iter().chain(&since.versions));
        if let Some(moved) = pushed_again(&item, &fresh, &fresh.requests, &view, pushed, now) {
            match restart(store, &moved).await {
                Ok(()) => report.pushed_again(&id),
                Err(e) => report.failed(&id, &e),
            }
            return Ok(());
        }
    }
    match delete_item(store, &item, &fresh, &listed, baseline, now, gone).await {
        Ok(()) => report.deleted(&id),
        Err(e) => report.failed(&id, &e),
    }
    Ok(())
}

/// What a delete may remove: an item's keys, in the order they are
/// deleted, and every version and delete marker of them as listed.
struct Listed {
    keys: Vec<String>,
    versions: Vec<VersionInfo>,
}

impl Listed {
    /// Delete exactly the listed versions, key by key in order; one
    /// written since the listing stays. A key with none listed deletes
    /// nothing. The first failure stops it. Each key deleted goes into
    /// `gone`.
    async fn delete<O: ObjectStore>(
        &self,
        store: &O,
        baseline: &mut Pointers,
        gone: &mut BTreeSet<String>,
    ) -> anyhow::Result<()> {
        for key in &self.keys {
            let ids: Vec<String> = self
                .versions
                .iter()
                .filter(|v| &v.key == key)
                .map(|v| v.version_id.clone())
                .collect();
            store
                .delete_versions(key, &ids)
                .await
                .with_context(|| format!("deleting {key} failed"))?;
            // A pointer this run deleted is no catalog change.
            baseline.forget(key);
            gone.insert(key.clone());
        }
        Ok(())
    }
}

/// Every version and delete marker of exactly `keys`.
async fn list_keys<O: ObjectStore>(store: &O, keys: Vec<String>) -> anyhow::Result<Listed> {
    let mut versions = Vec::new();
    for key in &keys {
        let listed = list_versions(store, key).await?;
        versions.extend(listed.into_iter().filter(|v| &v.key == key));
    }
    Ok(Listed { keys, versions })
}

/// Every version and delete marker of every key a due item may delete,
/// known before the fresh read: its [`candidate_keys`], and a subject's
/// transitions, every key under its [`transition_prefixes`].
async fn list_candidates<O: ObjectStore>(store: &O, item: &Item) -> anyhow::Result<Listed> {
    let mut listed = list_keys(store, candidate_keys(item)).await?;
    if let Item::Subject(sub) = item {
        for prefix in transition_prefixes(sub) {
            listed.versions.extend(list_versions(store, &prefix).await?);
        }
    }
    Ok(listed)
}

/// The keys a due item may delete that are known before the fresh read: a
/// recording's and an envelope's objects, a subject's pointer keys in
/// both forms ([`spellings`]).
fn candidate_keys(item: &Item) -> Vec<String> {
    match item {
        Item::Subject(sub) => spellings(sub)
            .into_iter()
            .map(|name| format!("{POINTERS}{name}"))
            .collect(),
        item => object_keys(item),
    }
}

/// Where a subject's transitions live, in both forms ([`spellings`]):
/// `catalog-transitions/<name>/`. The trailing `/` keeps another subject
/// whose name only starts with this one's out.
fn transition_prefixes(sub: &str) -> Vec<String> {
    spellings(sub)
        .into_iter()
        .map(|name| format!("{TRANSITIONS}{name}/"))
        .collect()
}

/// The names pointer and transition keys carry for `sub` (canonical):
/// `<sub>` and `arkavo:<sub>`, each that is a subject canonically `sub`.
fn spellings(sub: &str) -> Vec<String> {
    [sub.to_string(), format!("arkavo:{sub}")]
        .into_iter()
        .filter(|name| valid_subject(name) && canonical_subject(name) == sub)
        .collect()
}

/// A due item's keys, in the order they are deleted: a recording's and an
/// envelope's objects; a subject's pointers in the fresh `S`, then each of
/// its transitions `listed` before that read, in key order, so a delete
/// that stops part way leaves the history of any pointer still stored.
///
/// The fold deleted every transition a pointer reached before any item is
/// taken, so these are unfolded: those it kept (younger than grace, `seq`
/// ahead, no pointer under their key, a cycle), which no fold would apply
/// while unreachable, and any written since the first read by a publish
/// that hasn't moved a pointer yet (one that has defers the subject). Its
/// pointer, landing later, is a late pointer the tombstone's verification
/// deletes again.
///
/// A deleted account's pointers go even when a delete marker hides them
/// from the fresh read.
fn due_keys(item: &Item, fresh: &Snapshot, view: &View, listed: &[VersionInfo]) -> Vec<String> {
    match item {
        Item::Subject(sub) => {
            let mut pointers: BTreeSet<String> = fresh
                .catalogs
                .pointers
                .iter()
                .filter(|p| view.s.contains(&p.key) && canonical_subject(&p.subject) == sub)
                .map(|p| p.key.clone())
                .collect();
            if fresh.moderation.deleted.contains(sub) {
                let names = candidate_keys(item);
                let stored = listed.iter().map(|v| &v.key);
                pointers.extend(stored.filter(|key| names.contains(key)).cloned());
            }
            let prefixes = transition_prefixes(sub);
            let transitions: BTreeSet<&String> = listed
                .iter()
                .map(|v| &v.key)
                .filter(|key| prefixes.iter().any(|p| key.starts_with(p)))
                .collect();
            pointers
                .into_iter()
                .chain(transitions.into_iter().cloned())
                .collect()
        }
        item => object_keys(item),
    }
}

/// A recording's objects a push writes ([`PUSHED_OBJECTS`]).
fn pushed_keys(hash: &str) -> Vec<String> {
    PUSHED_OBJECTS
        .iter()
        .map(|p| format!("{p}{hash}"))
        .collect()
}

/// When a recording was last pushed, as far as `versions` show: the newest
/// write of a version of a pushed object ([`PUSHED_OBJECTS`]; never an
/// outboard, nor a delete marker). `None` when they show none.
fn newest_push<'a>(versions: impl IntoIterator<Item = &'a VersionInfo>) -> Option<i64> {
    versions
        .into_iter()
        .filter(|v| !v.delete_marker && PUSHED_OBJECTS.iter().any(|p| v.key.starts_with(p)))
        .map(|v| v.modified)
        .max()
}

/// The `recordings/` requests of `item`, due on `snapshot` and `requests`,
/// that a push since restarts, with their keys, when nothing else has the
/// item due without them. A push after a drop doesn't cancel it (only a
/// listing does, through the fold's `added`): it restarts its grace. So
/// every pending `recordings/` request of the hash whose `requestedAt` is
/// older than `pushed` ([`newest_push`]) moves forward to it, never back,
/// and the recording isn't deleted this run: each falls due a grace after
/// the push. `None` for any other item, with no push, when none is older,
/// or when another request still has the hash due without them: an
/// operator's, whose own rules hold whatever a push does (scope `subject`
/// while the catalog block and the suspension stand, and the node refuses
/// a suspended account's push; scope `hash` while the block does, and the
/// node refuses a blocked hash's push).
///
/// Step 6 only, not the tombstones' verification: every write that
/// recreates a deleted recording is after its drop, and one within the
/// hour after the tombstone is an in-flight write, deleted again.
fn pushed_again(
    item: &Item,
    snapshot: &Snapshot,
    requests: &Requests,
    view: &View,
    pushed: Option<i64>,
    now: i64,
) -> Option<Vec<(String, RecordingRequest)>> {
    let Item::Recording {
        hash,
        requests: keys,
    } = item
    else {
        return None;
    };
    let pushed = pushed?;
    let moved: Vec<(String, RecordingRequest)> = requests
        .recordings
        .iter()
        .filter(|((sub, h), r)| {
            h == hash && keys.contains(&recording_key(sub, h)) && pushed > r.requested_at
        })
        .map(|((sub, h), r)| {
            let mut r = r.clone();
            r.requested_at = pushed;
            (recording_key(sub, h), r)
        })
        .collect();
    if moved.is_empty() {
        return None;
    }
    let mut rest = requests.clone();
    rest.recordings
        .retain(|(sub, h), _| !moved.iter().any(|(key, _)| *key == recording_key(sub, h)));
    let id = item.id();
    if due::due(snapshot, &rest, view, now)
        .due
        .iter()
        .any(|i| i.id() == id)
    {
        return None;
    }
    Some(moved)
}

/// Write the requests a push restarted ([`pushed_again`]).
async fn restart<O: ObjectStore>(
    store: &O,
    moved: &[(String, RecordingRequest)],
) -> anyhow::Result<()> {
    for (key, r) in moved {
        put_json(store, key, r).await?;
    }
    Ok(())
}

/// What an item's re-check found.
enum Recheck {
    /// No longer due, with why.
    Kept(String),
    /// An envelope whose document names an owner that is no subject.
    Unreadable(anyhow::Error),
    /// Due, but its requester's catalog moved since the first read.
    Deferred,
    /// Due still: the item as the fresh decision names it, and what that
    /// decision read.
    Due {
        item: Item,
        fresh: Box<Snapshot>,
        view: View,
    },
}

/// Read everything again and decide again (the requests this run wrote
/// are in the fresh read; transitions published since are not folded, but
/// they moved a pointer, which defers the item). Kept when the fresh
/// decision doesn't have it due; deferred when a pointer of its requester
/// moved. `Err` when the read fails.
async fn recheck<O: ObjectStore>(
    reader: &Reader<'_, O>,
    item: &Item,
    baseline: &Pointers,
    now: i64,
) -> anyhow::Result<Recheck> {
    let fresh = reader.again().await?;
    let view = due::view(&fresh.catalogs, &fresh.requests, &fresh.moderation);
    let decision = due::due(&fresh, &fresh.requests, &view, now);
    let id = item.id();
    let Some(item) = decision.due.iter().find(|i| i.id() == id).cloned() else {
        return Ok(Recheck::Kept(kept_reason(&decision, item)));
    };
    if let Some(e) = unreadable(&item, &fresh, &fresh.requests) {
        return Ok(Recheck::Unreadable(e));
    }
    let hold = held(&item, &fresh, baseline);
    if hold.is_none()
        && let Item::Envelope(hash) = &item
        && reader.on_hold(&fresh, &fresh.requests, hash).await?
    {
        return Ok(Recheck::Kept(due::OWNER_HIDDEN.to_string()));
    }
    Ok(match hold {
        Some(Hold::Anothers) => Recheck::Kept(ANOTHERS.to_string()),
        Some(Hold::PointerNamesIt) => Recheck::Kept(POINTER_NAMES_IT.to_string()),
        Some(Hold::Moved) => Recheck::Deferred,
        None => Recheck::Due {
            item,
            fresh: Box::new(fresh),
            view,
        },
    })
}

/// Why an item the fresh decision has due waits all the same.
enum Hold {
    /// An envelope a stored pointer names: kept.
    PointerNamesIt,
    /// An envelope another account stored since, or one of no account's: kept.
    Anothers,
    /// Its requester's catalog moved since the first read: deferred.
    Moved,
}

/// Whether `item`, due on `fresh`, waits all the same (see [`Hold`]).
fn held(item: &Item, fresh: &Snapshot, baseline: &Pointers) -> Option<Hold> {
    // An envelope any stored pointer names stays, even one in `S` (a
    // subject being deleted, whose pointers are outside `C`): its pointer
    // delete may have failed this run. Deleting the index record a `/2`
    // pointer names would make every later strict read fail ("no index
    // record"), this run's final read and every sweep and `claim-owners`
    // after it. The next run retries the subject first.
    if let Item::Envelope(hash) = item
        && fresh
            .catalogs
            .pointers
            .iter()
            .any(|p| &p.catalog_hash == hash)
    {
        return Some(Hold::PointerNamesIt);
    }
    if let Item::Envelope(hash) = item
        && accounts::stored_by_another(fresh, &fresh.requests, hash).is_some()
    {
        return Some(Hold::Anothers);
    }
    let current = Pointers::of(&fresh.catalogs);
    requesters(item, fresh)
        .iter()
        .any(|subject| baseline.moved(subject, &current))
        .then_some(Hold::Moved)
}

/// Why `item` can't be judged: an envelope whose document names an owner
/// that is no subject.
fn unreadable(item: &Item, read: &Snapshot, requests: &Requests) -> Option<anyhow::Error> {
    let Item::Envelope(hash) = item else {
        return None;
    };
    match accounts::stored_by_another(read, requests, hash)? {
        StoredBy::Unreadable(owner) => Some(accounts::unreadable_owner(hash, &owner)),
        StoredBy::Account(_) => None,
    }
}

/// Why the fresh decision keeps `item`: for a recording, the first kept
/// request for its hash, of any subject.
fn kept_reason(decision: &Decision, item: &Item) -> String {
    let matches = |id: &str| match item {
        Item::Recording { hash, .. } => {
            (id.starts_with("recording ") || id.starts_with("operator "))
                && id.ends_with(&format!("/{hash}"))
        }
        other => id == other.id(),
    };
    decision
        .kept
        .iter()
        .find(|(id, _)| matches(id))
        .map_or(NO_LONGER_DUE, |(_, why)| why.as_str())
        .to_string()
}

/// The canonical subjects whose catalogs an item answers to: a recording's
/// requesters (the subjects of its request keys), the subject itself, an
/// envelope's owner (none when unknown).
fn requesters(item: &Item, fresh: &Snapshot) -> BTreeSet<String> {
    match item {
        Item::Recording { hash, requests } => {
            let recordings = fresh
                .requests
                .recordings
                .keys()
                .filter(|(sub, h)| h == hash && requests.contains(&recording_key(sub, h)));
            let operator = fresh
                .requests
                .operator
                .keys()
                .filter(|(sub, h)| h == hash && requests.contains(&operator_key(sub, h)));
            recordings
                .chain(operator)
                .map(|(sub, _)| canonical_subject(sub).to_string())
                .collect()
        }
        Item::Subject(sub) => BTreeSet::from([canonical_subject(sub).to_string()]),
        Item::Envelope(hash) => fresh
            .requests
            .envelopes
            .get(hash)
            .and_then(|r| due::envelope_owner(r, &fresh.catalogs))
            .map(str::to_string)
            .into_iter()
            .collect(),
    }
}

/// Delete exactly the `listed` versions of the item's objects, key by key
/// in order ([`due_keys`]: a subject's pointers, then its transitions),
/// each key deleted into `gone`, then mark its requests `deleted` at
/// `now`: the fresh records, so nothing cancelled meanwhile comes back.
/// The first failure stops the item.
async fn delete_item<O: ObjectStore>(
    store: &O,
    item: &Item,
    fresh: &Snapshot,
    listed: &Listed,
    baseline: &mut Pointers,
    now: i64,
    gone: &mut BTreeSet<String>,
) -> anyhow::Result<()> {
    listed.delete(store, baseline, gone).await?;
    let requests = &fresh.requests;
    match item {
        Item::Recording { .. } => {
            mark_deleted(store, requests, item, now).await?;
        }
        Item::Subject(sub) => {
            let mut r = requests
                .subjects
                .get(sub)
                .with_context(|| format!("{} vanished", subject_key(sub)))?
                .clone();
            (r.state, r.deleted_at) = (State::Deleted, Some(now));
            put_json(store, &subject_key(sub), &r).await?;
        }
        Item::Envelope(hash) => {
            let mut r = requests
                .envelopes
                .get(hash)
                .with_context(|| format!("{} vanished", envelope_key(hash)))?
                .clone();
            (r.state, r.deleted_at) = (State::Deleted, Some(now));
            put_json(store, &envelope_key(hash), &r).await?;
        }
    }
    Ok(())
}

/// Mark the requests a recording `item` names `deleted` at `now`: their
/// records in `requests` (a fresh read's), so nothing cancelled meanwhile
/// comes back. Their ids, as [`due::Decision::kept`] names them. The
/// first failed write stops it.
async fn mark_deleted<O: ObjectStore>(
    store: &O,
    requests: &Requests,
    item: &Item,
    now: i64,
) -> anyhow::Result<Vec<String>> {
    let Item::Recording {
        hash,
        requests: keys,
    } = item
    else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for ((sub, h), r) in &requests.recordings {
        let key = recording_key(sub, h);
        if h == hash && keys.contains(&key) {
            let mut r = r.clone();
            (r.state, r.deleted_at) = (State::Deleted, Some(now));
            put_json(store, &key, &r).await?;
            ids.push(format!("recording {sub}/{h}"));
        }
    }
    for ((sub, h), r) in &requests.operator {
        let key = operator_key(sub, h);
        if h == hash && keys.contains(&key) {
            let mut r = r.clone();
            (r.state, r.deleted_at) = (State::Deleted, Some(now));
            put_json(store, &key, &r).await?;
            ids.push(format!("operator {sub}/{h}"));
        }
    }
    Ok(ids)
}

/// The ids of the requests a recording `item` names, as
/// [`due::Decision::kept`] names them.
fn request_ids(requests: &Requests, item: &Item) -> Vec<String> {
    let Item::Recording {
        hash,
        requests: keys,
    } = item
    else {
        return Vec::new();
    };
    let recordings = requests
        .recordings
        .keys()
        .filter(|(sub, h)| h == hash && keys.contains(&recording_key(sub, h)))
        .map(|(sub, h)| format!("recording {sub}/{h}"));
    let operator = requests
        .operator
        .keys()
        .filter(|(sub, h)| h == hash && keys.contains(&operator_key(sub, h)))
        .map(|(sub, h)| format!("operator {sub}/{h}"));
    recordings.chain(operator).collect()
}

/// Close an unowned recording ([`due::Decision::unowned`]) that has
/// nothing left ([`closable`]). Its requests, kept only for want of an
/// owner record, passed every other rule: an earlier run deleted the
/// recording (its owner record last) but failed to mark them `deleted`,
/// or a push failed after its outboard, more than `GRACE` ago. The close
/// deletes those outboard versions as listed, then the requests' records,
/// and reports `closed <id>`, counted apart from deletes. It writes no
/// tombstone: the recording went in an earlier run, and a tombstone's
/// verification hour would read a new push by the requester as in flight
/// and delete it again.
///
/// It lists the recording's objects and stops, with no fresh read, unless
/// that listing alone is [`closable`]: an unowned recording still stored,
/// or with an outboard within `GRACE`, is kept, as the first decision
/// reported it. Otherwise it reads everything again: the recording must
/// still be unowned there, with its requester's catalog unmoved; then it
/// lists the objects once more, and both listings must leave it
/// [`closable`]. A push that lands meanwhile writes an object that keeps
/// it, and one whose owner record names the requester makes the request
/// due, so the next run restarts its grace ([`pushed_again`]). The ids of
/// the requests it closed, also when a failed delete stops it part way
/// (reported). `Err` when the fresh read or a listing fails.
async fn close<O: ObjectStore>(
    reader: &Reader<'_, O>,
    item: &Item,
    baseline: &Pointers,
    now: i64,
    report: &mut Report,
) -> anyhow::Result<Vec<String>> {
    let store = reader.store;
    let id = item.id();
    let orphan_before = now.saturating_sub(GRACE);
    let listed = list_keys(store, object_keys(item))
        .await
        .with_context(|| format!("re-checking {id}"))?;
    if !closable(&listed.versions, orphan_before) {
        return Ok(Vec::new());
    }
    let fresh = reader
        .again()
        .await
        .with_context(|| format!("re-checking {id}"))?;
    let view = due::view(&fresh.catalogs, &fresh.requests, &fresh.moderation);
    let decision = due::due(&fresh, &fresh.requests, &view, now);
    let Some(item) = decision.unowned.into_iter().find(|i| i.id() == id) else {
        return Ok(Vec::new());
    };
    if held(&item, &fresh, baseline).is_some() {
        return Ok(Vec::new());
    }
    let since = list_keys(store, object_keys(&item))
        .await
        .with_context(|| format!("re-checking {id}"))?;
    if !closable(&since.versions, orphan_before) {
        return Ok(Vec::new());
    }
    if let Err(e) = delete_outboards(store, &item, &listed.versions).await {
        report.failed(&id, &e);
        return Ok(Vec::new());
    }
    let (closed, failed) = close_requests(store, &fresh.requests, &item).await;
    match failed {
        None => report.closed(&id),
        Some(e) => report.failed(&id, &e),
    }
    Ok(closed)
}

/// Whether a recording's listed `versions` leave its unowned requests
/// closable: no object but outboard versions written before
/// `orphan_before` (`now - GRACE`), what a push whose upload failed after
/// its outboard left. A blob, manifest or owner record keeps them, and so
/// does an outboard written since: a push may be uploading (ingest writes
/// the outboard first). The age is `GRACE` for every request: a due drop's
/// `requestedAt` is at least that old, and an operator's scope-`subject`
/// request, which has no grace, still keeps a fresh outboard. A delete
/// marker is no object.
fn closable(versions: &[VersionInfo], orphan_before: i64) -> bool {
    versions
        .iter()
        .filter(|v| !v.delete_marker)
        .all(|v| v.key.starts_with("outboards/") && v.modified < orphan_before)
}

/// Delete exactly the listed versions of a recording's outboard, if any
/// were listed.
async fn delete_outboards<O: ObjectStore>(
    store: &O,
    item: &Item,
    listed: &[VersionInfo],
) -> anyhow::Result<()> {
    let Item::Recording { hash, .. } = item else {
        return Ok(());
    };
    let key = format!("outboards/{hash}");
    let ids: Vec<String> = listed
        .iter()
        .filter(|v| v.key == key)
        .map(|v| v.version_id.clone())
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    store
        .delete_versions(&key, &ids)
        .await
        .with_context(|| format!("deleting {key} failed"))?;
    Ok(())
}

/// Delete the records of the requests a recording `item` names, in
/// `requests` (the fresh read's): `recordings/` ones, then `operator/`
/// ones. The ids of those deleted, as [`due::Decision::kept`] names them,
/// and the failure that stopped it, if one did.
async fn close_requests<O: ObjectStore>(
    store: &O,
    requests: &Requests,
    item: &Item,
) -> (Vec<String>, Option<anyhow::Error>) {
    let Item::Recording {
        hash,
        requests: keys,
    } = item
    else {
        return (Vec::new(), None);
    };
    let recordings = requests
        .recordings
        .keys()
        .map(|(sub, h)| (recording_key(sub, h), format!("recording {sub}/{h}"), h));
    let operator = requests
        .operator
        .keys()
        .map(|(sub, h)| (operator_key(sub, h), format!("operator {sub}/{h}"), h));
    let mut closed = Vec::new();
    for (key, id, h) in recordings.chain(operator) {
        if h != hash || !keys.contains(&key) {
            continue;
        }
        if let Err(e) = delete_record(store, &key).await {
            return (closed, Some(e));
        }
        closed.push(id);
    }
    (closed, None)
}

/// Spec 3.4 step 7: verify each tombstoned item whose newest tombstone is
/// at least [`VERIFY_AFTER`] old (any in-flight push, backfill or publish
/// has finished by then), in [`in_deletion_order`]. A tombstone's age, and
/// the delete it measures from, is its record's own write time (S3's
/// `LastModified`), not its `deletedAt`: that is the run's start, on the
/// operator's clock, and a long run deletes items well after it. Its
/// objects are the versions of its keys that aren't delete markers: a
/// recording's [`RECORDING_OBJECTS`], an envelope's [`ENVELOPE_OBJECTS`],
/// a subject's pointer keys (both forms of it), never its transitions: a
/// publish writes its pointer last, so a returning creator's shows in a
/// pointer, and a transition without one is a publish in flight, which the
/// fold deletes as lost while the tombstone stands. In the spec's order:
/// 1. one a new push or publish writes ([`PUSHED_OBJECTS`],
///    [`PUBLISHED_OBJECTS`], a pointer) written more than [`VERIFY_AFTER`]
///    after the delete is fresh: forget the tombstones, keep everything;
/// 2. a recording in `L`, an envelope in `C`, or (with the account check
///    on) one another account stored again ([`anothers`]): forget them,
///    keep the objects. `L` and `C` leave out a deleted subject's late
///    pointers ([`late_pointers`]);
/// 3. any other object came back in flight: re-check the item on a fresh
///    read as step 6 does ([`deletable_again`]; a push after the drop
///    doesn't hold it here, owner record or not), then delete again
///    exactly the versions and markers listed here, before that read
///    ([`again`]), keeping the tombstones; or keep everything, and say
///    why;
/// 4. no object: forget them.
///
/// Before all of these, with the account check on, an envelope not in `C`
/// whose stored document names an owner that is no subject fails, and
/// nothing of it changes.
///
/// A subject's tombstone is not forgotten while an envelope request of
/// that owner is pending and the owner's catalog block and suspension
/// stand ([`due::all_lifted`]): it releases those envelopes from a hidden
/// catalog then (`due::everything_requested`). With either lifted it
/// releases nothing, and goes.
///
/// It reads the bucket again first: with `delete`, the requests and their
/// write times too; in a dry run, which wrote nothing, it takes
/// `unwritten` (the folded and observed requests, less the envelopes and
/// recordings it would delete, and the first read's write times) instead, and changes
/// nothing. A recording's tombstones
/// (`recordings/` and `operator/`, of any subject) are verified together,
/// by hash. `Err` when a read fails; a failed delete is reported and the
/// run goes on. Returns the items whose tombstones went, by [`Item::id`].
async fn verify_tombstones<O: ObjectStore>(
    reader: &Reader<'_, O>,
    delete: bool,
    unwritten: (&Requests, &BTreeMap<String, i64>),
    baseline: &mut Pointers,
    now: i64,
    report: &mut Report,
) -> anyhow::Result<BTreeSet<String>> {
    let store = reader.store;
    let mut forgotten = BTreeSet::new();
    let read = reader.again().await.context("the verify read failed")?;
    let (requests, written) = if delete {
        (&read.requests, &read.request_written)
    } else {
        unwritten
    };
    // For rule 2 only. A pointer rule 3 deletes again (now, or once its
    // subject's tombstone is old enough) lists and names nothing: were its
    // recordings and envelope forgotten here, their objects would outlive
    // it with no request left to delete them.
    let late = late_pointers(store, requests, written, &read.moderation).await?;
    let view = due::view_except(&read.catalogs, requests, &read.moderation, &late);
    let mut groups: Vec<Tombstones> = tombstones(requests, written)
        .into_iter()
        .filter(|t| {
            t.written
                .is_some_and(|w| w.saturating_add(VERIFY_AFTER) <= now)
        })
        .collect();
    groups.sort_by_cached_key(|t| deletion_order(&t.item));

    for group in &groups {
        let id = group.item.id();
        let listed = tombstoned(store, &group.item)
            .await
            .with_context(|| format!("verifying {id}"))?;
        if let Item::Envelope(hash) = &group.item
            && !view.c.contains(hash)
            && let Some(Some(StoredBy::Unreadable(owner))) = read.document_owners.get(hash)
        {
            // Forgotten, it would be observed, and that stops every run.
            report.failed(&id, &accounts::unreadable_owner(hash, owner));
            continue;
        }
        let objects: Vec<&VersionInfo> = listed
            .versions
            .iter()
            .filter(|v| !v.delete_marker)
            .collect();
        let written_by = group
            .written
            .unwrap_or(i64::MAX)
            .saturating_add(VERIFY_AFTER);
        let fresh = objects
            .iter()
            .any(|v| v.modified > written_by && pushed_or_published(&group.item, &v.key));
        let forget = if fresh {
            Some(FRESH)
        } else {
            match &group.item {
                Item::Recording { hash, .. } if view.l.contains(hash) => Some(LISTED_AGAIN),
                Item::Envelope(hash) if view.c.contains(hash) => Some(CURRENT_AGAIN),
                Item::Envelope(hash) if anothers(&read, requests, hash) => Some(ANOTHERS),
                _ if objects.is_empty() => None,
                _ => {
                    again(
                        reader, delete, group, &listed, &read, requests, baseline, now, report,
                    )
                    .await?;
                    continue;
                }
            }
        };
        // A subject has no rule 2: this holds rules 1 and 4.
        if let Item::Subject(sub) = &group.item
            && requests.subjects.get(sub).is_some_and(|r| {
                due::all_lifted(&read.moderation, sub, r.account_deleted).is_none()
            })
            && envelopes_pending(requests, &read.catalogs, sub)
        {
            report.kept(&id, ENVELOPES_PENDING);
            continue;
        }
        if delete && let Err(e) = remove(store, group).await {
            report.failed(&id, &e);
            continue;
        }
        match forget {
            Some(why) => report.forgot(&id, why),
            None => report.verified(&id),
        }
        forgotten.insert(id);
    }
    Ok(forgotten)
}

/// One item's tombstones, verified together.
struct Tombstones {
    /// What they cover. A recording's `requests` are their keys.
    item: Item,
    tombstones: Vec<Tombstone>,
    /// When the newest of their records was written (S3's clock); `None`
    /// when one's write time is unknown, and then the item waits.
    written: Option<i64>,
}

/// One tombstone, by the names in its request key.
enum Tombstone {
    Recording(String, String),
    Operator(String, String),
    Envelope(String),
    Subject(String),
}

impl Tombstone {
    fn key(&self) -> String {
        match self {
            Tombstone::Recording(sub, hash) => recording_key(sub, hash),
            Tombstone::Operator(sub, hash) => operator_key(sub, hash),
            Tombstone::Envelope(hash) => envelope_key(hash),
            Tombstone::Subject(sub) => subject_key(sub),
        }
    }

    /// How [`Decision::kept`] names its request.
    fn id(&self) -> String {
        match self {
            Tombstone::Recording(sub, hash) => format!("recording {sub}/{hash}"),
            Tombstone::Operator(sub, hash) => format!("operator {sub}/{hash}"),
            Tombstone::Envelope(hash) => format!("envelope {hash}"),
            Tombstone::Subject(sub) => format!("subject {sub}"),
        }
    }

    /// Make its request in `requests` pending again.
    fn revive(&self, requests: &mut Requests) {
        let names = |sub: &String, hash: &String| (sub.clone(), hash.clone());
        let request = match self {
            Tombstone::Recording(sub, hash) => requests
                .recordings
                .get_mut(&names(sub, hash))
                .map(|r| (&mut r.state, &mut r.deleted_at)),
            Tombstone::Operator(sub, hash) => requests
                .operator
                .get_mut(&names(sub, hash))
                .map(|r| (&mut r.state, &mut r.deleted_at)),
            Tombstone::Envelope(hash) => requests
                .envelopes
                .get_mut(hash)
                .map(|r| (&mut r.state, &mut r.deleted_at)),
            Tombstone::Subject(sub) => requests
                .subjects
                .get_mut(sub)
                .map(|r| (&mut r.state, &mut r.deleted_at)),
        };
        if let Some((state, deleted_at)) = request {
            (*state, *deleted_at) = (State::Pending, None);
        }
    }
}

/// Every tombstone in `requests`, by item: a recording's by hash, of any
/// subject and either kind. `written` holds each record's write time, by
/// key.
fn tombstones(requests: &Requests, written: &BTreeMap<String, i64>) -> Vec<Tombstones> {
    let mut recordings: BTreeMap<&String, Vec<Tombstone>> = BTreeMap::new();
    for ((sub, hash), r) in &requests.recordings {
        if r.state == State::Deleted {
            let t = Tombstone::Recording(sub.clone(), hash.clone());
            recordings.entry(hash).or_default().push(t);
        }
    }
    for ((sub, hash), r) in &requests.operator {
        if r.state == State::Deleted {
            let t = Tombstone::Operator(sub.clone(), hash.clone());
            recordings.entry(hash).or_default().push(t);
        }
    }
    let group = |item: Item, tombstones: Vec<Tombstone>| Tombstones {
        item,
        written: tombstones
            .iter()
            .map(|t| written.get(&t.key()).copied())
            .collect::<Option<Vec<i64>>>()
            .and_then(|times| times.into_iter().max()),
        tombstones,
    };
    let mut out = Vec::new();
    for (hash, tombstones) in recordings {
        let mut keys: Vec<String> = tombstones.iter().map(Tombstone::key).collect();
        keys.sort();
        let item = Item::Recording {
            hash: hash.clone(),
            requests: keys,
        };
        out.push(group(item, tombstones));
    }
    for (hash, r) in &requests.envelopes {
        if r.state == State::Deleted {
            let t = Tombstone::Envelope(hash.clone());
            out.push(group(Item::Envelope(hash.clone()), vec![t]));
        }
    }
    for (sub, r) in &requests.subjects {
        if r.state == State::Deleted {
            let t = Tombstone::Subject(sub.clone());
            out.push(group(Item::Subject(sub.clone()), vec![t]));
        }
    }
    out
}

/// Every version and delete marker of a tombstoned `item`'s keys, each
/// key listed exactly ([`candidate_keys`]): a recording's and an
/// envelope's [`object_keys`]; a subject's two pointer keys
/// (`arkavo:<uuid>` and `<uuid>`, [`spellings`]), never every pointer,
/// keeping those with a version, in key order. Its objects are the
/// versions that aren't markers.
async fn tombstoned<O: ObjectStore>(store: &O, item: &Item) -> anyhow::Result<Listed> {
    let mut listed = list_keys(store, candidate_keys(item)).await?;
    if let Item::Subject(_) = item {
        // In key order, each key's versions as listed (stable sort).
        listed.versions.sort_by(|a, b| a.key.cmp(&b.key));
        let keys: BTreeSet<String> = listed.versions.iter().map(|v| v.key.clone()).collect();
        listed.keys = keys.into_iter().collect();
    }
    Ok(listed)
}

/// Whether `key`, one of `item`'s objects, is one a new push or publish
/// writes (rule 1): a recording's [`PUSHED_OBJECTS`], an envelope's
/// [`PUBLISHED_OBJECTS`], a subject's pointers.
fn pushed_or_published(item: &Item, key: &str) -> bool {
    let prefixes: &[&str] = match item {
        Item::Recording { .. } => &PUSHED_OBJECTS,
        Item::Envelope(_) => &PUBLISHED_OBJECTS,
        Item::Subject(_) => &[POINTERS],
    };
    prefixes.iter().any(|p| key.starts_with(p))
}

/// A recording's or an envelope's object keys, in the order they are
/// deleted; none for a subject.
fn object_keys(item: &Item) -> Vec<String> {
    let (prefixes, hash): (&[&str], _) = match item {
        Item::Recording { hash, .. } => (&RECORDING_OBJECTS, hash),
        Item::Envelope(hash) => (&ENVELOPE_OBJECTS, hash),
        Item::Subject(_) => return Vec::new(),
    };
    prefixes.iter().map(|p| format!("{p}{hash}")).collect()
}

/// The keys of the pointers rule 3 deletes again, now or once their
/// subject's tombstone is [`VERIFY_AFTER`] old: those of a subject with a
/// `subjects/` tombstone of any age whose catalog block and suspension
/// stand ([`due::all_lifted`]), whose current version was written by
/// [`VERIFY_AFTER`] after the tombstone was (`written`, by key: an
/// in-flight publish). One written later is a
/// returning creator's, and counts. A tombstone whose write time is
/// unknown makes every pointer of its subject late: rule 2 then forgets
/// nothing on their account.
async fn late_pointers<O: ObjectStore>(
    store: &O,
    requests: &Requests,
    written: &BTreeMap<String, i64>,
    moderation: &ModerationView,
) -> anyhow::Result<BTreeSet<String>> {
    let written_by: BTreeMap<&str, i64> = requests
        .subjects
        .iter()
        .filter(|(sub, r)| {
            r.state == State::Deleted
                && due::all_lifted(moderation, sub, r.account_deleted).is_none()
        })
        .map(|(sub, _)| {
            let by = written
                .get(&subject_key(sub))
                .map_or(i64::MAX, |w| w.saturating_add(VERIFY_AFTER));
            (sub.as_str(), by)
        })
        .collect();
    if written_by.is_empty() {
        return Ok(BTreeSet::new());
    }
    let pointers = store
        .list(POINTERS)
        .await
        .with_context(|| format!("listing {POINTERS} failed"))?;
    Ok(pointers
        .into_iter()
        .filter(|p| {
            pointer_subject(&p.key)
                .and_then(|sub| written_by.get(sub))
                .is_some_and(|by| p.modified <= *by)
        })
        .map(|p| p.key)
        .collect())
}

/// A pointer key's subject, canonical; `None` for a name that isn't one.
fn pointer_subject(key: &str) -> Option<&str> {
    key.strip_prefix(POINTERS)
        .filter(|sub| valid_subject(sub))
        .map(canonical_subject)
}

/// Whether an envelope request of `subject` (canonical) is pending.
fn envelopes_pending(requests: &Requests, catalogs: &Catalogs, subject: &str) -> bool {
    requests
        .envelopes
        .values()
        .any(|r| r.state == State::Pending && due::envelope_owner(r, catalogs) == Some(subject))
}

/// Remove every version of each of `group`'s tombstones.
async fn remove<O: ObjectStore>(store: &O, group: &Tombstones) -> anyhow::Result<()> {
    for t in &group.tombstones {
        delete_record(store, &t.key()).await?;
    }
    Ok(())
}

/// Whether `hash`, an envelope the sweep deleted, is stored again by an
/// account other than the one its request names ([`accounts::stored_by`]). It is that account's then:
/// without the tombstone it is observed anew, with its own 7 days.
fn anothers(read: &Snapshot, requests: &Requests, hash: &str) -> bool {
    let named = requests
        .envelopes
        .get(hash)
        .and_then(|r| r.owner.as_deref());
    match accounts::stored_by(read, requests, hash) {
        Some((StoredBy::Account(now), another)) => {
            another || named.is_some_and(|named| canonical_subject(named) != now)
        }
        _ => false,
    }
}

/// Rule 3: objects came back, none of them fresh (each written by an hour
/// after the delete, or an outboard, which never is), and `listed` holds
/// them, listed before this fresh read. With `delete`, re-check the item
/// on a fresh read, as step 6 does (but for its push check,
/// [`pushed_again`]), then delete again exactly the `listed` versions
/// (markers included), a recording's and an envelope's keys in order, a
/// subject's pointer keys: one written since the listing stays, and the
/// next run judges it. In a dry run, re-check it on `read` and
/// `requests`. The tombstones stay as they are. `Err` when the fresh read
/// fails.
#[allow(clippy::too_many_arguments)]
async fn again<O: ObjectStore>(
    reader: &Reader<'_, O>,
    delete: bool,
    group: &Tombstones,
    listed: &Listed,
    read: &Snapshot,
    requests: &Requests,
    baseline: &mut Pointers,
    now: i64,
    report: &mut Report,
) -> anyhow::Result<()> {
    let id = group.item.id();
    let context = || format!("re-checking {id}");
    let fresh;
    let (read, requests) = if delete {
        fresh = reader.again().await.with_context(context)?;
        (&fresh, &fresh.requests)
    } else {
        (read, requests)
    };
    let mut judged = deletable_again(read, requests, group, baseline, now);
    if judged.is_ok()
        && let Item::Envelope(hash) = &group.item
        && reader
            .on_hold(read, requests, hash)
            .await
            .with_context(context)?
    {
        judged = Err(due::OWNER_HIDDEN.to_string());
    }
    if let Err(why) = judged {
        report.kept(&id, &why);
        return Ok(());
    }
    if !delete {
        report.recreated(&id);
        return Ok(());
    }
    // Tombstoned items' keys: no transition is among them.
    match listed
        .delete(reader.store, baseline, &mut BTreeSet::new())
        .await
    {
        Ok(()) => report.recreated(&id),
        Err(e) => report.failed(&id, &e),
    }
    Ok(())
}

/// Step 6's re-check for a tombstoned item, on `fresh` and its
/// `requests`: whether [`due::due`] has it due with its tombstones pending
/// again, and [`held`] doesn't hold it; else why not.
///
/// Its owner record's absence doesn't count against it: the sweep deleted
/// that record with the recording. Only one naming another account (whose
/// push it is) keeps it. "No owner record" is the last rule a recording's
/// request is kept for ([`due::NO_OWNER_RECORD`]), so a tombstone kept for
/// it passes every other. Step 6's push check ([`pushed_again`]) is no
/// part of it: every write that recreates the recording is after the drop,
/// and one within the hour after the tombstone is in flight (ruling 36),
/// deleted again rather than given a new grace.
fn deletable_again(
    fresh: &Snapshot,
    requests: &Requests,
    group: &Tombstones,
    baseline: &Pointers,
    now: i64,
) -> Result<(), String> {
    let mut revived = requests.clone();
    for t in &group.tombstones {
        t.revive(&mut revived);
    }
    let view = due::view(&fresh.catalogs, &revived, &fresh.moderation);
    let decision = due::due(fresh, &revived, &view, now);
    let id = group.item.id();
    let item = match decision.due.iter().find(|i| i.id() == id) {
        Some(item) => item,
        None => {
            let ids: Vec<String> = group.tombstones.iter().map(Tombstone::id).collect();
            let why: Vec<&str> = decision
                .kept
                .iter()
                .filter(|(kept, _)| ids.contains(kept))
                .map(|(_, why)| why.as_str())
                .collect();
            if !why.contains(&due::NO_OWNER_RECORD) {
                return Err(why.first().copied().unwrap_or(NO_LONGER_DUE).to_string());
            }
            &group.item
        }
    };
    match held(item, fresh, baseline) {
        Some(Hold::PointerNamesIt) => Err(POINTER_NAMES_IT.to_string()),
        Some(Hold::Anothers) => Err(ANOTHERS.to_string()),
        Some(Hold::Moved) => Err(CATALOG_CHANGED.to_string()),
        None => Ok(()),
    }
}

/// Spec 3.4 step 8: each recording a tombstone covers that a catalog
/// lists (`L`), and each envelope a tombstone covers that a pointer names
/// (`C`), but for the items in `forgotten`, whose tombstones a dry run would
/// remove. Reported only: the sweep never acts on them.
fn listed_tombstones(
    requests: &Requests,
    view: &View,
    forgotten: &BTreeSet<String>,
) -> Vec<String> {
    let recordings: BTreeSet<&String> = requests
        .recordings
        .values()
        .map(|r| (r.state, &r.hash))
        .chain(requests.operator.values().map(|r| (r.state, &r.hash)))
        .filter(|(state, hash)| *state == State::Deleted && view.l.contains(*hash))
        .map(|(_, hash)| hash)
        .collect();
    let envelopes: BTreeSet<&String> = requests
        .envelopes
        .values()
        .filter(|r| r.state == State::Deleted && view.c.contains(&r.hash))
        .map(|r| &r.hash)
        .collect();
    let recordings = recordings
        .into_iter()
        .map(|hash| (format!("recording {hash}"), "listed"));
    let envelopes = envelopes
        .into_iter()
        .map(|hash| (format!("envelope {hash}"), "current"));
    recordings
        .chain(envelopes)
        .filter(|(id, _)| !forgotten.contains(id))
        .map(|(id, how)| format!("deleted {id} is {how} again"))
        .collect()
}

async fn put_json<O: ObjectStore>(
    store: &O,
    key: &str,
    record: &impl Serialize,
) -> anyhow::Result<()> {
    let body = Bytes::from(serde_json::to_vec(record)?);
    store
        .put(key, body)
        .await
        .with_context(|| format!("writing {key} failed"))
}

async fn list_versions<O: ObjectStore>(
    store: &O,
    prefix: &str,
) -> anyhow::Result<Vec<VersionInfo>> {
    store
        .list_versions(prefix)
        .await
        .with_context(|| format!("listing {prefix} failed"))
}

/// Delete every version of a record the sweep writes or folds (a request,
/// a transition), whatever is there now. An item's objects go by
/// [`Listed::delete`] instead: exactly the versions judged.
async fn delete_record<O: ObjectStore>(store: &O, key: &str) -> anyhow::Result<()> {
    store
        .delete_all_versions(key)
        .await
        .with_context(|| format!("deleting {key} failed"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_scan::test_support::{index_record, publish_2};
    use crate::catalog_v2::test_support::{bundle, pointer_bytes};
    use crate::deletion::snapshot;
    use crate::deletion::{
        EnvelopeRequest, GRACE, OperatorRequest, RecordingRequest, Scope, Source, State,
        SubjectRequest, Transition, TransitionBase, envelope_key, operator_key, recording_key,
        subject_key, transition_key, transition_name,
    };
    use crate::object_store::VersionInfo;
    use crate::object_store::mem::{MemObjects, Op};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    /// A run with no account table: the check for deleted accounts is off.
    async fn sweep(m: &MemObjects, delete: bool, now: i64) -> Result<Report, Aborted> {
        super::sweep(m, None, delete, now).await
    }

    const U: &str = "550e8400-e29b-41d4-a716-446655440000";
    const U2: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    const NOW: i64 = 1_000_000_000;
    /// When [`pushed`] writes a recording: before any drop here.
    const PUSHED_AT: i64 = NOW - 3 * GRACE;

    fn h(byte: &str) -> String {
        byte.repeat(32)
    }

    /// A bucket whose clock reads `NOW`, the time the runs here pass: what
    /// a run writes, its tombstones included, is stamped as S3 would.
    fn bucket() -> MemObjects {
        let m = MemObjects::default();
        m.set_now(NOW);
        m
    }

    fn arkavo(uuid: &str) -> String {
        format!("arkavo:{uuid}")
    }

    /// The catalog hash of envelope `doc`.
    fn catalog(doc: &[u8]) -> String {
        blake3::hash(doc).to_hex().to_string()
    }

    fn put(m: &MemObjects, key: &str, body: impl Serialize) {
        m.insert(key, serde_json::to_vec(&body).unwrap());
    }

    async fn record<T: DeserializeOwned>(m: &MemObjects, key: &str) -> T {
        let body = m.get(key).await.unwrap().unwrap_or_else(|| panic!("{key}"));
        serde_json::from_slice(&body).unwrap()
    }

    async fn versions(m: &MemObjects) -> Vec<VersionInfo> {
        m.list_versions("").await.unwrap()
    }

    async fn gone(m: &MemObjects, key: &str) -> bool {
        m.list_versions(key)
            .await
            .unwrap()
            .iter()
            .all(|v| v.key != key)
    }

    /// A recording's keys, in the order the sweep deletes them.
    fn recording_keys(hash: &str) -> [String; 4] {
        [
            format!("blobs/{hash}"),
            format!("outboards/{hash}"),
            format!("manifests/{hash}"),
            format!("moderation/publishers/{hash}"),
        ]
    }

    /// An envelope's keys, in the order the sweep deletes them.
    fn envelope_keys(hash: &str) -> [String; 3] {
        [
            format!("catalog-documents/{hash}"),
            format!("catalog-outboards/{hash}"),
            format!("catalog-indexes/{hash}"),
        ]
    }

    /// Recording `hash` as ingest stores it, owned by `owner`: its blob
    /// (written twice, so two versions), outboard, manifest and owner
    /// record.
    fn recording(m: &MemObjects, hash: &str, owner: &str) {
        m.insert(&format!("blobs/{hash}"), "blob 1");
        m.insert(&format!("blobs/{hash}"), "blob 2");
        m.insert(&format!("outboards/{hash}"), "outboard");
        m.insert(&format!("manifests/{hash}"), "{}");
        put(
            m,
            &format!("moderation/publishers/{hash}"),
            json!({"hash": hash, "subject": owner, "endpointId": "e", "at": 1}),
        );
    }

    /// [`recording`] as pushed at [`PUSHED_AT`], before any drop here, so
    /// a drop's request can delete it; the clock is left as it was.
    fn pushed(m: &MemObjects, hash: &str, owner: &str) {
        let now = m.now();
        m.set_now(PUSHED_AT);
        recording(m, hash, owner);
        m.set_now(now);
    }

    /// `recordings/<sub>/<hash>`, pending since `requested_at`.
    fn request(m: &MemObjects, sub: &str, hash: &str, requested_at: i64) {
        put(
            m,
            &recording_key(sub, hash),
            RecordingRequest {
                hash: hash.into(),
                subject: sub.into(),
                requested_at,
                seq: 1,
                state: State::Pending,
                deleted_at: None,
            },
        );
    }

    /// Envelope `doc` as a publish by `owner` stores it: the document
    /// (with its owner metadata), its outboard and its (empty) index
    /// record. Returns its catalog hash.
    fn envelope(m: &MemObjects, owner: &str, doc: &[u8]) -> String {
        let hash = catalog(doc);
        m.insert_with_owner(&format!("catalog-documents/{hash}"), doc.to_vec(), owner);
        m.insert(&format!("catalog-outboards/{hash}"), "outboard");
        put(
            m,
            &format!("catalog-indexes/{hash}"),
            index_record(owner, &[]),
        );
        hash
    }

    fn envelope_request(m: &MemObjects, hash: &str, owner: &str, superseded_at: i64) {
        put(
            m,
            &envelope_key(hash),
            EnvelopeRequest {
                hash: hash.into(),
                owner: Some(owner.into()),
                superseded_at,
                source: Source::Transition,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
    }

    fn catalog_block(m: &MemObjects, sub: &str) {
        put(
            m,
            &format!("moderation/catalog-blocks/{sub}"),
            json!({"subject": sub, "reason": "r", "by": "op", "at": 1}),
        );
    }

    fn suspend(m: &MemObjects, sub: &str) {
        put(
            m,
            &format!("moderation/suspensions/{sub}"),
            json!({"subject": sub, "reason": "r", "hideCatalog": false, "by": "op", "at": 1}),
        );
    }

    fn lift_suspension(m: &MemObjects, sub: &str) {
        put(
            m,
            &format!("moderation/suspensions/{sub}"),
            json!({"subject": sub, "reason": "r", "hideCatalog": false, "by": "op", "at": 1,
                   "liftedAt": 2}),
        );
    }

    /// `request-deletion --all`'s preconditions: a catalog block and a
    /// suspension.
    fn block_and_suspend(m: &MemObjects, sub: &str) {
        catalog_block(m, sub);
        suspend(m, sub);
    }

    fn subject_request(m: &MemObjects, sub: &str) {
        put(
            m,
            &subject_key(sub),
            SubjectRequest {
                subject: sub.into(),
                requested_at: NOW,
                reason: "account closed".into(),
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
    }

    /// A publish as the node stores it: its transition key, and the
    /// `base` the next publish names.
    struct Published {
        key: String,
        base: TransitionBase,
    }

    /// `sub`'s publish `seq` of envelope `doc` listing `payloads`, at
    /// `at`, over `base`: its index record, `/2` pointer and transition.
    #[allow(clippy::too_many_arguments)]
    fn publish(
        m: &MemObjects,
        sub: &str,
        seq: u64,
        doc: &[u8],
        payloads: &[&str],
        base: Option<&Published>,
        at: i64,
        dropped: &[&str],
        added: &[&str],
    ) -> Published {
        let index_hash = publish_2(m, sub, seq, doc, payloads);
        let pointer = hex::encode(Sha256::digest(pointer_bytes(
            sub,
            seq,
            doc,
            Some(&index_hash),
        )));
        let key = transition_key(sub, &transition_name(seq, &pointer));
        let strings = |hashes: &[&str]| hashes.iter().map(|s| s.to_string()).collect();
        put(
            m,
            &key,
            Transition {
                subject: sub.into(),
                seq,
                catalog_hash: catalog(doc),
                pointer: pointer.clone(),
                base: base.map(|b| b.base.clone()),
                at,
                dropped: strings(dropped),
                added: strings(added),
            },
        );
        Published {
            key,
            base: TransitionBase {
                seq,
                catalog_hash: catalog(doc),
                pointer,
            },
        }
    }

    /// `U` listed recording `hash` (publish 1, envelope `doc-1`) and
    /// dropped it a grace period ago (publish 2, `doc-2`): once folded,
    /// the recording and envelope `doc-1` are due.
    fn dropped(m: &MemObjects, hash: &str) -> [Published; 2] {
        pushed(m, hash, U);
        let first = publish(
            m,
            U,
            1,
            b"doc-1",
            &[hash],
            None,
            NOW - 2 * GRACE,
            &[],
            &[hash],
        );
        let second = publish(
            m,
            U,
            2,
            b"doc-2",
            &[],
            Some(&first),
            NOW - GRACE,
            &[hash],
            &[],
        );
        [first, second]
    }

    fn has(report: &Report, line: &str) -> bool {
        report.lines.iter().any(|l| l == line)
    }

    #[tokio::test]
    async fn a_dry_run_changes_nothing() {
        let m = bucket();
        let (p, q) = (h("a1"), h("a2"));
        // Folding writes a request and an envelope request, and deletes
        // two transitions.
        dropped(&m, &p);
        // A stored request, due.
        pushed(&m, &q, U);
        request(&m, U, &q, NOW - GRACE);
        // An envelope no pointer names: observing it writes a request.
        let e = envelope(&m, U, b"doc-0");
        let before = versions(&m).await;

        let report = sweep(&m, false, NOW).await.unwrap();
        assert!(
            has(&report, &format!("would delete recording {p}")),
            "{report}"
        );
        assert!(
            has(&report, &format!("would delete recording {q}")),
            "{report}"
        );
        assert!(
            has(
                &report,
                &format!("would delete envelope {}", catalog(b"doc-1"))
            ),
            "{report}"
        );
        assert!(
            has(&report, &format!("kept envelope {e}: observed")),
            "{report}"
        );
        assert_eq!(
            report.to_string().lines().last(),
            Some("3 would delete, 0 would close, 1 kept, 0 deferred, 0 failed")
        );
        assert_eq!(report.failures, 0);
        assert_eq!(versions(&m).await, before, "every object and version");
        assert!(m.deletes().is_empty());
    }

    #[tokio::test]
    async fn a_due_recording_loses_every_version_in_order() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        assert_eq!(m.deletes(), recording_keys(&p));
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Deleted);
        assert_eq!(r.deleted_at, Some(NOW));
        assert_eq!(r.requested_at, NOW - GRACE, "otherwise unchanged");
    }

    #[tokio::test]
    async fn a_due_envelope_is_deleted() {
        let m = bucket();
        publish_2(&m, U, 2, b"doc-2", &[]);
        let e = envelope(&m, U, b"doc-1");
        envelope_request(&m, &e, U, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted envelope {e}")), "{report}");
        assert_eq!(report.failures, 0);
        assert_eq!(m.deletes(), envelope_keys(&e));
        for key in envelope_keys(&e) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
        assert_eq!(r.state, State::Deleted);
        assert_eq!(r.deleted_at, Some(NOW));
        // The current envelope stays.
        assert!(!gone(&m, &format!("catalog-indexes/{}", catalog(b"doc-2"))).await);
    }

    #[tokio::test]
    async fn a_due_subject_loses_its_pointers() {
        let m = bucket();
        // Both pointer keys of `U`, and another account's.
        publish_2(&m, &arkavo(U), 1, b"doc-a", &[]);
        publish_2(&m, U, 1, b"doc-b", &[]);
        publish_2(&m, U2, 1, b"doc-c", &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted subject {U}")), "{report}");
        assert_eq!(report.failures, 0);
        let (bare, prefixed) = (
            format!("catalog-pointers/{U}"),
            format!("catalog-pointers/{}", arkavo(U)),
        );
        assert_eq!(m.deletes(), [bare.clone(), prefixed.clone()]);
        assert!(gone(&m, &bare).await && gone(&m, &prefixed).await);
        assert!(!gone(&m, &format!("catalog-pointers/{U2}")).await);
        let r: SubjectRequest = record(&m, &subject_key(U)).await;
        assert_eq!(r.state, State::Deleted);
        assert_eq!(r.deleted_at, Some(NOW));
    }

    /// A transition of `sub` no pointer reaches (no pointer's digest is
    /// its `pointer`), made at `at` and stored at the bucket's clock: a
    /// publish in flight, or one that lost the pointer race. Returns its
    /// key.
    fn orphan(m: &MemObjects, sub: &str, seq: u64, at: i64) -> String {
        let t = Transition {
            subject: sub.into(),
            seq,
            catalog_hash: h("c0"),
            pointer: h("ee"),
            base: None,
            at,
            dropped: vec![],
            added: vec![h("a9")],
        };
        let key = transition_key(sub, &transition_name(seq, &t.pointer));
        put(m, &key, t);
        key
    }

    /// Deleting a subject deletes its publish history too: every version
    /// of every transition under either key, after its pointers. Those the
    /// fold folded are gone by then; these are what it kept (here,
    /// publishes in flight). Another account's stay, one whose subject
    /// only starts with this one's included.
    #[tokio::test]
    async fn a_deleted_subject_loses_its_transitions() {
        let m = bucket();
        publish_2(&m, &arkavo(U), 1, b"doc-a", &[]);
        publish_2(&m, U, 1, b"doc-b", &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        let bare = orphan(&m, U, 2, NOW - 10);
        // Written twice: every version goes.
        orphan(&m, U, 2, NOW - 10);
        let prefixed = orphan(&m, &arkavo(U), 2, NOW - 10);
        let others = [
            orphan(&m, U2, 1, NOW - 10),
            orphan(&m, &format!("{U}x"), 1, NOW - 10),
        ];

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted subject {U}")), "{report}");
        assert_eq!(report.failures, 0, "{report}");
        assert_eq!(
            m.deletes(),
            [
                format!("catalog-pointers/{U}"),
                format!("catalog-pointers/{}", arkavo(U)),
                bare.clone(),
                prefixed.clone(),
            ],
            "pointers first"
        );
        assert!(gone(&m, &bare).await && gone(&m, &prefixed).await);
        for key in &others {
            assert!(m.get(key).await.unwrap().is_some(), "{key}");
        }
        // Not reported kept: they went with the subject.
        let kept: Vec<&String> = report
            .lines
            .iter()
            .filter(|l| l.starts_with("kept transition "))
            .collect();
        assert_eq!(kept.len(), 2, "{report}");
        assert!(
            kept.iter()
                .all(|l| !l.contains(U) || l.contains(&format!("{U}x/"))),
            "{report}"
        );
        snapshot::read(&m).await.unwrap();
    }

    /// A dry run reports none of a subject it would delete as kept either.
    #[tokio::test]
    async fn a_dry_run_reports_a_deleted_subjects_transitions_as_going() {
        let m = bucket();
        publish_2(&m, U, 1, b"doc-b", &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        orphan(&m, U, 2, NOW - 10);
        let other = orphan(&m, U2, 1, NOW - 10);
        let before = versions(&m).await;

        let report = sweep(&m, false, NOW).await.unwrap();
        assert!(
            has(&report, &format!("would delete subject {U}")),
            "{report}"
        );
        let kept: Vec<&String> = report
            .lines
            .iter()
            .filter(|l| l.starts_with("kept transition "))
            .collect();
        let name = other.strip_prefix(TRANSITIONS).unwrap();
        assert_eq!(
            kept,
            [&format!("kept transition {name}: younger than grace")],
            "{report}"
        );
        assert_eq!(versions(&m).await, before);
    }

    /// The report's `kept transition` lines of `sub`.
    fn kept_transitions(report: &Report, sub: &str) -> Vec<String> {
        let prefix = format!("kept transition {sub}/");
        report
            .lines
            .iter()
            .filter(|l| l.starts_with(&prefix))
            .cloned()
            .collect()
    }

    /// A transition delete that fails fails the subject, after its
    /// pointers: the next run takes the subject again, with no pointer
    /// left, and deletes the rest. Meanwhile the report lists exactly the
    /// transitions that survived as kept: not the one deleted before the
    /// failure.
    #[tokio::test]
    async fn a_failed_transition_delete_is_retried() {
        let m = bucket();
        publish_2(&m, U, 1, b"doc-b", &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        let first = orphan(&m, U, 2, NOW - 10);
        let t = orphan(&m, U, 3, NOW - 10);
        m.fail_on(&t, Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&format!("failed subject {U}: "))),
            "{report}"
        );
        let name = t.strip_prefix(TRANSITIONS).unwrap();
        assert_eq!(
            kept_transitions(&report, U),
            [format!("kept transition {name}: younger than grace")],
            "{report}"
        );
        assert!(gone(&m, &format!("catalog-pointers/{U}")).await);
        assert!(gone(&m, &first).await);
        assert!(m.get(&t).await.unwrap().is_some());
        let r: SubjectRequest = record(&m, &subject_key(U)).await;
        assert_eq!(r.state, State::Pending);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted subject {U}")), "{report}");
        assert_eq!(report.failures, 0, "{report}");
        assert!(gone(&m, &t).await);
        let r: SubjectRequest = record(&m, &subject_key(U)).await;
        assert_eq!(r.state, State::Deleted);
    }

    /// A subject whose delete fails at its first pointer deletes none of
    /// its transitions, and the report lists each as kept.
    #[tokio::test]
    async fn a_subject_failed_at_its_pointer_reports_its_transitions_kept() {
        let m = bucket();
        publish_2(&m, U, 1, b"doc-b", &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        let transitions = [
            orphan(&m, U, 2, NOW - 10),
            orphan(&m, &arkavo(U), 3, NOW - 10),
        ];
        m.fail_on(&format!("catalog-pointers/{U}"), Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&format!("failed subject {U}: "))),
            "{report}"
        );
        let mut kept = kept_transitions(&report, U);
        kept.extend(kept_transitions(&report, &arkavo(U)));
        kept.sort();
        let mut want: Vec<String> = transitions
            .iter()
            .map(|key| {
                let name = key.strip_prefix(TRANSITIONS).unwrap();
                format!("kept transition {name}: younger than grace")
            })
            .collect();
        want.sort();
        assert_eq!(kept, want, "{report}");
        for key in &transitions {
            assert!(m.get(key).await.unwrap().is_some(), "{key}");
        }
    }

    /// A transition written after its subject was deleted (a publish in
    /// flight, under either key) is lost: the next run deletes it unfolded
    /// and reports it, young or not (one made before the delete, older
    /// than grace by its `at`, landed after it). Another account's
    /// transition no pointer reaches, with no tombstone, is still kept.
    #[tokio::test]
    async fn a_late_transition_of_a_deleted_subject_is_deleted() {
        let m = bucket();
        let deleted_at = NOW - GRACE;
        m.set_now(deleted_at);
        put(
            &m,
            &subject_key(U),
            SubjectRequest {
                subject: U.into(),
                requested_at: deleted_at - 10,
                reason: "account closed".into(),
                state: State::Deleted,
                deleted_at: Some(deleted_at),
                account_deleted: false,
            },
        );
        block_and_suspend(&m, U);
        m.set_now(deleted_at + 10);
        let late = [
            orphan(&m, U, 2, deleted_at + 10),
            orphan(&m, &arkavo(U), 2, NOW - 10),
            orphan(&m, U, 3, deleted_at - 10),
        ];
        let other = orphan(&m, U2, 1, deleted_at - GRACE);
        m.set_now(NOW);

        let report = sweep(&m, true, NOW).await.unwrap();
        for key in &late {
            let name = key.strip_prefix(TRANSITIONS).unwrap();
            assert!(
                has(
                    &report,
                    &format!("deleted transition {name}: lost its publish")
                ),
                "{report}"
            );
            assert!(gone(&m, key).await, "{key}");
        }
        let name = other.strip_prefix(TRANSITIONS).unwrap();
        assert!(
            has(&report, &format!("kept transition {name}: no pointer")),
            "{report}"
        );
        assert!(m.get(&other).await.unwrap().is_some());
        // Its tombstone verifies as before: transitions are no objects of
        // it.
        assert!(has(&report, &format!("verified subject {U}")), "{report}");
        assert_eq!(report.failures, 0, "{report}");
    }

    /// `--all`'s preconditions are re-checked at each item's fresh read,
    /// the suspension as the catalog block: lifted after the first read,
    /// the subject and its scope-`subject` recording are kept, and the
    /// recording its pointer lists stays listed. So do its transitions, and
    /// the report says so.
    #[tokio::test]
    async fn a_suspension_lifted_after_the_first_read_keeps_the_subject() {
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        let t = publish(&m, U, 1, b"doc-u", &[&p], None, NOW - 10, &[], &[&p]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        put(
            &m,
            &operator_key(U, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW,
                reason: "account closed".into(),
                scope: Scope::Subject,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
        // A publish in flight, which the fold keeps.
        let kept = orphan(&m, U, 2, NOW - 10);
        // Once the run has decided (it folds `t` first), the operator lifts
        // the suspension.
        m.on_before_delete(&t.key, |m| lift_suspension(m, U));

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("kept subject {U}: suspension lifted")),
            "{report}"
        );
        assert!(
            has(&report, &format!("kept recording {p}: suspension lifted")),
            "{report}"
        );
        assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
        assert!(
            m.get(&format!("catalog-pointers/{U}"))
                .await
                .unwrap()
                .is_some()
        );
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        let r: SubjectRequest = record(&m, &subject_key(U)).await;
        assert_eq!(r.state, State::Pending);
        let r: OperatorRequest = record(&m, &operator_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
        assert!(m.get(&kept).await.unwrap().is_some());
        let name = kept.strip_prefix(TRANSITIONS).unwrap();
        assert!(
            has(
                &report,
                &format!("kept transition {name}: younger than grace")
            ),
            "{report}"
        );
    }

    #[tokio::test]
    async fn a_relisted_recording_is_dropped_at_the_recheck() {
        let m = bucket();
        let p = h("a1");
        let [_, second] = dropped(&m, &p);
        // Once the run has decided, another catalog lists it.
        let listed = p.clone();
        m.on_before_delete(&second.key, move |m| {
            publish_2(m, U2, 1, b"other", &[&listed]);
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("kept recording {p}: still listed")),
            "{report}"
        );
        for key in recording_keys(&p) {
            assert!(!m.deletes().contains(&key), "{key}");
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
    }

    #[tokio::test]
    async fn a_moved_pointer_defers_the_item() {
        let m = bucket();
        let p = h("a1");
        let [_, second] = dropped(&m, &p);
        // Once the run has decided, `U` publishes again.
        m.on_before_delete(&second.key, |m| {
            publish_2(m, U, 3, b"doc-3", &[]);
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("deferred recording {p}: catalog changed")),
            "{report}"
        );
        assert!(
            has(
                &report,
                &format!("deferred envelope {}: catalog changed", catalog(b"doc-1"))
            ),
            "its owner's catalog moved too: {report}"
        );
        assert_eq!(report.deferred, 2);
        assert_eq!(report.failures, 0);
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
    }

    #[tokio::test]
    async fn a_failed_delete_leaves_the_item_pending() {
        let m = bucket();
        let (p, q) = (h("a1"), h("a2"));
        for hash in [&p, &q] {
            pushed(&m, hash, U);
            request(&m, U, hash, NOW - GRACE);
        }
        m.fail_on(&format!("outboards/{p}"), Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1);
        let failed = format!("failed recording {p}: ");
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&failed) && l.contains(&format!("outboards/{p}"))),
            "{report}"
        );
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
        assert!(m.get(&format!("manifests/{p}")).await.unwrap().is_some());

        // The run went on to the next item.
        assert!(has(&report, &format!("deleted recording {q}")), "{report}");
        let r: RecordingRequest = record(&m, &recording_key(U, &q)).await;
        assert_eq!(r.state, State::Deleted);
        assert_eq!(
            report.to_string().lines().last(),
            Some("1 deleted, 0 closed, 0 kept, 0 deferred, 1 failed")
        );
    }

    #[tokio::test]
    async fn an_unreadable_record_aborts_before_any_write() {
        let m = bucket();
        dropped(&m, &h("a1"));
        pushed(&m, &h("a2"), U);
        request(&m, U, &h("a2"), NOW - GRACE);
        let garbage = "deletion-requests/subjects/u9";
        m.insert(garbage, "not json");
        let before = versions(&m).await;

        let Aborted { report, error } = sweep(&m, true, NOW).await.unwrap_err();
        assert!(format!("{error:#}").contains(garbage), "{error:#}");
        assert_eq!(
            report,
            Report {
                dry_run: false,
                ..Report::default()
            },
            "an empty report"
        );
        assert_eq!(versions(&m).await, before);
        assert!(m.deletes().is_empty());
    }

    /// The document's owner is read before anything is written, so a
    /// failed read of it aborts with nothing written either.
    #[tokio::test]
    async fn an_unreadable_document_owner_aborts_before_any_write() {
        let m = bucket();
        dropped(&m, &h("a1"));
        let e = envelope(&m, U, b"doc-0");
        m.fail_on(&format!("catalog-documents/{e}"), Op::Get);
        let before = versions(&m).await;

        assert!(sweep(&m, true, NOW).await.is_err());
        assert_eq!(versions(&m).await, before);
        assert!(m.deletes().is_empty());
    }

    #[tokio::test]
    async fn transitions_are_deleted_only_after_their_requests_are_written() {
        let m = bucket();
        let p = h("a1");
        let [first, second] = dropped(&m, &p);
        m.fail_on(&recording_key(U, &p), Op::Put);

        let Aborted { report, error } = sweep(&m, true, NOW).await.unwrap_err();
        assert!(
            format!("{error:#}").contains(&recording_key(U, &p)),
            "{error:#}"
        );
        assert!(report.lines.is_empty(), "{report}");
        for t in [first, second] {
            assert!(m.get(&t.key).await.unwrap().is_some(), "{}", t.key);
        }
        assert!(m.deletes().is_empty());
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
    }

    /// The fold's writes, in order: changed requests, then the cancelled
    /// ones deleted, then the folded transitions oldest first, then the
    /// lost ones. Unreachable transitions it keeps are reported.
    #[tokio::test]
    async fn the_fold_is_written_then_its_transitions_deleted() {
        let m = bucket();
        let (p, r) = (h("a1"), h("a3"));
        // A stored request for `r`, which publish 2 lists again.
        request(&m, U, &r, NOW - 500);
        let first = publish(&m, U, 1, b"doc-1", &[&p], None, NOW - 100, &[], &[&p]);
        let second = publish(
            &m,
            U,
            2,
            b"doc-2",
            &[&r],
            Some(&first),
            NOW - 50,
            &[&p],
            &[&r],
        );
        // A publish of `U` that lost the pointer race, older than grace...
        let lost = Transition {
            subject: U.into(),
            seq: 2,
            catalog_hash: catalog(b"lost"),
            pointer: h("ee"),
            base: Some(first.base.clone()),
            at: NOW - 2 * GRACE,
            dropped: vec![p.clone()],
            added: vec![],
        };
        let lost_key = transition_key(U, &transition_name(2, &h("ee")));
        put(&m, &lost_key, &lost);
        // ...and one that may still be in flight.
        let young_name = transition_name(3, &h("ef"));
        let young_key = transition_key(U, &young_name);
        put(
            &m,
            &young_key,
            Transition {
                seq: 3,
                pointer: h("ef"),
                at: NOW,
                ..lost
            },
        );

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        assert_eq!(
            m.deletes(),
            [recording_key(U, &r), first.key, second.key, lost_key]
        );
        assert!(gone(&m, &recording_key(U, &r)).await);
        assert!(m.get(&young_key).await.unwrap().is_some());
        let dropped: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(
            dropped,
            RecordingRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW - 50,
                seq: 2,
                state: State::Pending,
                deleted_at: None,
            }
        );
        let superseded: EnvelopeRequest = record(&m, &envelope_key(&catalog(b"doc-1"))).await;
        assert_eq!(
            superseded,
            EnvelopeRequest {
                hash: catalog(b"doc-1"),
                owner: Some(U.into()),
                superseded_at: NOW - 50,
                source: Source::Transition,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            }
        );
        assert!(
            has(&report, &format!("kept recording {U}/{p}: within grace")),
            "{report}"
        );
        assert!(
            has(
                &report,
                &format!("kept transition {U}/{young_name}: younger than grace")
            ),
            "{report}"
        );
        assert!(
            has(
                &report,
                &format!(
                    "deleted transition {U}/{}: lost its publish",
                    transition_name(2, &h("ee"))
                )
            ),
            "{report}"
        );
    }

    #[tokio::test]
    async fn an_observed_envelope_takes_its_documents_owner() {
        let m = bucket();
        let e1 = envelope(&m, &arkavo(U), b"doc-1");
        // Only an outboard left: no document to name an owner.
        let e2 = h("e2");
        m.insert(&format!("catalog-outboards/{e2}"), "outboard");

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        let observed = |hash: &str, owner: Option<&str>| EnvelopeRequest {
            hash: hash.into(),
            owner: owner.map(str::to_string),
            superseded_at: NOW,
            source: Source::Observed,
            state: State::Pending,
            deleted_at: None,
            account_deleted: false,
        };
        assert_eq!(
            record::<EnvelopeRequest>(&m, &envelope_key(&e1)).await,
            observed(&e1, Some(U)),
            "canonical"
        );
        assert_eq!(
            record::<EnvelopeRequest>(&m, &envelope_key(&e2)).await,
            observed(&e2, None)
        );
    }

    /// An envelope no request tracks is reported `observed`. A dry run
    /// writes no request, so its grace doesn't start: every dry run
    /// observes it again, now. The first `--delete` run records it, and
    /// its grace runs from that run.
    #[tokio::test]
    async fn only_a_delete_run_starts_an_observed_envelopes_grace() {
        let m = bucket();
        let e = envelope(&m, U, b"doc-0");
        let observed = format!("kept envelope {e}: observed");
        for at in [NOW, NOW + GRACE] {
            let report = sweep(&m, false, at).await.unwrap();
            assert_eq!(report.lines, std::slice::from_ref(&observed), "{report}");
        }
        assert!(m.get(&envelope_key(&e)).await.unwrap().is_none());

        let at = NOW + GRACE;
        let report = sweep(&m, true, at).await.unwrap();
        assert_eq!(report.lines, std::slice::from_ref(&observed), "{report}");
        let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
        assert_eq!((r.superseded_at, r.source), (at, Source::Observed));

        let report = sweep(&m, false, at + GRACE - 1).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("kept envelope {e}: within grace")],
            "{report}"
        );
        let report = sweep(&m, false, at + GRACE).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("would delete envelope {e}")],
            "{report}"
        );
    }

    /// The routine leftover of a publish whose writes stopped after its
    /// index record and transition: no document, outboard or pointer. The
    /// fold keeps its transition, which no pointer reaches. Its envelope is
    /// observed as untracked with no owner of its own (no document to name
    /// one), its owner is its index record's, and it is deleted once its
    /// grace has passed. Nothing aborts.
    #[tokio::test]
    async fn an_index_record_left_alone_is_deleted_after_grace() {
        let m = bucket();
        let base_index = publish_2(&m, U, 1, b"doc-u", &[]);
        let e = catalog(b"doc-left");
        put(
            &m,
            &format!("catalog-indexes/{e}"),
            index_record(&arkavo(U), &[]),
        );
        // Its transition: seq 2 over `U`'s stored seq 1.
        let digest = |seq, doc: &[u8], index: &str| {
            hex::encode(Sha256::digest(pointer_bytes(U, seq, doc, Some(index))))
        };
        let left_index = crate::creator_catalog::index_hash(&[]);
        let pointer = digest(2, b"doc-left", &left_index);
        let name = transition_name(2, &pointer);
        put(
            &m,
            &transition_key(U, &name),
            Transition {
                subject: U.into(),
                seq: 2,
                catalog_hash: e.clone(),
                pointer,
                base: Some(TransitionBase {
                    seq: 1,
                    catalog_hash: catalog(b"doc-u"),
                    pointer: digest(1, b"doc-u", &base_index),
                }),
                at: NOW,
                dropped: vec![],
                added: vec![],
            },
        );
        let kept_transition = |why: &str| format!("kept transition {U}/{name}: {why}");

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        assert!(
            has(&report, &kept_transition("younger than grace")),
            "{report}"
        );
        assert!(
            has(&report, &format!("kept envelope {e}: observed")),
            "{report}"
        );
        let observed: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
        assert_eq!(
            observed,
            EnvelopeRequest {
                hash: e.clone(),
                owner: None,
                superseded_at: NOW,
                source: Source::Observed,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            }
        );

        // A grace later: due, its owner the index record's (canonical). An
        // unknown owner would keep it ("unknown owner").
        let later = NOW + GRACE;
        m.set_now(later);
        let report = sweep(&m, true, later).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        assert!(
            has(&report, &kept_transition("seq above the current pointer")),
            "{report}"
        );
        assert!(m.get(&transition_key(U, &name)).await.unwrap().is_some());
        assert!(has(&report, &format!("deleted envelope {e}")), "{report}");
        assert_eq!(m.deletes(), envelope_keys(&e));
        assert!(gone(&m, &format!("catalog-indexes/{e}")).await);
        let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(later)));
        // The current envelope's index record stays.
        assert!(!gone(&m, &format!("catalog-indexes/{}", catalog(b"doc-u"))).await);
        snapshot::read(&m).await.unwrap();
    }

    /// A subject's pointers go first, then recordings, then envelopes.
    /// Deleting the subject's own pointers is no catalog change: its
    /// recordings and envelopes are deleted in the same run.
    #[tokio::test]
    async fn items_go_subject_then_recording_then_envelope() {
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        publish_2(&m, U, 1, b"doc-u", &[&p]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        put(
            &m,
            &operator_key(U, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW,
                reason: "account closed".into(),
                scope: Scope::Subject,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
        let e = envelope(&m, U, b"doc-old");
        envelope_request(&m, &e, U, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        assert_eq!(report.deferred, 0, "{report}");
        let mut expected = vec![format!("catalog-pointers/{U}")];
        expected.extend(recording_keys(&p));
        expected.extend(envelope_keys(&e));
        assert_eq!(m.deletes(), expected);
        let lines: Vec<&str> = report
            .lines
            .iter()
            .map(String::as_str)
            .filter(|l| l.starts_with("deleted "))
            .collect();
        assert_eq!(
            lines,
            [
                format!("deleted subject {U}"),
                format!("deleted recording {p}"),
                format!("deleted envelope {e}"),
            ]
        );
        let r: OperatorRequest = record(&m, &operator_key(U, &p)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(NOW)));
    }

    /// A subject whose pointer delete fails keeps the envelope that pointer
    /// names, though that envelope is due in the same run (its pointer is in
    /// `S`, so not in `C`): deleting the index record of a live `/2` pointer
    /// would make every later strict read fail. The next run retries the
    /// subject first.
    #[tokio::test]
    async fn an_envelope_a_pointer_still_names_is_kept() {
        let m = bucket();
        publish_2(&m, U, 1, b"doc-u", &[]);
        let e = catalog(b"doc-u");
        m.insert_with_owner(&format!("catalog-documents/{e}"), "doc-u", U);
        m.insert(&format!("catalog-outboards/{e}"), "outboard");
        block_and_suspend(&m, U);
        subject_request(&m, U);
        // Observed on an earlier run, a grace period ago.
        put(
            &m,
            &envelope_key(&e),
            EnvelopeRequest {
                hash: e.clone(),
                owner: Some(U.into()),
                superseded_at: NOW - GRACE,
                source: Source::Observed,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
        let pointer = format!("catalog-pointers/{U}");
        m.fail_on(&pointer, Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        let failed = report
            .lines
            .iter()
            .position(|l| l.starts_with(&format!("failed subject {U}: ")))
            .unwrap_or_else(|| panic!("{report}"));
        let kept = report
            .lines
            .iter()
            .position(|l| *l == format!("kept envelope {e}: a pointer still names it"))
            .unwrap_or_else(|| panic!("{report}"));
        assert!(failed < kept, "{report}");
        assert_eq!(report.failures, 1);
        assert_eq!(report.deleted, 0, "{report}");
        for key in envelope_keys(&e) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        assert!(m.get(&pointer).await.unwrap().is_some());
        let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
        assert_eq!(r.state, State::Pending);
        snapshot::read(&m).await.unwrap();
    }

    /// A request past its grace for an envelope a stored pointer names (in
    /// `C`) deletes nothing of it: not its document, outboard or index
    /// record. The node's `GET` and `PUT` each read a pointer whose catalog
    /// has no index record as one from before envelopes, on their own
    /// paths, so they agree only while no current envelope loses its index
    /// record. Both a `/2` pointer and one from before envelopes.
    #[tokio::test]
    async fn a_due_request_for_a_current_envelope_deletes_nothing() {
        let m = bucket();
        // `U`'s `/2` catalog: its index record, pointer, document, outboard.
        publish_2(&m, U, 1, b"doc-u", &[]);
        let e = catalog(b"doc-u");
        m.insert_with_owner(&format!("catalog-documents/{e}"), "doc-u", U);
        m.insert(&format!("catalog-outboards/{e}"), "outboard");
        // `U2`'s pointer from before envelopes: no index record.
        let old = catalog(b"doc-old");
        m.insert(
            &format!("{POINTERS}{U2}"),
            serde_json::to_vec(&bundle(U2, 3, b"doc-old", None)).unwrap(),
        );
        m.insert_with_owner(&format!("catalog-documents/{old}"), "doc-old", U2);
        envelope_request(&m, &e, U, NOW - GRACE);
        envelope_request(&m, &old, U2, NOW - GRACE);
        let before = versions(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        for hash in [&e, &old] {
            assert!(
                has(&report, &format!("kept envelope {hash}: still current")),
                "{report}"
            );
            let r: EnvelopeRequest = record(&m, &envelope_key(hash)).await;
            assert_eq!(r.state, State::Pending);
        }
        assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
        assert!(m.deletes().is_empty(), "{report}");
        assert_eq!(versions(&m).await, before, "every object and version");
        snapshot::read(&m).await.unwrap();
    }

    /// Deletion is per hash: a recording due under one request marks every
    /// pending request for it deleted, of any subject, due on its own or
    /// not. The block that made it due is kept.
    #[tokio::test]
    async fn a_deleted_recording_marks_every_request_for_it() {
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        // Within grace on its own.
        request(&m, U, &p, NOW);
        let block = format!("moderation/blocks/{p}");
        put(
            &m,
            &block,
            json!({"hash": p, "reason": "r", "by": "op", "at": 1}),
        );
        put(
            &m,
            &operator_key(U2, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U2.into(),
                requested_at: NOW,
                reason: "court order".into(),
                scope: Scope::Hash,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        assert_eq!(m.deletes(), recording_keys(&p));
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(NOW)));
        let r: OperatorRequest = record(&m, &operator_key(U2, &p)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(NOW)));
        assert!(m.get(&block).await.unwrap().is_some(), "the block stays");
    }

    /// Spec 3.4 step 8: a recording deleted while a catalog lists it is
    /// reported, not acted on.
    #[tokio::test]
    async fn a_deleted_recording_listed_again_is_reported() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        // Listed after its re-check, just before its delete.
        let listed = p.clone();
        m.on_before_delete(&format!("blobs/{p}"), move |m| {
            publish_2(m, U2, 1, b"other", &[&listed]);
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted recording {p}")), "{report}");
        assert!(
            has(&report, &format!("deleted recording {p} is listed again")),
            "{report}"
        );
        assert_eq!(report.failures, 0);
    }

    #[tokio::test]
    async fn a_failed_recheck_aborts() {
        let m = bucket();
        let p = h("a1");
        let [_, second] = dropped(&m, &p);
        let key = recording_key(U, &p);
        m.on_before_delete(&second.key, move |m| m.fail_on(&key, Op::Get));

        let Aborted { error, .. } = sweep(&m, true, NOW).await.unwrap_err();
        assert!(
            format!("{error:#}").contains(&recording_key(U, &p)),
            "{error:#}"
        );
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
    }

    /// A run that aborts part way still reports what it did: here the
    /// re-check of the second item fails after the first was deleted.
    #[tokio::test]
    async fn an_abort_keeps_the_lines_of_what_it_did() {
        let m = bucket();
        let (p, q) = (h("a1"), h("a2"));
        for hash in [&p, &q] {
            pushed(&m, hash, U);
            request(&m, U, hash, NOW - GRACE);
        }
        let key = recording_key(U, &q);
        m.on_before_delete(&format!("blobs/{p}"), move |m| m.fail_on(&key, Op::Get));

        let Aborted { report, error } = sweep(&m, true, NOW).await.unwrap_err();
        assert_eq!(report.lines, [format!("deleted recording {p}")], "{report}");
        assert_eq!(report.deleted, 1);
        assert!(
            format!("{error:#}").contains(&recording_key(U, &q)),
            "{error:#}"
        );
        for key in recording_keys(&q) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &q)).await;
        assert_eq!(r.state, State::Pending);
    }

    /// The final read (spec 3.4 step 8) comes after every delete: a failed
    /// one is a failure of the run, not an abort.
    #[tokio::test]
    async fn a_failed_final_read_is_a_failure() {
        let m = bucket();
        let (p, q) = (h("a1"), h("a2"));
        // A clean tombstone, verified; just before its removal, the next
        // read of a request fails.
        m.set_now(NOW - VERIFY_AFTER);
        put(
            &m,
            &recording_key(U, &p),
            RecordingRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW - 2 * GRACE,
                seq: 1,
                state: State::Deleted,
                deleted_at: Some(NOW - VERIFY_AFTER),
            },
        );
        m.set_now(NOW);
        request(&m, U, &q, NOW);
        let key = recording_key(U, &q);
        m.on_before_delete(&recording_key(U, &p), move |m| m.fail_on(&key, Op::Get));

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        let failed = "failed final read: ";
        let line = report
            .lines
            .iter()
            .find(|l| l.starts_with(failed))
            .unwrap_or_else(|| panic!("{report}"));
        assert!(line.contains(&recording_key(U, &q)), "{line}");
        assert!(has(&report, &format!("verified recording {p}")), "{report}");
        assert_eq!(
            report.to_string().lines().last(),
            Some("0 deleted, 0 closed, 1 kept, 0 deferred, 1 failed")
        );
    }

    /// A transition that lost its publish is deleted unfolded, with a line
    /// (not counted: it is no item).
    #[tokio::test]
    async fn a_lost_transition_is_reported() {
        let m = bucket();
        publish_2(&m, U, 2, b"doc-2", &[]);
        let name = transition_name(2, &h("ee"));
        put(
            &m,
            &transition_key(U, &name),
            Transition {
                subject: U.into(),
                seq: 2,
                catalog_hash: catalog(b"lost"),
                pointer: h("ee"),
                base: None,
                at: NOW - 2 * GRACE,
                dropped: vec![],
                added: vec![],
            },
        );

        let report = sweep(&m, false, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "would delete transition {U}/{name}: lost its publish\n\
                 0 would delete, 0 would close, 0 kept, 0 deferred, 0 failed"
            )
        );
        assert!(m.deletes().is_empty());

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "deleted transition {U}/{name}: lost its publish\n\
                 0 deleted, 0 closed, 0 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(m.deletes(), [transition_key(U, &name)]);
    }

    /// Every version outside `deletion-requests/`: what recordings and
    /// envelopes hold.
    async fn stored(m: &MemObjects) -> Vec<VersionInfo> {
        versions(m)
            .await
            .into_iter()
            .filter(|v| !v.key.starts_with("deletion-requests/"))
            .collect()
    }

    /// A drop's request left pending after its recording was deleted (the
    /// tombstone write failed) when the owner pushes the recording again,
    /// listed nowhere: the push restarts the grace from its own write, and
    /// a grace later, still unlisted, the push is deleted.
    #[tokio::test]
    async fn a_push_after_the_drop_restarts_a_stale_requests_grace() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.fail_on(&recording_key(U, &p), Op::Put);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);

        // The same account pushes it again.
        m.set_now(NOW + 10);
        recording(&m, &p, U);
        let push = stored(&m).await;

        m.set_now(NOW + 20);
        let report = sweep(&m, true, NOW + 20).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(stored(&m).await, push, "every version of the push");
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(
            (r.state, r.requested_at, r.seq),
            (State::Pending, NOW + 10, 1),
            "the grace restarts from the push"
        );
        assert_eq!(m.deletes(), recording_keys(&p));

        // Within the new grace: kept. A grace after the push: deleted.
        let report = sweep(&m, true, NOW + 20).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("kept recording {U}/{p}: within grace")],
            "{report}"
        );
        let later = NOW + 10 + GRACE;
        m.set_now(later);
        let report = sweep(&m, true, later).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(later)));
    }

    /// The same when the deletes stopped before the owner record: the push
    /// writes a new blob and manifest, and the old owner record stays.
    #[tokio::test]
    async fn a_push_after_a_partial_delete_restarts_the_grace() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        let owner = format!("moderation/publishers/{p}");
        m.fail_on(&owner, Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        assert!(gone(&m, &format!("blobs/{p}")).await);
        assert!(m.get(&owner).await.unwrap().is_some());

        m.set_now(NOW + 10);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.insert(&format!("blobs/{p}"), "blob");
        m.insert(&format!("manifests/{p}"), "{}");
        let push = stored(&m).await;

        m.set_now(NOW + 20);
        let report = sweep(&m, true, NOW + 20).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(stored(&m).await, push);
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW + 10));
    }

    /// A routine re-push while the blob is still stored writes only a new
    /// manifest (and outboard, which never counts): that too restarts the
    /// grace, and cancels nothing.
    #[tokio::test]
    async fn a_new_manifest_alone_restarts_the_grace() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.set_now(NOW - 50);
        m.insert(&format!("manifests/{p}"), "{}");
        m.set_now(NOW);
        let before = stored(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(stored(&m).await, before);
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - 50));

        let later = NOW - 50 + GRACE;
        m.set_now(later);
        let report = sweep(&m, true, later).await.unwrap();
        assert!(has(&report, &format!("deleted recording {p}")), "{report}");
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
    }

    /// Only a listing cancels a drop: a push restarts its grace, and a
    /// publish that lists the hash again then cancels the request.
    #[tokio::test]
    async fn a_listing_after_a_push_cancels_the_drop() {
        let m = bucket();
        let p = h("a1");
        let [_, second] = dropped(&m, &p);
        m.set_now(NOW - 100);
        recording(&m, &p, U);
        m.set_now(NOW);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("pushed again recording {p}")),
            "{report}"
        );
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - 100));

        publish(
            &m,
            U,
            3,
            b"doc-3",
            &[&p],
            Some(&second),
            NOW + 10,
            &[],
            &[&p],
        );
        m.set_now(NOW + 20);
        let report = sweep(&m, true, NOW + 20).await.unwrap();
        assert_eq!(report.failures, 0, "{report}");
        assert!(gone(&m, &recording_key(U, &p)).await, "cancelled: {report}");
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
    }

    /// A push moves `requestedAt` forward only, and the fold never moves it
    /// back: a drop folded later whose `at` is older (here from the
    /// subject's other pointer key) keeps the push's time.
    #[tokio::test]
    async fn the_fold_keeps_a_requested_at_a_push_moved() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.set_now(NOW - 100);
        recording(&m, &p, U);
        m.set_now(NOW);
        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("pushed again recording {p}")),
            "{report}"
        );

        publish(
            &m,
            &arkavo(U),
            1,
            b"doc-a",
            &[],
            None,
            NOW - 2000,
            &[&p],
            &[],
        );
        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("kept recording {U}/{p}: within grace")),
            "{report}"
        );
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - 100));
    }

    /// A push that lands during the item's fresh read, after the listing
    /// the delete would use, is judged all the same: the pushed objects are
    /// listed again after the read, and it restarts the grace.
    #[tokio::test]
    async fn a_push_during_the_fresh_read_restarts_the_grace() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        // Folded and deleted after the first read: it arms a write inside
        // the item's fresh read, a routine re-push.
        let t = publish(&m, U, 1, b"doc-u", &[], None, PUSHED_AT, &[], &[]);
        let (key, hash) = (recording_key(U, &p), p.clone());
        m.on_before_delete(&t.key, move |m| {
            m.on_before_get(&key, move |m| {
                m.insert(&format!("outboards/{hash}"), "outboard");
                m.insert(&format!("manifests/{hash}"), "{}");
            });
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("pushed again recording {p}")),
            "{report}"
        );
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW));
    }

    /// A subject's pointer version written during the item's fresh read,
    /// after its listing, survives the delete.
    #[tokio::test]
    async fn a_pointer_written_during_the_fresh_read_survives() {
        let m = bucket();
        let t = publish(&m, U, 1, b"doc-u", &[], None, NOW - 10, &[], &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        let pointer = format!("catalog-pointers/{U}");
        let body = m.get(&pointer).await.unwrap().unwrap();
        let listed = ids(&m, &pointer).await;
        let (key, again) = (subject_key(U), pointer.clone());
        m.on_before_delete(&t.key, move |m| {
            m.on_before_get(&key, move |m| m.insert(&again, body));
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted subject {U}")), "{report}");
        let left = ids(&m, &pointer).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(!listed.contains(&left[0]), "{left:?}");
        snapshot::read(&m).await.unwrap();
    }

    /// A subject's transition written during the item's fresh read, after
    /// its listing, survives the delete: the run deletes only the
    /// transitions it listed, as everything else, never one it lists
    /// later. One listed before goes.
    #[tokio::test]
    async fn a_transition_written_during_the_fresh_read_survives() {
        let m = bucket();
        let t = publish(&m, U, 1, b"doc-u", &[], None, NOW - 10, &[], &[]);
        block_and_suspend(&m, U);
        subject_request(&m, U);
        let listed = orphan(&m, U, 2, NOW - 10);
        let late = transition_key(U, &transition_name(3, &h("ee")));
        let key = subject_key(U);
        m.on_before_delete(&t.key, move |m| {
            m.on_before_get(&key, move |m| {
                orphan(m, U, 3, NOW);
            });
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted subject {U}")), "{report}");
        assert!(gone(&m, &listed).await, "{listed}");
        assert!(m.get(&late).await.unwrap().is_some(), "{late}");
        assert!(!m.deletes().contains(&late), "{:?}", m.deletes());
    }

    /// An envelope object's version written during the item's fresh read,
    /// after its listing, survives the delete.
    #[tokio::test]
    async fn an_envelope_object_written_during_the_fresh_read_survives() {
        let m = bucket();
        let t = publish(&m, U, 2, b"doc-2", &[], None, NOW - 10, &[], &[]);
        let e = envelope(&m, U, b"doc-1");
        envelope_request(&m, &e, U, NOW - GRACE);
        let document = format!("catalog-documents/{e}");
        let listed = ids(&m, &document).await;
        let (key, again) = (envelope_key(&e), document.clone());
        m.on_before_delete(&t.key, move |m| {
            m.on_before_get(&key, move |m| m.insert(&again, "doc-1"));
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted envelope {e}")), "{report}");
        let left = ids(&m, &document).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(!listed.contains(&left[0]), "{left:?}");
        for key in &envelope_keys(&e)[1..] {
            assert!(gone(&m, key).await, "{key}");
        }
    }

    /// The version IDs of exactly `key`.
    async fn ids(m: &MemObjects, key: &str) -> Vec<String> {
        m.list_versions(key)
            .await
            .unwrap()
            .into_iter()
            .filter(|v| v.key == key)
            .map(|v| v.version_id)
            .collect()
    }

    /// A delete marker listed with an item's versions is deleted with them.
    #[tokio::test]
    async fn a_listed_delete_marker_is_deleted() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        m.set_now(PUSHED_AT);
        m.delete_current(&format!("outboards/{p}"));
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted recording {p}")), "{report}");
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "no version or marker of {key}");
        }
    }

    /// An operator's scope-`hash` request deletes a recording pushed again
    /// after its owner's drop while the block stands, whatever the push.
    #[tokio::test]
    async fn a_scope_hash_request_still_deletes_a_push_again() {
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        put(
            &m,
            &format!("moderation/blocks/{p}"),
            json!({"hash": p, "reason": "r", "by": "op", "at": 1}),
        );
        put(
            &m,
            &operator_key(U2, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U2.into(),
                requested_at: NOW,
                reason: "court order".into(),
                scope: Scope::Hash,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Deleted);
        let r: OperatorRequest = record(&m, &operator_key(U2, &p)).await;
        assert_eq!(r.state, State::Deleted);
    }

    /// A recording whose pushed objects are no newer than the drop (up to
    /// its own second) is deleted, and its request becomes a tombstone. An
    /// outboard written since is no push: the node writes one itself.
    #[tokio::test]
    async fn a_push_before_the_drop_is_deleted() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        m.set_now(NOW - GRACE);
        m.insert(&format!("manifests/{p}"), "{}");
        m.set_now(NOW - 10);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(NOW)));
    }

    /// An item's delete removes exactly the versions listed before its
    /// re-check: one written after the listing (a push landing mid-delete)
    /// stays, for the tombstone's verification to judge.
    #[tokio::test]
    async fn a_version_written_after_the_listing_survives_the_delete() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        let blob = format!("blobs/{p}");
        let listed: Vec<String> = m
            .list_versions(&blob)
            .await
            .unwrap()
            .into_iter()
            .map(|v| v.version_id)
            .collect();
        let key = blob.clone();
        m.on_before_delete(&blob, move |m| m.insert(&key, "written meanwhile"));

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted recording {p}")), "{report}");
        let left = m.list_versions(&blob).await.unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(!listed.contains(&left[0].version_id), "{left:?}");
        assert_eq!(
            m.get(&blob).await.unwrap(),
            Some(Bytes::from_static(b"written meanwhile"))
        );
        for key in &recording_keys(&p)[1..] {
            assert!(gone(&m, key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Deleted);
    }

    /// A dry run reports a recording pushed again since its drop, and
    /// writes nothing.
    #[tokio::test]
    async fn a_dry_run_reports_a_push_again() {
        let m = bucket();
        let (p, q) = (h("a1"), h("a2"));
        // Pushed now, after its drop.
        recording(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        pushed(&m, &q, U);
        request(&m, U, &q, NOW - GRACE);
        let before = versions(&m).await;

        let report = sweep(&m, false, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\nwould delete recording {q}\n\
                 1 would delete, 0 would close, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(versions(&m).await, before, "its grace isn't restarted");
        assert!(m.deletes().is_empty());
    }

    /// The listing at an item's re-check is a read: one that fails aborts
    /// the run before the item loses anything.
    #[tokio::test]
    async fn a_failed_listing_aborts() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.fail_on(&format!("blobs/{p}"), Op::List);

        let Aborted { report, error } = sweep(&m, true, NOW).await.unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("blobs/{p}")),
            "{error:#}"
        );
        assert!(report.lines.is_empty(), "{report}");
        assert!(m.deletes().is_empty());
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
    }

    /// A push after the drop restarts only the owner's drop: an operator's
    /// scope-`subject` request still deletes the recording, and marks the
    /// drop's request deleted with it. One not due is left as it was.
    #[tokio::test]
    async fn an_operator_request_still_deletes_a_push_again() {
        let operator = |m: &MemObjects, p: &str| {
            put(
                m,
                &operator_key(U, p),
                OperatorRequest {
                    hash: p.into(),
                    subject: U.into(),
                    requested_at: NOW - GRACE,
                    reason: "account closed".into(),
                    scope: Scope::Subject,
                    state: State::Pending,
                    deleted_at: None,
                    account_deleted: false,
                },
            );
        };
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        operator(&m, &p);
        block_and_suspend(&m, U);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Deleted);
        let r: OperatorRequest = record(&m, &operator_key(U, &p)).await;
        assert_eq!(r.state, State::Deleted);

        // Without the catalog block, the operator's request isn't due.
        let m = bucket();
        recording(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        operator(&m, &p);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW));
        let r: OperatorRequest = record(&m, &operator_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - GRACE));
        assert!(m.deletes().is_empty());
    }

    /// A request left pending after its recording was deleted (the
    /// tombstone write failed), with nothing pushed since, is closed: with
    /// no object of the recording left, its record is deleted, deleting
    /// nothing else, and no tombstone starts a verification hour. So a new
    /// push by the requester within that hour is not deleted again as an
    /// in-flight write. A dry run reports it and writes nothing.
    #[tokio::test]
    async fn a_stale_request_with_nothing_left_is_closed() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.fail_on(&recording_key(U, &p), Op::Put);
        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        let mut deletes = m.deletes();

        let before = versions(&m).await;
        let report = sweep(&m, false, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "would close recording {p}\n\
                 0 would delete, 1 would close, 0 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(versions(&m).await, before);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("closed recording {p}\n0 deleted, 1 closed, 0 kept, 0 deferred, 0 failed")
        );
        deletes.push(recording_key(U, &p));
        assert_eq!(m.deletes(), deletes, "the request record only");
        assert!(gone(&m, &recording_key(U, &p)).await);

        // A new push by the same account, within the hour.
        m.set_now(NOW + 10);
        recording(&m, &p, U);
        let push = stored(&m).await;
        let at = NOW + VERIFY_AFTER + 20;
        m.set_now(at);
        let report = sweep(&m, true, at).await.unwrap();
        assert!(report.lines.is_empty(), "{report}");
        assert_eq!(stored(&m).await, push);
    }

    /// A crash after the fold wrote a request but before it deleted the
    /// transitions re-folds them next run, which may set the request
    /// pending again; that run deletes the transitions, then closes it
    /// again. It converges: nothing is left to set it again.
    #[tokio::test]
    async fn a_close_converges_after_a_refold() {
        let m = bucket();
        let p = h("a1");
        // Dropped a grace ago; no object of it left.
        let first = publish(&m, U, 1, b"doc-1", &[&p], None, NOW - 2 * GRACE, &[], &[&p]);
        let second = publish(
            &m,
            U,
            2,
            b"doc-2",
            &[],
            Some(&first),
            NOW - GRACE,
            &[&p],
            &[],
        );
        m.fail_on(&second.key, Op::Delete);
        assert!(sweep(&m, true, NOW).await.is_err());
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("closed recording {p}")), "{report}");
        assert!(gone(&m, &recording_key(U, &p)).await);
        assert!(gone(&m, &second.key).await);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(report.lines.iter().all(|l| !l.contains(&p)), "{report}");
        assert!(gone(&m, &recording_key(U, &p)).await);
    }

    /// A push whose blob upload failed after its outboard leaves the
    /// outboard alone. Older than the drop, it is deleted, those versions
    /// exactly, and the request closed.
    #[tokio::test]
    async fn an_orphan_outboard_before_the_drop_is_deleted_and_the_request_closed() {
        let m = bucket();
        let p = h("a1");
        let outboard = format!("outboards/{p}");
        m.set_now(PUSHED_AT);
        m.insert(&outboard, "outboard");
        m.insert(&outboard, "outboard again");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);

        let before = versions(&m).await;
        let report = sweep(&m, false, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "would close recording {p}\n\
                 0 would delete, 1 would close, 0 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(versions(&m).await, before);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("closed recording {p}\n0 deleted, 1 closed, 0 kept, 0 deferred, 0 failed")
        );
        assert!(gone(&m, &outboard).await);
        assert!(gone(&m, &recording_key(U, &p)).await);
        assert_eq!(m.deletes(), [outboard, recording_key(U, &p)]);
    }

    /// An outboard written within `GRACE` of now may be an upload in
    /// progress (ingest writes the outboard first): the request is kept,
    /// and so is the outboard.
    #[tokio::test]
    async fn an_outboard_within_grace_keeps_the_request() {
        let m = bucket();
        let p = h("a1");
        m.set_now(PUSHED_AT);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.set_now(NOW - 10);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);
        let before = versions(&m).await;

        for delete in [false, true] {
            let report = sweep(&m, delete, NOW).await.unwrap();
            assert_eq!(
                report.lines,
                [format!("kept recording {U}/{p}: no owner record")],
                "{report}"
            );
        }
        assert_eq!(versions(&m).await, before);
        assert!(m.deletes().is_empty());
    }

    /// The orphan age is `GRACE`: an outboard written at `now - GRACE`
    /// keeps the request, one a second older is an orphan. That holds also
    /// for an upload that failed after the drop: once its outboard is older
    /// than `GRACE`, the request is closed, not kept forever.
    #[tokio::test]
    async fn an_orphan_outboard_is_older_than_grace() {
        let p = h("a1");
        let outboard = format!("outboards/{p}");
        let with_outboard_at = |at: i64| {
            let m = bucket();
            request(&m, U, &p, NOW - 2 * GRACE);
            m.set_now(at);
            m.insert(&outboard, "outboard");
            m.set_now(NOW);
            m
        };

        let m = with_outboard_at(NOW - GRACE);
        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("kept recording {U}/{p}: no owner record")],
            "{report}"
        );
        assert!(m.get(&outboard).await.unwrap().is_some());

        // After the drop, but older than `GRACE`.
        let m = with_outboard_at(NOW - GRACE - 1);
        let report = sweep(&m, false, NOW).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("would close recording {p}")],
            "{report}"
        );
        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.lines, [format!("closed recording {p}")], "{report}");
        assert!(gone(&m, &outboard).await);
        assert!(gone(&m, &recording_key(U, &p)).await);
    }

    /// An operator's scope-`subject` request has no grace: an outboard
    /// written shortly before `request-deletion` ran, maybe an upload in
    /// progress, keeps it like any outboard within `GRACE`.
    #[tokio::test]
    async fn a_fresh_outboard_keeps_a_scope_subject_request() {
        let m = bucket();
        let p = h("a1");
        block_and_suspend(&m, U);
        m.set_now(NOW - 10);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.set_now(NOW);
        put(
            &m,
            &operator_key(U, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW,
                reason: "account closed".into(),
                scope: Scope::Subject,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
        let before = versions(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.lines,
            [format!("kept operator {U}/{p}: no owner record")],
            "{report}"
        );
        assert_eq!(versions(&m).await, before);
        assert!(m.deletes().is_empty());
    }

    /// A failed outboard delete fails the close before any request record
    /// goes: `failed`, and the requests are reported kept.
    #[tokio::test]
    async fn a_failed_outboard_delete_closes_nothing() {
        let m = bucket();
        let p = h("a1");
        let outboard = format!("outboards/{p}");
        m.set_now(PUSHED_AT);
        m.insert(&outboard, "outboard");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);
        m.fail_on(&outboard, Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        let failed = format!("failed recording {p}: ");
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&failed) && l.contains(&outboard)),
            "{report}"
        );
        assert!(
            has(&report, &format!("kept recording {U}/{p}: no owner record")),
            "{report}"
        );
        assert!(m.get(&outboard).await.unwrap().is_some());
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
        assert!(m.deletes().is_empty());
    }

    /// A request its first listing already keeps (here by an outboard
    /// within `GRACE`) costs no fresh read: a read failing after the first
    /// one fails the verification's read, not the close's.
    #[tokio::test]
    async fn a_close_its_first_listing_keeps_reads_nothing_more() {
        let m = bucket();
        let p = h("a1");
        m.set_now(NOW - 10);
        m.insert(&format!("outboards/{p}"), "outboard");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);
        let t = publish(&m, U, 1, b"doc-u", &[], None, PUSHED_AT, &[], &[]);
        let key = recording_key(U, &p);
        m.on_before_delete(&t.key, move |m| m.fail_on(&key, Op::Get));

        let Aborted { error, .. } = sweep(&m, true, NOW).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("the verify read failed"), "{error}");
        assert!(!error.contains("re-checking"), "{error}");
    }

    /// The second listing, after the close's fresh read, decides with the
    /// first: a blob (here with no owner record, so the fresh decision
    /// still has the recording unowned), or an outboard, written during
    /// the fresh read keeps the request.
    #[tokio::test]
    async fn a_write_during_the_close_keeps_the_request() {
        for object in ["blobs", "outboards"] {
            let m = bucket();
            let p = h("a1");
            request(&m, U, &p, NOW - GRACE);
            let t = publish(&m, U, 1, b"doc-u", &[], None, PUSHED_AT, &[], &[]);
            let (key, written) = (recording_key(U, &p), format!("{object}/{p}"));
            let landed = written.clone();
            m.on_before_delete(&t.key, move |m| {
                m.on_before_get(&key, move |m| m.insert(&landed, "written meanwhile"));
            });

            let report = sweep(&m, true, NOW).await.unwrap();
            assert!(
                report.lines.iter().all(|l| !l.starts_with("closed ")),
                "{object}: {report}"
            );
            assert!(
                has(&report, &format!("kept recording {U}/{p}: no owner record")),
                "{object}: {report}"
            );
            let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!(r.state, State::Pending, "{object}");
            assert!(m.get(&written).await.unwrap().is_some(), "{object}");
        }
    }

    /// A close that fails part way reports what it closed: the request it
    /// deleted isn't reported kept, the one it couldn't still is.
    #[tokio::test]
    async fn a_partial_close_reports_what_it_closed() {
        let m = bucket();
        let p = h("a1");
        block_and_suspend(&m, U);
        request(&m, U, &p, NOW - GRACE);
        put(
            &m,
            &operator_key(U, &p),
            OperatorRequest {
                hash: p.clone(),
                subject: U.into(),
                requested_at: NOW - GRACE,
                reason: "account closed".into(),
                scope: Scope::Subject,
                state: State::Pending,
                deleted_at: None,
                account_deleted: false,
            },
        );
        m.fail_on(&operator_key(U, &p), Op::Delete);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        let failed = format!("failed recording {p}: ");
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&failed) && l.contains(&operator_key(U, &p))),
            "{report}"
        );
        assert!(
            has(&report, &format!("kept operator {U}/{p}: no owner record")),
            "{report}"
        );
        assert!(
            !has(&report, &format!("kept recording {U}/{p}: no owner record")),
            "{report}"
        );
        assert!(gone(&m, &recording_key(U, &p)).await);
        let r: OperatorRequest = record(&m, &operator_key(U, &p)).await;
        assert_eq!(r.state, State::Pending);
    }

    /// A request kept for want of an owner record whose recording still
    /// has an object (here an unowned blob) is left as it was.
    #[tokio::test]
    async fn a_request_whose_recording_has_an_object_is_unchanged() {
        let m = bucket();
        let p = h("a1");
        m.set_now(PUSHED_AT);
        m.insert(&format!("blobs/{p}"), "blob");
        m.set_now(NOW);
        request(&m, U, &p, NOW - GRACE);
        let before = versions(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "kept recording {U}/{p}: no owner record\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(versions(&m).await, before);
        assert!(m.deletes().is_empty());
    }

    /// With nothing left at the first read but a push landing during the
    /// close's fresh read, the restart rule wins: the request isn't closed,
    /// and the next run restarts its grace from the push.
    #[tokio::test]
    async fn a_push_during_a_close_wins_over_the_close() {
        let m = bucket();
        let p = h("a1");
        request(&m, U, &p, NOW - GRACE);
        let t = publish(&m, U, 1, b"doc-u", &[], None, PUSHED_AT, &[], &[]);
        let (key, hash) = (recording_key(U, &p), p.clone());
        m.on_before_delete(&t.key, move |m| {
            m.on_before_get(&key, move |m| recording(m, &hash, U));
        });

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(!has(&report, &format!("closed recording {p}")), "{report}");
        assert_eq!(report.failures, 0, "{report}");
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - GRACE));

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(
            has(&report, &format!("pushed again recording {p}")),
            "{report}"
        );
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW));
        for key in recording_keys(&p) {
            assert!(m.get(&key).await.unwrap().is_some(), "{key}");
        }
    }

    /// The run that finds a push deletes nothing, even when a grace has
    /// already passed since the push: the next run does.
    #[tokio::test]
    async fn the_run_that_finds_a_push_deletes_nothing() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U);
        request(&m, U, &p, PUSHED_AT + 10);
        let push = PUSHED_AT + 20;
        m.set_now(push);
        m.insert(&format!("manifests/{p}"), "{}");
        m.set_now(NOW);
        assert!(push + GRACE <= NOW);
        let before = stored(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!(
                "pushed again recording {p}\n0 deleted, 0 closed, 1 kept, 0 deferred, 0 failed"
            )
        );
        assert_eq!(stored(&m).await, before);
        assert!(m.deletes().is_empty());
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, push));

        let report = sweep(&m, true, NOW).await.unwrap();
        assert!(has(&report, &format!("deleted recording {p}")), "{report}");
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
    }

    /// A restart whose request write fails is a failed item: nothing is
    /// deleted, and the request is left as it was.
    #[tokio::test]
    async fn a_failed_restart_write_fails_the_item() {
        let m = bucket();
        let p = h("a1");
        recording(&m, &p, U);
        request(&m, U, &p, NOW - GRACE);
        m.fail_on(&recording_key(U, &p), Op::Put);
        let before = stored(&m).await;

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(report.failures, 1, "{report}");
        let failed = format!("failed recording {p}: ");
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&failed) && l.contains(&recording_key(U, &p))),
            "{report}"
        );
        assert!(
            !has(&report, &format!("pushed again recording {p}")),
            "{report}"
        );
        assert_eq!(stored(&m).await, before);
        assert!(m.deletes().is_empty());
        let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
        assert_eq!((r.state, r.requested_at), (State::Pending, NOW - GRACE));
    }

    /// A push restarts only the drops before it. Another account's drop
    /// after the push (here once `release-owner` let it claim the
    /// recording) still deletes it, and every request is marked deleted.
    #[tokio::test]
    async fn a_drop_after_the_push_still_deletes() {
        let m = bucket();
        let p = h("a1");
        pushed(&m, &p, U2);
        request(&m, U, &p, PUSHED_AT - 10);
        request(&m, U2, &p, NOW - GRACE);

        let report = sweep(&m, true, NOW).await.unwrap();
        assert_eq!(
            report.to_string(),
            format!("deleted recording {p}\n1 deleted, 0 closed, 0 kept, 0 deferred, 0 failed")
        );
        for key in recording_keys(&p) {
            assert!(gone(&m, &key).await, "{key}");
        }
        for sub in [U, U2] {
            let r: RecordingRequest = record(&m, &recording_key(sub, &p)).await;
            assert_eq!(r.state, State::Deleted, "{sub}");
        }
    }

    /// Spec 3.4 step 7: tombstones verified an hour after their delete.
    mod verify {
        use super::*;
        use crate::deletion::VERIFY_AFTER;

        /// When the tombstones were written.
        const T: i64 = 1000;
        /// When they are verified: an hour later.
        const AT: i64 = T + VERIFY_AFTER;

        /// `recordings/<sub>/<hash>`, deleted at `T`, requested a grace
        /// period before (so it was due then, and would be again). Each
        /// tombstone here is written at its `deletedAt`, as a run writes
        /// it, and leaves the bucket's clock there.
        fn tombstone(m: &MemObjects, sub: &str, hash: &str) {
            m.set_now(T);
            put(
                m,
                &recording_key(sub, hash),
                RecordingRequest {
                    hash: hash.into(),
                    subject: sub.into(),
                    requested_at: T - GRACE,
                    seq: 1,
                    state: State::Deleted,
                    deleted_at: Some(T),
                },
            );
        }

        /// `operator/<sub>/<hash>`, scope `hash`, deleted at `deleted_at`.
        fn operator_tombstone(m: &MemObjects, sub: &str, hash: &str, deleted_at: i64) {
            m.set_now(deleted_at);
            put(
                m,
                &operator_key(sub, hash),
                OperatorRequest {
                    hash: hash.into(),
                    subject: sub.into(),
                    requested_at: T,
                    reason: "court order".into(),
                    scope: Scope::Hash,
                    state: State::Deleted,
                    deleted_at: Some(deleted_at),
                    account_deleted: false,
                },
            );
        }

        /// `envelopes/<hash>` of `owner`, deleted at `deleted_at`.
        fn envelope_tombstone(m: &MemObjects, hash: &str, owner: &str, deleted_at: i64) {
            m.set_now(deleted_at);
            put(
                m,
                &envelope_key(hash),
                EnvelopeRequest {
                    hash: hash.into(),
                    owner: Some(owner.into()),
                    superseded_at: deleted_at - GRACE,
                    source: Source::Transition,
                    state: State::Deleted,
                    deleted_at: Some(deleted_at),
                    account_deleted: false,
                },
            );
        }

        /// `subjects/<sub>`, deleted at `T`.
        fn subject_tombstone(m: &MemObjects, sub: &str) {
            subject_tombstone_at(m, sub, T);
        }

        /// `subjects/<sub>`, deleted at `deleted_at`.
        fn subject_tombstone_at(m: &MemObjects, sub: &str, deleted_at: i64) {
            m.set_now(deleted_at);
            put(
                m,
                &subject_key(sub),
                SubjectRequest {
                    subject: sub.into(),
                    requested_at: T,
                    reason: "account closed".into(),
                    state: State::Deleted,
                    deleted_at: Some(deleted_at),
                    account_deleted: false,
                },
            );
        }

        fn block(m: &MemObjects, hash: &str) {
            put(
                m,
                &format!("moderation/blocks/{hash}"),
                json!({"hash": hash, "reason": "r", "by": "op", "at": 1}),
            );
        }

        #[tokio::test]
        async fn a_clean_tombstone_is_removed() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            // Written twice: every version goes.
            tombstone(&m, U, &p);

            let report = sweep(&m, true, AT).await.unwrap();
            assert_eq!(
                report.to_string(),
                format!(
                    "verified recording {p}\n0 deleted, 0 closed, 0 kept, 0 deferred, 0 failed"
                )
            );
            assert!(gone(&m, &recording_key(U, &p)).await);
            assert_eq!(m.deletes(), [recording_key(U, &p)]);
        }

        #[tokio::test]
        async fn a_fresh_push_keeps_everything() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            // A new push, by a new owner, after the hour.
            m.set_now(AT + 1);
            m.insert(&format!("blobs/{p}"), "blob");
            put(
                &m,
                &format!("moderation/publishers/{p}"),
                json!({"hash": p, "subject": U2, "endpointId": "e", "at": AT + 1}),
            );

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("fresh recording {p}")), "{report}");
            assert_eq!(report.failures, 0);
            assert!(gone(&m, &recording_key(U, &p)).await);
            assert_eq!(m.deletes(), [recording_key(U, &p)], "no object");
            assert!(m.get(&format!("blobs/{p}")).await.unwrap().is_some());
        }

        #[tokio::test]
        async fn a_relisted_recording_keeps_its_objects() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            // Within the hour: re-listed beats recreated.
            m.set_now(T + 10);
            recording(&m, &p, U2);
            publish_2(&m, U2, 1, b"other", &[&p]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("listed again recording {p}")),
                "{report}"
            );
            assert_eq!(report.failures, 0);
            assert!(gone(&m, &recording_key(U, &p)).await);
            assert_eq!(m.deletes(), [recording_key(U, &p)], "no object");
            for key in recording_keys(&p) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
        }

        /// An in-flight write that landed after the delete is deleted
        /// again; its tombstone stays, as written. The owner record went
        /// with the recording, so its absence doesn't hold it back.
        #[tokio::test]
        async fn a_late_write_is_deleted_again() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            m.insert(&format!("outboards/{p}"), "outboard");
            let before: RecordingRequest = record(&m, &recording_key(U, &p)).await;

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert_eq!(report.failures, 0);
            assert_eq!(m.deletes(), recording_keys(&p), "in order");
            assert!(gone(&m, &format!("outboards/{p}")).await);
            let after: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!(after, before, "the tombstone is kept unchanged");
        }

        /// Deleting again removes exactly the versions verification
        /// listed: one written after the listing stays, for the next run.
        #[tokio::test]
        async fn a_version_written_after_the_listing_survives_deleting_again() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            let blob = format!("blobs/{p}");
            m.insert(&blob, "blob");
            m.insert(&format!("outboards/{p}"), "outboard");
            let listed: Vec<String> = m
                .list_versions(&blob)
                .await
                .unwrap()
                .into_iter()
                .map(|v| v.version_id)
                .collect();
            m.set_now(AT);
            let key = blob.clone();
            m.on_before_delete(&blob, move |m| m.insert(&key, "written meanwhile"));

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            let left = m.list_versions(&blob).await.unwrap();
            assert_eq!(left.len(), 1, "{left:?}");
            assert!(!listed.contains(&left[0].version_id), "{left:?}");
            assert_eq!(
                m.get(&blob).await.unwrap(),
                Some(Bytes::from_static(b"written meanwhile"))
            );
            assert!(gone(&m, &format!("outboards/{p}")).await);
            let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!(r.state, State::Deleted);
        }

        /// A delete marker listed with a late write is deleted again with it.
        #[tokio::test]
        async fn a_listed_delete_marker_is_deleted_again() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            m.insert(&format!("outboards/{p}"), "outboard");
            m.delete_current(&format!("blobs/{p}"));

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            for key in recording_keys(&p) {
                assert!(gone(&m, &key).await, "no version or marker of {key}");
            }
        }

        /// A late write under another account's owner record is that
        /// account's push: kept, and so is the tombstone.
        #[tokio::test]
        async fn a_late_write_by_another_owner_is_kept() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            recording(&m, &p, U2);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(
                    &report,
                    &format!("kept recording {p}: owner is not the requester")
                ),
                "{report}"
            );
            assert!(m.deletes().is_empty());
            for key in recording_keys(&p) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
            let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!(r.state, State::Deleted);
        }

        /// Step 7 measures from the tombstone's own write (its S3 time),
        /// not the run's `now`: a run that reaches an item two hours in
        /// writes its tombstone then. Its `deletedAt` stays the run's.
        #[tokio::test]
        async fn a_long_runs_tombstone_counts_from_its_own_write() {
            let m = MemObjects::default();
            m.set_now(NOW);
            let p = h("a1");
            pushed(&m, &p, U);
            request(&m, U, &p, NOW - GRACE);
            let late = NOW + 2 * VERIFY_AFTER;
            m.on_before_delete(&format!("moderation/publishers/{p}"), move |m| {
                m.set_now(late)
            });
            let report = sweep(&m, true, NOW).await.unwrap();
            assert!(has(&report, &format!("deleted recording {p}")), "{report}");
            let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(NOW)));

            // An hour after the run's `now`, but not after the write.
            let report = sweep(&m, true, NOW + VERIFY_AFTER).await.unwrap();
            assert!(report.lines.is_empty(), "{report}");
            assert!(m.get(&recording_key(U, &p)).await.unwrap().is_some());

            // A push in flight lands just after the delete: deleted again,
            // not fresh.
            m.set_now(late + 10);
            m.insert(&format!("blobs/{p}"), "blob");
            let report = sweep(&m, true, late + VERIFY_AFTER).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert!(gone(&m, &format!("blobs/{p}")).await);
            assert!(m.get(&recording_key(U, &p)).await.unwrap().is_some());
        }

        /// Write `key`'s current body again at `at`: a tombstone a long
        /// run wrote well after its `deletedAt`.
        async fn rewrite_at(m: &MemObjects, key: &str, at: i64) {
            let body = m.get(key).await.unwrap().unwrap();
            m.set_now(at);
            m.insert(key, body);
        }

        /// Of a hash's tombstones, the newest write counts.
        #[tokio::test]
        async fn a_hashs_newest_tombstone_write_counts() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            operator_tombstone(&m, U2, &p, T);
            // Its `deletedAt` is as old, its write an hour newer.
            rewrite_at(&m, &operator_key(U2, &p), AT).await;

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(report.lines.is_empty(), "{report}");
            assert!(m.deletes().is_empty());
        }

        /// A subject's tombstone too: a pointer an in-flight publish wrote
        /// just after a late delete is deleted again, and, while its
        /// catalog block stands, lists nothing meanwhile (rule 2), so the
        /// recording it lists is deleted again too.
        #[tokio::test]
        async fn a_late_subject_tombstone_counts_from_its_own_write() {
            let m = MemObjects::default();
            let p = h("a1");
            let late = T + 2 * VERIFY_AFTER;
            subject_tombstone(&m, U);
            tombstone(&m, U, &p);
            rewrite_at(&m, &subject_key(U), late).await;
            rewrite_at(&m, &recording_key(U, &p), late).await;
            block_and_suspend(&m, U);
            m.set_now(late + 10);
            recording(&m, &p, U);
            publish_2(&m, U, 1, b"doc-late", &[&p]);

            let report = sweep(&m, true, late + VERIFY_AFTER).await.unwrap();
            assert!(has(&report, &format!("recreated subject {U}")), "{report}");
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert!(gone(&m, &format!("catalog-pointers/{U}")).await);
            for key in recording_keys(&p) {
                assert!(gone(&m, &key).await, "{key}");
            }
            assert!(m.get(&recording_key(U, &p)).await.unwrap().is_some());
        }

        /// Rule 1 counts only what a new push or publish writes. The node
        /// writes an outboard itself when it serves a blob or envelope
        /// that lacks one, so a newer outboard alone is a late write,
        /// deleted again; a newer manifest or document is fresh.
        #[tokio::test]
        async fn a_newer_outboard_alone_is_not_fresh() {
            let m = MemObjects::default();
            let (p, e) = (h("a1"), h("e1"));
            tombstone(&m, U, &p);
            envelope_tombstone(&m, &e, U, T);
            m.set_now(AT + 1);
            m.insert(&format!("outboards/{p}"), "outboard");
            m.insert(&format!("catalog-outboards/{e}"), "outboard");

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert!(has(&report, &format!("recreated envelope {e}")), "{report}");
            assert!(gone(&m, &format!("outboards/{p}")).await);
            assert!(gone(&m, &format!("catalog-outboards/{e}")).await);

            let m = MemObjects::default();
            tombstone(&m, U, &p);
            envelope_tombstone(&m, &e, U, T);
            m.set_now(AT + 1);
            m.insert(&format!("manifests/{p}"), "{}");
            m.insert_with_owner(&format!("catalog-documents/{e}"), "doc", U);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("fresh recording {p}")), "{report}");
            assert!(has(&report, &format!("fresh envelope {e}")), "{report}");
            assert!(
                m.deletes()
                    .iter()
                    .all(|k| k.starts_with("deletion-requests/"))
            );
        }

        #[tokio::test]
        async fn a_young_tombstone_waits() {
            let m = MemObjects::default();
            let (p, q) = (h("a1"), h("a2"));
            tombstone(&m, U, &p);
            tombstone(&m, U, &q);
            m.set_now(T + 10);
            m.insert(&format!("outboards/{q}"), "outboard");
            let before = versions(&m).await;

            let report = sweep(&m, true, AT - 1).await.unwrap();
            assert!(report.lines.is_empty(), "{report}");
            assert_eq!(versions(&m).await, before);
            assert!(m.deletes().is_empty());
        }

        #[tokio::test]
        async fn envelope_and_subject_tombstones_verify_the_same_way() {
            let m = MemObjects::default();
            let e = h("e1");
            envelope_tombstone(&m, &e, U, T);
            subject_tombstone(&m, U);
            // A returning creator's new pointer, under the other key form.
            m.set_now(AT + 1);
            publish_2(&m, &arkavo(U), 1, b"doc-new", &[]);
            let pointer = format!("catalog-pointers/{}", arkavo(U));

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("verified envelope {e}")), "{report}");
            assert!(has(&report, &format!("fresh subject {U}")), "{report}");
            assert_eq!(report.failures, 0);
            assert!(gone(&m, &envelope_key(&e)).await);
            assert!(gone(&m, &subject_key(U)).await);
            assert!(m.get(&pointer).await.unwrap().is_some());
        }

        /// A subject tombstone's objects are the versions of its own two
        /// pointer keys, each listed exactly: not every pointer in the
        /// bucket, never another subject's, not even one whose key starts
        /// with this subject's. Only keys with a version count, in key order.
        #[tokio::test]
        async fn a_subject_tombstone_lists_only_its_own_pointers() {
            let m = MemObjects::default();
            let bare = format!("{POINTERS}{U}");
            let prefixed = format!("{POINTERS}{}", arkavo(U));
            m.insert(&bare, "pointer");
            m.insert(&bare, "pointer again");
            m.insert(&prefixed, "pointer");
            m.delete_current(&prefixed);
            let others = [
                format!("{bare}0"),
                format!("{prefixed}0"),
                format!("{POINTERS}{U2}"),
            ];
            for key in &others {
                m.insert(key, "another subject's");
            }
            // A listing of every pointer would fail.
            m.fail_on(&format!("{POINTERS}{U2}"), Op::List);

            let listed = tombstoned(&m, &Item::Subject(U.into())).await.unwrap();
            assert_eq!(listed.keys, [bare.clone(), prefixed.clone()]);
            let versions: Vec<(&str, bool)> = listed
                .versions
                .iter()
                .map(|v| (v.key.as_str(), v.delete_marker))
                .collect();
            assert_eq!(
                versions,
                [
                    (bare.as_str(), false),
                    (bare.as_str(), false),
                    (prefixed.as_str(), true),
                    (prefixed.as_str(), false),
                ],
                "each key's versions newest first"
            );
            assert!(
                m.list_versions(POINTERS).await.is_err(),
                "nothing listed every pointer"
            );

            // A key form with no version is no key of it.
            let listed = tombstoned(&m, &Item::Subject(U2.into())).await.unwrap();
            assert_eq!(listed.keys, [format!("{POINTERS}{U2}")]);
            assert_eq!(listed.versions.len(), 1);
        }

        /// Key order, not the order the key forms are listed in (`<uuid>`,
        /// then `arkavo:<uuid>`): for a UUID that starts with `b` to `f`,
        /// `arkavo:<uuid>` sorts first, versions and keys alike.
        #[tokio::test]
        async fn a_subject_tombstones_versions_are_in_key_order() {
            const B: &str = "b1e2c3d4-0000-4000-8000-000000000001";
            let m = MemObjects::default();
            let bare = format!("{POINTERS}{B}");
            let prefixed = format!("{POINTERS}{}", arkavo(B));
            m.insert(&bare, "pointer");
            m.insert(&prefixed, "pointer");
            m.insert(&prefixed, "pointer again");

            let listed = tombstoned(&m, &Item::Subject(B.into())).await.unwrap();
            assert_eq!(listed.keys, [prefixed.clone(), bare.clone()]);
            let keys: Vec<&str> = listed.versions.iter().map(|v| v.key.as_str()).collect();
            assert_eq!(keys, [prefixed.as_str(), &prefixed, &bare]);
        }

        /// A subject's tombstone releases its hidden envelopes while its
        /// catalog block stands (spec 3.4 step 5), so it stays while any
        /// envelope request of that owner is pending and the block stands.
        #[tokio::test]
        async fn a_subject_tombstone_waits_for_its_envelopes() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            // Its owner named by the index record only, in the other form.
            let e = envelope(&m, &arkavo(U), b"doc-u");
            put(
                &m,
                &envelope_key(&e),
                EnvelopeRequest {
                    hash: e.clone(),
                    owner: None,
                    superseded_at: AT,
                    source: Source::Observed,
                    state: State::Pending,
                    deleted_at: None,
                    account_deleted: false,
                },
            );

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept subject {U}: envelopes pending")),
                "{report}"
            );
            let r: SubjectRequest = record(&m, &subject_key(U)).await;
            assert_eq!(r.state, State::Deleted);

            // Once the envelope is deleted, the subject verifies.
            let mut r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
            (r.state, r.deleted_at) = (State::Deleted, Some(AT));
            put(&m, &envelope_key(&e), r);
            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("verified subject {U}")), "{report}");
            assert!(gone(&m, &subject_key(U)).await);
        }

        /// With its catalog block lifted, a subject's tombstone releases
        /// nothing: its owner's envelope is kept while a hideCatalog
        /// suspension hides it, and the tombstone verifies all the same.
        #[tokio::test]
        async fn a_lifted_blocks_subject_tombstone_releases_nothing() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            put(
                &m,
                &format!("moderation/suspensions/{U}"),
                json!({"subject": U, "reason": "r", "hideCatalog": true, "by": "op", "at": 1}),
            );
            let e = envelope(&m, U, b"doc-u");
            envelope_request(&m, &e, U, AT - GRACE);

            let report = sweep(&m, true, AT).await.unwrap();
            assert_eq!(
                report.lines,
                [
                    format!("verified subject {U}"),
                    format!("kept envelope {e}: owner hidden"),
                ],
                "{report}"
            );
            assert!(gone(&m, &subject_key(U)).await);
            for key in envelope_keys(&e) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
            let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
            assert_eq!(r.state, State::Pending);
        }

        /// A late pointer of a subject still catalog-blocked is deleted
        /// again, and no other account's; with the block lifted it is
        /// kept.
        #[tokio::test]
        async fn a_late_pointer_is_deleted_again_while_the_block_stands() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            publish_2(&m, U2, 1, b"doc-other", &[]);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-late", &[]);
            let pointer = format!("catalog-pointers/{U}");

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("recreated subject {U}")), "{report}");
            assert_eq!(report.failures, 0);
            assert_eq!(m.deletes(), std::slice::from_ref(&pointer));
            assert!(gone(&m, &pointer).await);
            let other = format!("catalog-pointers/{U2}");
            assert!(m.get(&other).await.unwrap().is_some());
            let r: SubjectRequest = record(&m, &subject_key(U)).await;
            assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(T)));

            let m = MemObjects::default();
            subject_tombstone(&m, U);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-late", &[]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept subject {U}: catalog block lifted")),
                "{report}"
            );
            assert!(m.get(&pointer).await.unwrap().is_some());
            assert!(m.get(&subject_key(U)).await.unwrap().is_some());

            // The same with the block standing and the suspension lifted.
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            catalog_block(&m, U);
            lift_suspension(&m, U);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-late", &[]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept subject {U}: suspension lifted")),
                "{report}"
            );
            assert!(m.get(&pointer).await.unwrap().is_some());
            assert!(m.get(&subject_key(U)).await.unwrap().is_some());
        }

        /// A subject tombstone's objects are its pointers only. A
        /// transition of the subject written more than an hour after the
        /// tombstone, which the fold keeps (a pointer stands under the
        /// other key), doesn't make it fresh: were it counted, a publish
        /// that never wrote its pointer would forget `--all`'s tombstone,
        /// as a fresh pointer did before the suspension was required. The
        /// late pointer is deleted again, and the tombstone stays.
        #[tokio::test]
        async fn a_subjects_transition_is_no_object_of_its_tombstone() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            m.set_now(T + 10);
            publish_2(&m, &arkavo(U), 1, b"doc-late", &[]);
            let pointer = format!("catalog-pointers/{}", arkavo(U));
            m.set_now(AT + 1);
            let transition = orphan(&m, U, 2, AT + 1);

            let report = sweep(&m, true, AT + 10).await.unwrap();
            assert!(has(&report, &format!("recreated subject {U}")), "{report}");
            assert!(
                report
                    .lines
                    .iter()
                    .all(|l| *l != format!("fresh subject {U}")),
                "{report}"
            );
            assert!(gone(&m, &pointer).await);
            let r: SubjectRequest = record(&m, &subject_key(U)).await;
            assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(T)));
            assert!(m.get(&transition).await.unwrap().is_some());
        }

        /// A deleted subject's late pointer lists and names nothing only
        /// while rule 3 can delete it again: with the suspension lifted it
        /// stays, so the recording it lists is listed again, and kept.
        #[tokio::test]
        async fn a_late_pointer_lists_once_the_suspension_is_lifted() {
            let m = MemObjects::default();
            let p = h("a1");
            subject_tombstone(&m, U);
            catalog_block(&m, U);
            lift_suspension(&m, U);
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            recording(&m, &p, U);
            publish_2(&m, U, 1, b"doc-late", &[&p]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept subject {U}: suspension lifted")),
                "{report}"
            );
            assert!(
                has(&report, &format!("listed again recording {p}")),
                "{report}"
            );
            assert_eq!(report.failures, 0);
            for key in recording_keys(&p) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
            assert!(gone(&m, &recording_key(U, &p)).await);
        }

        /// With the suspension lifted, a subject's tombstone releases
        /// nothing either: the catalog block still hides its owner's
        /// envelope, and the tombstone verifies all the same.
        #[tokio::test]
        async fn a_lifted_suspensions_subject_tombstone_releases_nothing() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            catalog_block(&m, U);
            lift_suspension(&m, U);
            let e = envelope(&m, U, b"doc-u");
            envelope_request(&m, &e, U, AT - GRACE);

            let report = sweep(&m, true, AT).await.unwrap();
            assert_eq!(
                report.lines,
                [
                    format!("verified subject {U}"),
                    format!("kept envelope {e}: owner hidden"),
                ],
                "{report}"
            );
            assert!(gone(&m, &subject_key(U)).await);
            for key in envelope_keys(&e) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
        }

        /// A late envelope a stored pointer names stays (the pointer is
        /// its subject's, being deleted, whose delete failed): deleting the
        /// index record of a live `/2` pointer would break every strict
        /// read.
        #[tokio::test]
        async fn a_late_envelope_a_pointer_names_is_kept() {
            let m = MemObjects::default();
            let e = catalog(b"doc-u");
            envelope_tombstone(&m, &e, U, T);
            block_and_suspend(&m, U);
            subject_request(&m, U);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-u", &[]);
            let pointer = format!("catalog-pointers/{U}");
            m.fail_on(&pointer, Op::Delete);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(
                    &report,
                    &format!("kept envelope {e}: a pointer still names it")
                ),
                "{report}"
            );
            assert!(
                m.get(&format!("catalog-indexes/{e}"))
                    .await
                    .unwrap()
                    .is_some()
            );
            snapshot::read(&m).await.unwrap();
        }

        /// Rule 2 for an envelope: a pointer names it again.
        #[tokio::test]
        async fn a_current_envelope_keeps_its_objects() {
            let m = MemObjects::default();
            let e = catalog(b"doc-e");
            envelope_tombstone(&m, &e, U, T);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-e", &[]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("current again envelope {e}")),
                "{report}"
            );
            assert_eq!(report.failures, 0);
            assert_eq!(m.deletes(), [envelope_key(&e)], "no object");
            let index = format!("catalog-indexes/{e}");
            assert!(m.get(&index).await.unwrap().is_some());
        }

        /// A late envelope object no pointer names is deleted again, its
        /// keys in order.
        #[tokio::test]
        async fn a_late_envelope_is_deleted_again() {
            let m = MemObjects::default();
            let e = h("e1");
            envelope_tombstone(&m, &e, U, T);
            m.set_now(T + 10);
            m.insert(&format!("catalog-outboards/{e}"), "outboard");
            let before: EnvelopeRequest = record(&m, &envelope_key(&e)).await;

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("recreated envelope {e}")), "{report}");
            assert_eq!(m.deletes(), envelope_keys(&e));
            assert!(gone(&m, &format!("catalog-outboards/{e}")).await);
            let after: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
            assert_eq!(after, before, "the tombstone is kept unchanged");
        }

        /// A delete marker is no object, even one written after the hour.
        #[tokio::test]
        async fn a_delete_marker_is_no_object() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            m.set_now(AT + 1);
            m.delete_current(&format!("blobs/{p}"));

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("verified recording {p}")), "{report}");
            assert!(gone(&m, &recording_key(U, &p)).await);
        }

        /// A dry run verifies against the requests the run would have
        /// written: here, an envelope request observed this run keeps the
        /// subject's tombstone.
        #[tokio::test]
        async fn a_dry_run_verifies_against_what_it_would_write() {
            let m = MemObjects::default();
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            // Untracked: observed this run, owned by `U`.
            envelope(&m, U, b"doc-u");

            let report = sweep(&m, false, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept subject {U}: envelopes pending")),
                "{report}"
            );
            assert!(m.deletes().is_empty());
        }

        /// A deleted subject's late pointer (an in-flight publish, still
        /// catalog-blocked) is deleted again by rule 3, so what it lists is
        /// not listed again: the recording is deleted again too, not
        /// forgotten with no request left to delete it.
        #[tokio::test]
        async fn a_deleted_subjects_late_pointer_lists_nothing() {
            let m = MemObjects::default();
            let p = h("a1");
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            recording(&m, &p, U);
            publish_2(&m, U, 1, b"doc-late", &[&p]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("recreated subject {U}")), "{report}");
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert_eq!(report.failures, 0);
            for key in recording_keys(&p) {
                assert!(gone(&m, &key).await, "{key}");
            }
            let r: RecordingRequest = record(&m, &recording_key(U, &p)).await;
            assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(T)));
        }

        /// The same while the subject's tombstone is young: the recording
        /// waits, kept with its tombstone, until the pointer is gone.
        #[tokio::test]
        async fn a_young_deleted_subjects_late_pointer_lists_nothing() {
            let m = MemObjects::default();
            let p = h("a1");
            subject_tombstone_at(&m, U, T + 1);
            block_and_suspend(&m, U);
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            recording(&m, &p, U);
            publish_2(&m, U, 1, b"doc-late", &[&p]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("kept recording {p}: still listed")),
                "{report}"
            );
            assert!(m.deletes().is_empty());
            assert!(m.get(&recording_key(U, &p)).await.unwrap().is_some());
        }

        /// A deleted subject's pointer written after the hour is a
        /// returning creator's: it lists and names as any other.
        #[tokio::test]
        async fn a_returning_subjects_pointer_still_lists() {
            let m = MemObjects::default();
            let p = h("a1");
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            tombstone(&m, U, &p);
            m.set_now(T + 10);
            recording(&m, &p, U);
            m.set_now(AT + 1);
            publish_2(&m, U, 1, b"doc-new", &[&p]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("fresh subject {U}")), "{report}");
            assert!(
                has(&report, &format!("listed again recording {p}")),
                "{report}"
            );
            for key in recording_keys(&p) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
            assert!(gone(&m, &recording_key(U, &p)).await);
        }

        /// The envelope a deleted subject's late pointer names is not
        /// current: it is deleted again after the pointer.
        #[tokio::test]
        async fn a_deleted_subjects_late_pointer_names_nothing() {
            let m = MemObjects::default();
            let e = catalog(b"doc-e");
            subject_tombstone(&m, U);
            block_and_suspend(&m, U);
            envelope_tombstone(&m, &e, U, T);
            m.set_now(T + 10);
            publish_2(&m, U, 1, b"doc-e", &[]);

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(has(&report, &format!("recreated subject {U}")), "{report}");
            assert!(has(&report, &format!("recreated envelope {e}")), "{report}");
            assert_eq!(report.failures, 0);
            let mut expected = vec![format!("catalog-pointers/{U}")];
            expected.extend(envelope_keys(&e));
            assert_eq!(m.deletes(), expected);
            let r: EnvelopeRequest = record(&m, &envelope_key(&e)).await;
            assert_eq!((r.state, r.deleted_at), (State::Deleted, Some(T)));
            snapshot::read(&m).await.unwrap();
        }

        /// A late write whose requester published since the run's first
        /// read waits for the next run, like a due item.
        #[tokio::test]
        async fn a_late_write_waits_for_a_moved_catalog() {
            let m = MemObjects::default();
            let (p, q) = (h("a1"), h("a2"));
            let [_, second] = dropped(&m, &p);
            m.set_now(NOW - VERIFY_AFTER);
            put(
                &m,
                &recording_key(U, &q),
                RecordingRequest {
                    hash: q.clone(),
                    subject: U.into(),
                    requested_at: NOW - 2 * GRACE,
                    seq: 1,
                    state: State::Deleted,
                    deleted_at: Some(NOW - VERIFY_AFTER),
                },
            );
            m.set_now(NOW - VERIFY_AFTER + 10);
            m.insert(&format!("blobs/{q}"), "blob");
            m.on_before_delete(&second.key, |m| {
                publish_2(m, U, 3, b"doc-3", &[]);
            });

            let report = sweep(&m, true, NOW).await.unwrap();
            assert!(
                has(&report, &format!("kept recording {q}: catalog changed")),
                "{report}"
            );
            assert!(m.get(&format!("blobs/{q}")).await.unwrap().is_some());
            assert!(m.get(&recording_key(U, &q)).await.unwrap().is_some());
        }

        /// Deletion is per hash, and so is verification: one line, and
        /// every tombstone for the hash removed together. A young one
        /// among them makes the whole hash wait.
        #[tokio::test]
        async fn a_hashs_tombstones_verify_together() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            operator_tombstone(&m, U2, &p, T);

            let report = sweep(&m, true, AT).await.unwrap();
            assert_eq!(
                report.lines,
                [format!("verified recording {p}")],
                "{report}"
            );
            assert!(gone(&m, &recording_key(U, &p)).await);
            assert!(gone(&m, &operator_key(U2, &p)).await);

            let m = MemObjects::default();
            tombstone(&m, U, &p);
            operator_tombstone(&m, U2, &p, T + 1);
            let report = sweep(&m, true, AT).await.unwrap();
            assert!(report.lines.is_empty(), "{report}");
            assert!(m.deletes().is_empty());
        }

        /// A blocked hash's late write is deleted again under its
        /// operator's scope-`hash` tombstone, whatever the owner's
        /// tombstone says.
        #[tokio::test]
        async fn any_tombstone_of_a_hash_can_delete_it_again() {
            let m = MemObjects::default();
            let p = h("a1");
            tombstone(&m, U, &p);
            operator_tombstone(&m, U2, &p, T);
            block(&m, &p);
            m.set_now(T + 10);
            m.insert(&format!("blobs/{p}"), "blob");

            let report = sweep(&m, true, AT).await.unwrap();
            assert!(
                has(&report, &format!("recreated recording {p}")),
                "{report}"
            );
            assert!(gone(&m, &format!("blobs/{p}")).await);
        }

        #[tokio::test]
        async fn a_failed_removal_is_reported_and_the_run_goes_on() {
            let m = MemObjects::default();
            let (p, q) = (h("a1"), h("a2"));
            tombstone(&m, U, &p);
            tombstone(&m, U, &q);
            m.fail_on(&recording_key(U, &p), Op::Delete);

            let report = sweep(&m, true, AT).await.unwrap();
            assert_eq!(report.failures, 1);
            let failed = format!("failed recording {p}: ");
            assert!(
                report.lines.iter().any(|l| l.starts_with(&failed)),
                "{report}"
            );
            assert!(m.get(&recording_key(U, &p)).await.unwrap().is_some());
            assert!(has(&report, &format!("verified recording {q}")), "{report}");
            assert!(gone(&m, &recording_key(U, &q)).await);
        }

        #[tokio::test]
        async fn a_dry_run_verifies_nothing() {
            let m = MemObjects::default();
            let (p, q, r) = (h("a1"), h("a2"), h("a3"));
            for hash in [&p, &q, &r] {
                tombstone(&m, U, hash);
            }
            m.set_now(T + 10);
            m.insert(&format!("outboards/{r}"), "outboard");
            m.set_now(AT + 1);
            m.insert(&format!("blobs/{q}"), "blob");
            let before = versions(&m).await;

            let report = sweep(&m, false, AT).await.unwrap();
            assert_eq!(
                report.lines,
                [
                    format!("would verify recording {p}"),
                    format!("would forget recording {q}: fresh"),
                    format!("would delete again recording {r}"),
                ],
                "{report}"
            );
            assert_eq!(versions(&m).await, before);
            assert!(m.deletes().is_empty());
        }
    }

    /// Accounts identity deleted (`accounts`).
    mod deleted_accounts {
        use super::*;
        use crate::deletion::accounts::Account;
        use crate::deletion::accounts::test_support::FakeAccounts;
        use crate::deletion::operator::request_all;

        const AT: i64 = NOW - 60;

        async fn sweep(m: &MemObjects, accounts: &FakeAccounts, delete: bool, now: i64) -> Report {
            super::super::sweep(m, Some(accounts), delete, now)
                .await
                .unwrap_or_else(|a| panic!("{:#}", a.error))
        }

        fn deleted() -> FakeAccounts {
            FakeAccounts::new(&[(U, Account::Deleted(AT)), (U2, Account::Live)])
        }

        fn live() -> FakeAccounts {
            FakeAccounts::new(&[(U, Account::Live), (U2, Account::Live)])
        }

        /// `sub`'s envelope `doc`, back in the bucket after its deletion:
        /// its objects, and its tombstone from just now.
        fn returned_envelope(m: &MemObjects, sub: &str, doc: &[u8]) -> String {
            let hash = envelope(m, sub, doc);
            put(
                m,
                &envelope_key(&hash),
                json!({"hash": hash, "owner": sub, "supersededAt": 1, "source": "transition",
                       "state": "deleted", "deletedAt": NOW}),
            );
            hash
        }

        /// Everything `sub` can have stored, all within the grace: a listed
        /// recording, one it dropped a minute ago, one it pushed and never
        /// published, two envelopes, two pointer versions, both publishes'
        /// transitions and a publish in flight.
        fn stored_by(m: &MemObjects, sub: &str, [listed, dropped, pushed]: [&str; 3], now: i64) {
            for hash in [listed, dropped, pushed] {
                recording(m, hash, sub);
            }
            let docs = [format!("{sub} 1"), format!("{sub} 2")];
            for doc in &docs {
                envelope(m, sub, doc.as_bytes());
            }
            let first = publish(
                m,
                sub,
                1,
                docs[0].as_bytes(),
                &[listed, dropped],
                None,
                now - 120,
                &[],
                &[listed, dropped],
            );
            publish(
                m,
                sub,
                2,
                docs[1].as_bytes(),
                &[listed],
                Some(&first),
                now - 60,
                &[dropped],
                &[],
            );
            orphan(m, sub, 9, now - 30);
        }

        /// [`stored_by`] at `NOW`.
        fn stored(m: &MemObjects, sub: &str, hashes: [&str; 3]) {
            stored_by(m, sub, hashes, NOW);
        }

        /// The keys that name `sub` or hold what it stored.
        async fn left(m: &MemObjects, sub: &str, hashes: [&str; 3]) -> BTreeSet<String> {
            let docs = [format!("{sub} 1"), format!("{sub} 2")].map(|d| catalog(d.as_bytes()));
            versions(m)
                .await
                .into_iter()
                .map(|v| v.key)
                .filter(|key| !key.starts_with("deletion-requests/"))
                .filter(|key| {
                    key.contains(sub)
                        || hashes.iter().any(|h| key.ends_with(h))
                        || docs.iter().any(|h| key.ends_with(h.as_str()))
                })
                .collect()
        }

        fn ours() -> [String; 3] {
            [h("a1"), h("a2"), h("a3")]
        }

        fn theirs() -> [String; 3] {
            [h("b1"), h("b2"), h("b3")]
        }

        fn refs(hashes: &[String; 3]) -> [&str; 3] {
            [&hashes[0], &hashes[1], &hashes[2]]
        }

        /// One run erases all of it, every version, with no grace; another
        /// creator's files are untouched. Later runs verify, forget the
        /// requests, and then have nothing to say.
        #[tokio::test]
        async fn a_deleted_accounts_files_go_in_one_run() {
            let m = bucket();
            let (ours, theirs) = (ours(), theirs());
            stored(&m, U, refs(&ours));
            stored(&m, U2, refs(&theirs));
            m.insert("moderation/audit/1", format!("{U} was here"));
            let kept = left(&m, U2, refs(&theirs)).await;
            let accounts = deleted();

            let report = sweep(&m, &accounts, true, NOW).await;
            assert_eq!(report.failures, 0, "{report}");
            assert!(
                has(
                    &report,
                    &format!("account {U}: deleted (deletedAt {AT}), 3 recordings")
                ),
                "{report}"
            );
            assert_eq!(left(&m, U, refs(&ours)).await, BTreeSet::new(), "{report}");
            assert!(m.get("moderation/audit/1").await.unwrap().is_some());
            let mut now = left(&m, U2, refs(&theirs)).await;
            // Their own two transitions fold, as in any run.
            now.extend(kept.iter().filter(|k| k.starts_with(TRANSITIONS)).cloned());
            assert_eq!(now, kept, "{report}");

            for run in 1..=2 {
                let later = NOW + run * 86_400;
                m.set_now(later);
                let report = sweep(&m, &accounts, true, later).await;
                assert_eq!(report.failures, 0, "{report}");
            }
            let records: Vec<String> = versions(&m)
                .await
                .into_iter()
                .map(|v| v.key)
                .filter(|k| k.starts_with("deletion-requests/") && k.contains(U))
                .collect();
            assert!(records.is_empty(), "{records:?}");
            let report = sweep(&m, &accounts, true, NOW + 3 * 86_400).await;
            assert!(!report.to_string().contains(U), "{report}");
        }

        /// A pointer keyed `arkavo:<uuid>` is the same account: it is asked
        /// about by its bare id, once.
        #[tokio::test]
        async fn the_account_is_asked_about_by_its_bare_id() {
            let m = bucket();
            let hash = h("a1");
            recording(&m, &hash, &arkavo(U));
            publish_2(&m, &arkavo(U), 1, b"doc", &[&hash]);
            let accounts = FakeAccounts::new(&[(U, Account::Live)]);
            sweep(&m, &accounts, false, NOW).await;
            assert_eq!(accounts.asked(), [U]);
        }

        /// A dry run writes nothing and reports the same items.
        #[tokio::test]
        async fn a_dry_run_reports_what_would_go() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            let before = versions(&m).await;
            let report = sweep(&m, &deleted(), false, NOW).await;
            assert_eq!(versions(&m).await, before);
            assert!(
                has(
                    &report,
                    &format!("account {U}: deleted (deletedAt {AT}), 3 recordings")
                ),
                "{report}"
            );
            let mut expected = vec![format!("would delete subject {U}")];
            expected.extend(ours.iter().map(|h| format!("would delete recording {h}")));
            expected.extend(
                [format!("{U} 1"), format!("{U} 2")]
                    .iter()
                    .map(|d| format!("would delete envelope {}", catalog(d.as_bytes()))),
            );
            for line in expected {
                assert!(has(&report, &line), "{line}\n{report}");
            }
            assert_eq!(report.deleted, 6, "{report}");
        }

        /// An account that is live, or has no record, loses nothing the
        /// grace still holds; only the second is reported.
        #[tokio::test]
        async fn a_live_or_unknown_account_keeps_its_files() {
            for account in [Account::Live, Account::NoRecord] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                stored(&m, U2, refs(&theirs()));
                let accounts = FakeAccounts::new(&[(U, account), (U2, Account::Live)]);
                let report = sweep(&m, &accounts, true, NOW).await;
                assert_eq!(report.deleted, 0, "{account:?}: {report}");
                assert_eq!(
                    has(&report, &format!("kept account {U}: no account record")),
                    account == Account::NoRecord,
                    "{report}"
                );
            }
        }

        fn pointer_of(name: &str) -> String {
            format!("{POINTERS}{name}")
        }

        /// With no account table set, or for a live account, nothing goes
        /// before its 7 days, and an emptied catalog's old pointer versions
        /// never do.
        #[tokio::test]
        async fn a_live_accounts_old_pointers_stay() {
            let live = FakeAccounts::new(&[(U, Account::Live)]);
            for accounts in [None, Some(&live as &dyn Accounts)] {
                let m = bucket();
                m.set_now(NOW - 3 * GRACE);
                publish_2(&m, U, 1, b"doc-1", &[&h("a1")]);
                publish_2(&m, U, 2, b"doc-2", &[]);
                m.set_now(NOW);
                let pointers = m.list_versions(POINTERS).await.unwrap();
                assert_eq!(pointers.len(), 2);
                let report = super::super::sweep(&m, accounts, true, NOW).await.unwrap();
                assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
                assert_eq!(m.list_versions(POINTERS).await.unwrap(), pointers);
            }
        }

        /// A table that knows none of the accounts is the wrong table: the
        /// run stops before it writes.
        #[tokio::test]
        async fn a_table_without_any_of_the_accounts_stops_the_run() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            stored(&m, U2, refs(&theirs()));
            let before = versions(&m).await;
            let aborted = super::super::sweep(&m, Some(&FakeAccounts::new(&[])), true, NOW)
                .await
                .unwrap_err();
            let error = format!("{:#}", aborted.error);
            assert!(error.contains("none of the 2 accounts"), "{error}");
            assert_eq!(versions(&m).await, before);
        }

        /// A bucket that holds nothing of anybody has nobody to look up.
        #[tokio::test]
        async fn an_empty_bucket_is_no_wrong_table() {
            let m = MemObjects::default();
            m.set_now(NOW);
            let report = sweep(&m, &FakeAccounts::new(&[]), true, NOW).await;
            assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
        }

        /// What a delete marker hides is stored all the same: an account
        /// with nothing else is found by its pointer's, or its transition's,
        /// old versions, and they go.
        #[tokio::test]
        async fn versions_under_a_delete_marker_go_too() {
            for hidden in [
                pointer_of(U),
                format!("{TRANSITIONS}{U}/{:020}-{}", 1, h("ee")),
            ] {
                let m = bucket();
                stored(&m, U2, refs(&theirs()));
                m.insert(&hidden, "{}");
                m.delete_current(&hidden);
                let accounts = deleted();
                let dry = sweep(&m, &accounts, false, NOW).await;
                assert!(has(&dry, &format!("would delete subject {U}")), "{dry}");
                let report = sweep(&m, &accounts, true, NOW).await;
                assert_eq!(report.failures, 0, "{report}");
                let keys: Vec<String> = versions(&m).await.into_iter().map(|v| v.key).collect();
                assert!(!keys.contains(&hidden), "{report}");
            }
        }

        /// Beside a deleted account, a live creator whose block and
        /// suspension were lifted keeps everything an operator had asked
        /// for: only the deleted account's word stands in for them.
        #[tokio::test]
        async fn a_live_accounts_lifted_requests_release_nothing() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            let theirs = theirs();
            stored(&m, U2, refs(&theirs));
            for hash in &theirs {
                put(
                    &m,
                    &operator_key(U2, hash),
                    json!({"hash": hash, "subject": U2, "requestedAt": 1, "reason": "asked",
                           "scope": "subject", "state": "pending"}),
                );
            }
            put(
                &m,
                &subject_key(U2),
                json!({"subject": U2, "requestedAt": 1, "reason": "asked", "state": "pending"}),
            );
            let before = left(&m, U2, refs(&theirs)).await;
            let report = sweep(&m, &deleted(), true, NOW).await;
            assert_eq!(report.failures, 0, "{report}");
            let mut now = left(&m, U2, refs(&theirs)).await;
            now.extend(
                before
                    .iter()
                    .filter(|k| k.starts_with(TRANSITIONS))
                    .cloned(),
            );
            assert_eq!(now, before, "{report}");
            // An operator's own requests stay on record.
            assert!(m.get(&subject_key(U2)).await.unwrap().is_some());
            for hash in &theirs {
                assert!(m.get(&operator_key(U2, hash)).await.unwrap().is_some());
            }
        }

        /// What the account check asked for when it read [`U`] as deleted:
        /// for each of `hashes`, and for the subject.
        fn asked_by_the_check(m: &MemObjects, hashes: &[String], state: &str) {
            for hash in hashes {
                put(
                    m,
                    &operator_key(U, hash),
                    json!({"hash": hash, "subject": U, "requestedAt": 1, "reason": "r",
                           "scope": "subject", "state": state, "accountDeleted": true,
                           "deletedAt": (state == "deleted").then_some(1)}),
                );
            }
            put(
                m,
                &subject_key(U),
                json!({"subject": U, "requestedAt": 1, "reason": "r", "state": state,
                       "accountDeleted": true,
                       "deletedAt": (state == "deleted").then_some(1)}),
            );
        }

        /// Requests an earlier run wrote for an account that reads live now
        /// are withdrawn, and none is carried out, blocked and suspended or
        /// not. An operator's stay, whatever their reason.
        #[tokio::test]
        async fn a_live_accounts_deletion_requests_are_withdrawn() {
            for blocked in [false, true] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                asked_by_the_check(&m, &ours[..1], "pending");
                put(
                    &m,
                    &operator_key(U, &ours[1]),
                    json!({"hash": ours[1], "subject": U, "requestedAt": 1,
                           "reason": "account deleted", "scope": "hash", "state": "pending"}),
                );
                if blocked {
                    block_and_suspend(&m, U);
                }
                let live = FakeAccounts::new(&[(U, Account::Live)]);
                let line = format!("account {U}: live, 2 deletion requests withdrawn");
                let dry = sweep(&m, &live, false, NOW).await;
                assert!(has(&dry, &line), "{dry}");
                assert!(m.get(&subject_key(U)).await.unwrap().is_some(), "a dry run");
                let report = sweep(&m, &live, true, NOW).await;
                assert!(has(&report, &line), "{report}");
                assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
                assert_eq!((dry.doubtful, report.doubtful), (1, 1), "{report}");
                assert!(gone(&m, &subject_key(U)).await);
                assert!(gone(&m, &operator_key(U, &ours[0])).await);
                assert!(!gone(&m, &operator_key(U, &ours[1])).await);
            }
        }

        /// The account check's requests are due only while the account reads
        /// deleted, though its catalog block and suspension stand: not with
        /// the check off, not without a row, and not in the run that made
        /// them once a second lookup says live.
        #[tokio::test]
        async fn the_checks_requests_need_a_deleted_account() {
            let off: Option<FakeAccounts> = None;
            let no_row = FakeAccounts::new(&[(U, Account::NoRecord), (U2, Account::Live)]);
            for (accounts, earlier) in [
                (off, true),
                (Some(no_row), true),
                (Some(live().first(U, &[Account::Deleted(AT)])), false),
            ] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                stored(&m, U2, refs(&theirs()));
                block_and_suspend(&m, U);
                if earlier {
                    asked_by_the_check(&m, &ours, "pending");
                }
                let accounts = accounts.as_ref().map(|a| a as &dyn Accounts);
                let report = super::super::sweep(&m, accounts, true, NOW).await.unwrap();
                assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
                for hash in &ours {
                    for key in recording_keys(hash) {
                        assert!(m.get(&key).await.unwrap().is_some(), "{key}: {report}");
                    }
                }
                assert!(m.get(&pointer_of(U)).await.unwrap().is_some(), "{report}");
            }
        }

        /// Once an account reads anything but deleted, it isn't for the rest
        /// of the run, whatever it reads next; the run says so.
        #[tokio::test]
        async fn an_account_read_otherwise_once_is_left_alone() {
            for then in [Account::Live, Account::NoRecord] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                let accounts = deleted().first(U, &[Account::Deleted(AT), then]);
                let report = sweep(&m, &accounts, true, NOW).await;
                assert_eq!((report.deleted, report.failures), (0, 0), "{report}");
                assert_eq!(report.doubtful, 1, "{report}");
                let line = format!("account {U}: read as deleted, then not");
                assert!(has(&report, &line), "{report}");
                for hash in &ours {
                    for key in recording_keys(hash) {
                        assert!(m.get(&key).await.unwrap().is_some(), "{key}: {report}");
                    }
                }
            }
        }

        /// An account an earlier run read as deleted that has no row now: its
        /// requests stay, kept, and the run says so and fails.
        #[tokio::test]
        async fn an_account_once_deleted_without_a_row_now_is_doubtful() {
            let hash = h("a1");
            let of = |key: String, mut record: serde_json::Value| {
                record["accountDeleted"] = json!(true);
                (key, record)
            };
            let requests = [
                of(
                    subject_key(U),
                    json!({"subject": U, "requestedAt": 1, "reason": "r"}),
                ),
                of(
                    operator_key(U, &hash),
                    json!({"hash": hash, "subject": U, "requestedAt": 1, "reason": "r",
                           "scope": "subject"}),
                ),
                of(
                    envelope_key(&hash),
                    json!({"hash": hash, "owner": U, "supersededAt": 1, "source": "observed"}),
                ),
            ];
            for (key, mut request) in requests {
                for (state, at, doubtful) in [("pending", None, 1), ("deleted", Some(NOW), 0)] {
                    let m = bucket();
                    stored(&m, U, refs(&ours()));
                    stored(&m, U2, refs(&theirs()));
                    request["state"] = json!(state);
                    request["deletedAt"] = json!(at);
                    put(&m, &key, &request);
                    let no_row = FakeAccounts::new(&[(U2, Account::Live)]);
                    let report = sweep(&m, &no_row, true, NOW).await;
                    assert_eq!(report.doubtful, doubtful, "{key} {state}: {report}");
                    let line = format!("account {U}: read as deleted, then not");
                    assert_eq!(has(&report, &line), doubtful == 1, "{report}");
                    assert!(m.get(&key).await.unwrap().is_some(), "{key} {state}");
                    assert!(m.get(&pointer_of(U)).await.unwrap().is_some(), "{report}");
                }
            }
        }

        /// An envelope that came back is asked for on the account's word
        /// alone: nothing goes once it reads live, then or later.
        #[tokio::test]
        async fn a_live_accounts_returned_envelope_stays() {
            let m = bucket();
            let hash = returned_envelope(&m, U, b"doc");
            let accounts = live().first(U, &[Account::Deleted(AT)]);
            let document = format!("catalog-documents/{hash}");
            for (day, withdrawn) in [(0, false), (1, true)] {
                let now = NOW + day * 86_400;
                m.set_now(now);
                let report = sweep(&m, &accounts, true, now).await;
                assert!(m.get(&document).await.unwrap().is_some(), "{report}");
                assert_eq!(report.doubtful, 1, "{report}");
                let line = format!("account {U}: live, 1 deletion requests withdrawn");
                assert_eq!(has(&report, &line), withdrawn, "{report}");
            }
            // Superseded as of now, like any envelope nothing names.
            let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
            assert_eq!((r.superseded_at, r.account_deleted), (NOW + 86_400, false));
        }

        /// A run that read a live account as deleted leaves no clock running
        /// on its current envelope: when its pointer goes later, the envelope
        /// has its whole 7 days. An envelope a publish replaced keeps its own.
        #[tokio::test]
        async fn a_misread_account_keeps_its_envelopes_grace() {
            for (then, owner_known) in [
                (Account::Live, true),
                (Account::NoRecord, true),
                (Account::Live, false),
            ] {
                let m = bucket();
                stored(&m, U, refs(&ours()));
                stored(&m, U2, refs(&theirs()));
                let [replaced, current] = ["1", "2"].map(|n| format!("{U} {n}"));
                let [replaced, current] = [replaced, current].map(|d| catalog(d.as_bytes()));
                let document = format!("catalog-documents/{current}");
                if !owner_known {
                    // Its index record still says whose it is.
                    m.insert(&document, "no owner metadata");
                }
                let accounts = live().first(U, &[Account::Deleted(AT), then]);
                let report = sweep(&m, &accounts, true, NOW).await;
                assert_eq!((report.deleted, report.doubtful), (0, 1), "{report}");
                let r: EnvelopeRequest = record(&m, &envelope_key(&current)).await;
                assert_eq!((r.owner.as_deref(), r.account_deleted), (Some(U), true));
                let r: EnvelopeRequest = record(&m, &envelope_key(&replaced)).await;
                assert_eq!((r.superseded_at, r.account_deleted), (NOW - 60, false));

                m.delete_current(&pointer_of(U));
                let hidden = NOW + 8 * 86_400;
                for (now, there) in [
                    (hidden, true),
                    (hidden + GRACE - 1, true),
                    (hidden + GRACE, false),
                ] {
                    m.set_now(now);
                    let report = sweep(&m, &accounts, true, now).await;
                    assert_eq!(report.failures, 0, "{report}");
                    assert_eq!(!gone(&m, &document).await, there, "{now}: {report}");
                }
            }
        }

        /// The verify step asks again too: what came back after a deletion
        /// stays once the account reads otherwise, at either of its lookups.
        #[tokio::test]
        async fn the_verify_step_looks_the_account_up_again() {
            for lookups in 1..=3 {
                let m = bucket();
                let hash = h("a1");
                m.set_now(NOW - 2 * VERIFY_AFTER);
                asked_by_the_check(&m, std::slice::from_ref(&hash), "deleted");
                let blob = format!("blobs/{hash}");
                m.insert(&blob, "blob");
                m.set_now(NOW);
                let accounts = live().first(U, &[Account::Deleted(AT)].repeat(lookups));
                let report = sweep(&m, &accounts, true, NOW).await;
                assert_eq!(report.failures, 0, "{report}");
                // The first read, the verify read, and the one before the delete.
                assert_eq!(gone(&m, &blob).await, lookups == 3, "{lookups}: {report}");
                // Deleted or not: the final read looks it up once more.
                assert_eq!(report.doubtful, 1, "{report}");
            }
        }

        /// Each deleted account is looked up again, not only the first.
        #[tokio::test]
        async fn every_deleted_account_is_looked_up_again() {
            for (gone, live, hashes) in [(U, U2, theirs()), (U2, U, ours())] {
                let m = bucket();
                stored(&m, U, refs(&ours()));
                stored(&m, U2, refs(&theirs()));
                let rows = [(gone, Account::Deleted(AT)), (live, Account::Live)];
                let accounts = FakeAccounts::new(&rows).first(live, &[Account::Deleted(AT)]);
                let report = sweep(&m, &accounts, true, NOW).await;
                assert!(has(&report, &format!("deleted subject {gone}")), "{report}");
                assert!(
                    m.get(&pointer_of(live)).await.unwrap().is_some(),
                    "{report}"
                );
                for hash in &hashes {
                    for key in recording_keys(hash) {
                        assert!(m.get(&key).await.unwrap().is_some(), "{key}: {report}");
                    }
                }
            }
        }

        /// A deleted account's envelope that a live account stored again is
        /// the live account's: it stays, and has its 7 days.
        #[tokio::test]
        async fn an_envelope_another_account_stored_again_stays() {
            // With its index record, or once that is gone.
            for indexed in [true, false] {
                let m = bucket();
                m.set_now(NOW - 2 * VERIFY_AFTER);
                let hash = envelope(&m, U, b"doc");
                put(
                    &m,
                    &envelope_key(&hash),
                    json!({"hash": hash, "owner": U, "supersededAt": 1, "source": "observed",
                           "state": "deleted", "deletedAt": NOW - 2 * VERIFY_AFTER}),
                );
                let document = format!("catalog-documents/{hash}");
                m.insert_with_owner(&document, "doc", U2);
                let index = format!("catalog-indexes/{hash}");
                if indexed {
                    put(&m, &index, index_record(U2, &[]));
                } else {
                    m.delete_current(&index);
                }
                for (run, there) in [(0, true), (1, true), (7, true), (8, false)] {
                    let now = NOW + run * 86_400;
                    m.set_now(now);
                    let report = sweep(&m, &deleted(), true, now).await;
                    assert_eq!(report.failures, 0, "{report}");
                    assert_eq!(!gone(&m, &document).await, there, "day {run}: {report}");
                    let line = format!("stored by another account envelope {hash}");
                    assert_eq!(has(&report, &line), run == 0, "{report}");
                }
            }
        }

        /// The run of one day, with its clock.
        async fn day(m: &MemObjects, accounts: &FakeAccounts, day: i64) -> Report {
            let now = NOW + day * 86_400;
            m.set_now(now);
            sweep(m, accounts, true, now).await
        }

        /// `hash`'s `deleted` request, `owner` its body's.
        fn envelope_tombstone(m: &MemObjects, hash: &str, owner: Option<&str>) {
            put(
                m,
                &envelope_key(hash),
                json!({"hash": hash, "owner": owner, "supersededAt": 1, "source": "observed",
                       "state": "deleted", "deletedAt": m.now()}),
            );
        }

        /// A takedown after a misread leaves nothing: `--all` clears the
        /// account check's envelope request too, which no operator's
        /// replaces, so the envelope gets a request that can fall due.
        #[tokio::test]
        async fn a_takedown_after_a_misread_takes_the_envelope() {
            let off: Option<FakeAccounts> = None;
            let no_row = Some(FakeAccounts::new(&[(U2, Account::Live)]));
            for accounts in [off, no_row] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                stored(&m, U2, refs(&theirs()));
                let misread = live().first(U, &[Account::Deleted(AT)]);
                let report = day(&m, &misread, 0).await;
                assert_eq!((report.deleted, report.doubtful), (0, 1), "{report}");

                block_and_suspend(&m, U);
                request_all(&m, U, "takedown", NOW).await.unwrap();
                let accounts = accounts.as_ref().map(|a| a as &dyn Accounts);
                for run in [1, 8, 9] {
                    let now = NOW + run * 86_400;
                    m.set_now(now);
                    let report = super::super::sweep(&m, accounts, true, now).await.unwrap();
                    assert_eq!((report.failures, report.doubtful), (0, 0), "{report}");
                }
                let left = left(&m, U, refs(&ours)).await;
                let left: Vec<_> = left
                    .iter()
                    .filter(|key| !key.starts_with("moderation/"))
                    .collect();
                assert!(left.is_empty(), "{left:?}");
            }
        }

        /// A misread also takes the place of a takedown's tombstone, and its
        /// withdrawal removes that: a pointer that landed late then stays,
        /// until `--all` is run again, which takes all of it.
        #[tokio::test]
        async fn a_takedown_a_misread_forgot_is_asked_for_again() {
            let m = bucket();
            let hash = h("a1");
            block_and_suspend(&m, U);
            m.set_now(NOW - 60);
            subject_request(&m, U);
            let accounts = live();
            day(&m, &accounts, 0).await;
            recording(&m, &hash, U);
            publish_2(&m, U, 9, b"late", &[&hash]);

            let misread = live().first(U, &[Account::Deleted(AT)]);
            day(&m, &misread, 1).await;
            let report = day(&m, &accounts, 2).await;
            assert_eq!(report.doubtful, 1, "{report}");
            day(&m, &accounts, 20).await;
            assert!(!gone(&m, &pointer_of(U)).await, "the takedown is forgotten");

            request_all(&m, U, "again", m.now()).await.unwrap();
            for run in [21, 28, 29] {
                let report = day(&m, &accounts, run).await;
                assert_eq!((report.failures, report.doubtful), (0, 0), "{report}");
            }
            let late = catalog(b"late");
            for key in [
                vec![pointer_of(U)],
                recording_keys(&hash).to_vec(),
                envelope_keys(&late).to_vec(),
            ]
            .concat()
            {
                assert!(gone(&m, &key).await, "{key}");
            }
        }

        /// A publish stores its index record before its document: that alone
        /// says the envelope is another account's now.
        #[tokio::test]
        async fn an_index_record_alone_says_who_stored_an_envelope_again() {
            let m = bucket();
            m.set_now(NOW - 2 * VERIFY_AFTER);
            let hash = catalog(b"doc");
            envelope_tombstone(&m, &hash, Some(U));
            let index = format!("catalog-indexes/{hash}");
            put(&m, &index, index_record(U2, &[]));
            for (run, there) in [(0, true), (1, true), (7, true), (8, false)] {
                let report = day(&m, &deleted(), run).await;
                assert_eq!(report.failures, 0, "{report}");
                assert_eq!(!gone(&m, &index).await, there, "day {run}: {report}");
            }
        }

        /// An envelope another account stored, which the stored pointer of an
        /// account read as deleted names, is not observed while that pointer
        /// is there: its 7 days start in a run after the pointer went.
        #[tokio::test]
        async fn a_misread_starts_no_clock_on_an_envelope_its_pointer_names() {
            let prefixed = arkavo(U);
            for (sub, misread, from) in [(U, true, 9), (prefixed.as_str(), true, 9), (U, false, 1)]
            {
                let pointer = pointer_of(sub);
                let m = bucket();
                let hash = envelope(&m, U2, b"shared");
                publish_2(&m, sub, 1, b"shared", &[]);
                let document = format!("catalog-documents/{hash}");
                m.insert_with_owner(&document, "shared", U2);
                let accounts = if misread {
                    live().first(U, &[Account::Deleted(AT)])
                } else {
                    deleted()
                };
                let report = day(&m, &accounts, 0).await;
                assert_eq!(gone(&m, &pointer).await, !misread, "{report}");
                assert!(gone(&m, &envelope_key(&hash)).await, "{report}");
                if misread {
                    day(&m, &accounts, 1).await;
                    m.delete_current(&pointer);
                }
                for (run, there) in [(from, true), (from + 6, true), (from + 7, false)] {
                    let report = day(&m, &accounts, run).await;
                    assert_eq!(report.failures, 0, "{report}");
                    assert_eq!(!gone(&m, &document).await, there, "day {run}: {report}");
                }
            }
        }

        /// A deleted envelope stored again under an owner that is no subject
        /// is nobody's: it stays, whatever its index record and its age say,
        /// the run does everything else, and fails.
        #[tokio::test]
        async fn a_returned_envelope_with_an_unreadable_owner_stays() {
            for (written, delete) in [(0, true), (0, false), (3 * VERIFY_AFTER, true)] {
                let m = bucket();
                m.set_now(NOW - 4 * VERIFY_AFTER);
                stored(&m, U, refs(&ours()));
                let hash = envelope(&m, U, b"doc");
                envelope_tombstone(&m, &hash, Some(U));
                m.set_now(m.now() + written);
                let document = format!("catalog-documents/{hash}");
                m.insert_with_owner(&document, "doc", "no subject");
                m.set_now(NOW);
                for _ in 0..2 {
                    let report = sweep(&m, &deleted(), delete, NOW).await;
                    assert_eq!(report.failures, 1, "{report}");
                    let line = format!(
                        "failed envelope {hash}: {document} unreadable: \
                         its owner \"no subject\" is not a subject"
                    );
                    assert!(has(&report, &line), "{report}");
                    for key in envelope_keys(&hash) {
                        assert!(!gone(&m, &key).await, "{key}: {report}");
                    }
                    assert_eq!(gone(&m, &pointer_of(U)).await, delete, "{report}");
                }
            }
        }

        /// One a pointer names is that catalog's, as with the check off.
        #[tokio::test]
        async fn a_current_envelope_with_an_unreadable_owner_is_forgotten() {
            let m = bucket();
            m.set_now(NOW - 2 * VERIFY_AFTER);
            let hash = envelope(&m, U2, b"doc");
            envelope_tombstone(&m, &hash, Some(U));
            publish_2(&m, U2, 1, b"doc", &[]);
            m.insert_with_owner(&format!("catalog-documents/{hash}"), "doc", "no subject");
            let report = day(&m, &deleted(), 0).await;
            let line = format!("current again envelope {hash}");
            assert!(has(&report, &line), "{report}");
            assert_eq!(report.failures, 0, "{report}");
        }

        /// A document is read for its owner only with the check on, and only
        /// for a deleted envelope that has objects again; a read that fails
        /// then stops the run before it writes.
        #[tokio::test]
        async fn only_a_returned_envelopes_document_is_read() {
            for (case, stopped) in [
                ("off", false),
                ("pending", false),
                ("empty", false),
                ("returned", true),
            ] {
                let m = bucket();
                stored(&m, U, refs(&ours()));
                let hash = envelope(&m, U2, b"doc");
                if case == "pending" {
                    envelope_request(&m, &hash, U2, NOW);
                } else {
                    envelope_tombstone(&m, &hash, Some(U2));
                }
                if case == "empty" {
                    for key in envelope_keys(&hash) {
                        m.delete_current(&key);
                    }
                }
                m.fail_on(&format!("catalog-documents/{hash}"), Op::Get);
                let accounts = deleted();
                let accounts = (case != "off").then_some(&accounts as &dyn Accounts);
                let before = versions(&m).await;
                let ran = super::super::sweep(&m, accounts, true, NOW).await;
                assert_eq!(ran.is_err(), stopped, "{case}");
                if stopped {
                    assert_eq!(versions(&m).await, before);
                } else {
                    assert_eq!(ran.unwrap().failures, 0, "{case}");
                }
            }
        }

        /// Another account's publish stores its index record first: while its
        /// document is still the deleted account's, late or left over, the
        /// index record already says whose the envelope is.
        #[tokio::test]
        async fn a_publish_under_way_makes_an_envelope_another_accounts() {
            // The deleted account's request: a tombstone of this age, the
            // check's still pending, one from before its deletion, or none.
            for request in [
                Some(1_800),
                Some(7_200),
                Some(86_400),
                Some(0),
                Some(-1),
                None,
            ] {
                let m = bucket();
                m.set_now(NOW - 86_400);
                let hash = envelope(&m, U, b"doc");
                match request {
                    None => {}
                    Some(0) => marked_envelope(&m, &hash, U),
                    Some(-1) => envelope_request(&m, &hash, U, NOW - 60),
                    Some(age) => {
                        m.set_now(NOW - age);
                        envelope_tombstone(&m, &hash, Some(U));
                    }
                }
                let index = format!("catalog-indexes/{hash}");
                put(&m, &index, index_record(&arkavo(U2), &[]));

                // Its 7 days start on day 0 at the earliest.
                for run in [0, 1, 6] {
                    let report = day(&m, &deleted(), run).await;
                    assert_eq!(report.failures, 0, "{report}");
                    for key in envelope_keys(&hash) {
                        assert!(!gone(&m, &key).await, "{request:?} {run} {key}: {report}");
                    }
                    // A pending request is the other account's from this run.
                    if run == 0 && matches!(request, Some(0 | -1)) {
                        let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
                        assert_eq!((r.owner.as_deref(), r.superseded_at), (Some(U2), NOW));
                        let line = format!("stored by another account envelope {hash}");
                        assert!(has(&report, &line), "{report}");
                    }
                }
                let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
                assert!(!r.account_deleted, "{request:?}: {r:?}");
                // The publish finishes: nothing is missing.
                let document = format!("catalog-documents/{hash}");
                m.insert_with_owner(&document, "doc", U2);
                publish_2(&m, U2, 1, b"doc", &[]);
                let report = day(&m, &deleted(), 30).await;
                assert_eq!(report.failures, 0, "{report}");
                assert!(!gone(&m, &index).await, "{report}");
            }
        }

        /// Published in full, the envelope needs no request at all.
        #[tokio::test]
        async fn a_finished_publish_leaves_no_request_of_the_deleted_account() {
            let m = bucket();
            let hash = envelope(&m, U2, b"doc");
            marked_envelope(&m, &hash, U);
            publish_2(&m, U2, 1, b"doc", &[]);
            put(
                &m,
                &format!("catalog-indexes/{hash}"),
                index_record(U2, &[]),
            );
            let report = day(&m, &deleted(), 0).await;
            assert_eq!(report.failures, 0, "{report}");
            assert!(gone(&m, &envelope_key(&hash)).await, "{report}");
        }

        /// With the check off the document alone says whose an envelope is.
        #[tokio::test]
        async fn without_the_check_the_document_names_the_owner() {
            let m = bucket();
            let hash = envelope(&m, U, b"doc");
            put(
                &m,
                &format!("catalog-indexes/{hash}"),
                index_record(U2, &[]),
            );
            super::super::sweep(&m, None, true, NOW).await.unwrap();
            let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
            assert_eq!(r.owner.as_deref(), Some(U));
        }

        /// Nor does a deleted account's late index record make another
        /// account's document its own.
        #[tokio::test]
        async fn a_late_index_record_takes_no_other_accounts_envelope() {
            let m = bucket();
            let hash = envelope(&m, U2, b"doc");
            put(&m, &format!("catalog-indexes/{hash}"), index_record(U, &[]));
            for (run, there) in [(0, true), (1, true), (6, true), (7, false)] {
                let report = day(&m, &deleted(), run).await;
                assert_eq!(report.failures, 0, "{report}");
                for key in envelope_keys(&hash) {
                    assert_eq!(!gone(&m, &key).await, there, "day {run} {key}: {report}");
                }
            }
        }

        /// The account check's pending request for `hash`, `owner`'s.
        fn marked_envelope(m: &MemObjects, hash: &str, owner: &str) {
            put(
                m,
                &envelope_key(hash),
                json!({"hash": hash, "owner": owner, "supersededAt": 1, "source": "observed",
                       "state": "pending", "accountDeleted": true}),
            );
        }

        /// The same whenever in a run that publish starts: its index record
        /// is there after the run.
        #[tokio::test]
        async fn a_publish_that_starts_during_a_run_keeps_its_index_record() {
            // Which came back, how long ago the deletion was (0: the check's
            // request is pending; -1: one from before; -2: none), and whether
            // the account still reads deleted (else its request is as old as
            // it gets, and the verify step deletes what came back).
            for (back, age, reads_deleted) in [
                (&[1][..], 7_200, true),
                (&[0, 1], 7_200, true),
                (&[0, 1], 1_800, true),
                (&[0, 1], 7_200, false),
                (&[0, 1, 2], 0, true),
                (&[0, 1, 2], -1, true),
                (&[0, 1, 2], -2, true),
            ] {
                let seeded = || {
                    let m = bucket();
                    m.set_now(NOW - 2 * GRACE);
                    let hash = envelope(&m, U, b"doc");
                    m.set_now(NOW - age);
                    match age {
                        -2 => {}
                        -1 => envelope_request(&m, &hash, U, NOW - 60),
                        0 => marked_envelope(&m, &hash, U),
                        _ => envelope_tombstone(&m, &hash, Some(U)),
                    }
                    for (i, key) in envelope_keys(&hash).iter().enumerate() {
                        if !back.contains(&i) {
                            m.delete_current(key);
                        }
                    }
                    m.set_now(NOW);
                    (m, hash)
                };
                let accounts = || if reads_deleted { deleted() } else { live() };
                let (m, hash) = seeded();
                let before = m.calls();
                let report = sweep(&m, &accounts(), true, NOW).await;
                let calls = m.calls() - before;
                assert_eq!(report.failures, 0, "{report}");
                let [document, ..] = envelope_keys(&hash);
                assert!(gone(&m, &document).await, "{back:?}: {report}");

                for n in 1..=calls {
                    let (m, hash) = seeded();
                    let index = format!("catalog-indexes/{hash}");
                    let theirs = index.clone();
                    m.on_nth_call(n, move |m| put(m, &theirs, index_record(U2, &[])));
                    let report = sweep(&m, &accounts(), true, NOW).await;
                    assert_eq!(report.failures, 0, "{report}");
                    let case = format!("{back:?} {age} {reads_deleted}, call {n}/{calls}");
                    assert!(!gone(&m, &index).await, "{case}: {report}");
                }
            }
        }

        const U3: &str = "750e8400-e29b-41d4-a716-446655440000";
        const U4: &str = "850e8400-e29b-41d4-a716-446655440000";

        fn index_of(hash: &str) -> String {
            format!("catalog-indexes/{hash}")
        }

        /// While its document's owner is live, an envelope is that account's,
        /// whoever's its index record is: a hold on its catalog keeps it.
        #[tokio::test]
        async fn a_live_accounts_document_keeps_its_catalogs_hold() {
            let m = bucket();
            let hash = envelope(&m, U, b"doc");
            put(&m, &index_of(&hash), index_record(U2, &[]));
            catalog_block(&m, U);
            for run in [0, 1, 8, 40] {
                let report = day(&m, &live(), run).await;
                assert_eq!(report.failures, 0, "{report}");
                for key in envelope_keys(&hash) {
                    assert!(!gone(&m, &key).await, "day {run} {key}: {report}");
                }
            }
            let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
            assert_eq!(r.owner.as_deref(), Some(U));
        }

        /// While a live account's catalog is hidden, the document naming it
        /// stays, whoever the envelope's request names after one wrong
        /// lookup, and goes in the first run after the hold is lifted.
        #[tokio::test]
        async fn a_hold_keeps_its_accounts_document_after_a_misread() {
            for suspended in [false, true] {
                for misread in [1, 2, 3, 6] {
                    let m = bucket();
                    recording(&m, &h("1a"), U);
                    let hash = envelope(&m, U, b"doc");
                    put(&m, &index_of(&hash), index_record(U2, &[]));
                    let hold = if suspended {
                        let key = format!("moderation/suspensions/{U}");
                        put(
                            &m,
                            &key,
                            json!({"subject": U, "reason": "r", "hideCatalog": true, "by": "op",
                                   "at": 1}),
                        );
                        key
                    } else {
                        catalog_block(&m, U);
                        format!("moderation/catalog-blocks/{U}")
                    };
                    let line = format!("kept envelope {hash}: owner hidden");
                    for run in 0..=misread + 9 {
                        let accounts = if run == misread {
                            live().first(U, &[Account::Deleted(AT)])
                        } else {
                            live()
                        };
                        if run >= misread + 7 {
                            let now = NOW + run * 86_400;
                            m.set_now(now);
                            let report = sweep(&m, &accounts, false, now).await;
                            assert!(has(&report, &line), "{misread} {run}: {report}");
                            assert_eq!(report.deleted, 0, "{misread} {run}: {report}");
                        }
                        let report = day(&m, &accounts, run).await;
                        for key in envelope_keys(&hash) {
                            let case = format!("{suspended} {misread}, day {run} {key}");
                            assert!(!gone(&m, &key).await, "{case}: {report}");
                        }
                        if run >= misread + 7 {
                            assert!(has(&report, &line), "{misread} {run}: {report}");
                        }
                    }
                    m.delete_current(&hold);
                    let report = day(&m, &live(), misread + 10).await;
                    for key in envelope_keys(&hash) {
                        assert!(gone(&m, &key).await, "{misread} {key}: {report}");
                    }
                }
            }
        }

        /// The hold of the account a document names counts while that account
        /// is live and hasn't been asked to give everything up. One the run
        /// hadn't looked up is looked up twice: one wrong answer costs
        /// nothing.
        #[tokio::test]
        async fn a_documents_hold_counts_while_its_account_is_live() {
            let gone_at = Account::Deleted(AT);
            // Whether U has anything else stored, so is looked up at first;
            // its lookups; whether `--all` was asked for it; what stays.
            for (stored, first, row, released, stays) in [
                (false, vec![], Account::Live, false, true),
                (false, vec![], gone_at, false, false),
                (false, vec![gone_at], Account::Live, false, true),
                (false, vec![Account::Live], gone_at, false, true),
                (false, vec![], Account::NoRecord, false, true),
                (true, vec![Account::Live], gone_at, false, true),
                (true, vec![], Account::Live, true, false),
                (true, vec![], gone_at, false, false),
            ] {
                for delete in [false, true] {
                    let case = format!("{stored} {first:?} {row:?} {released} {delete}");
                    let m = bucket();
                    let hash = envelope(&m, U, b"doc");
                    put(&m, &index_of(&hash), index_record(U2, &[]));
                    envelope_request(&m, &hash, U2, NOW - GRACE);
                    block_and_suspend(&m, U);
                    if stored {
                        recording(&m, &h("1a"), U);
                    }
                    if released {
                        subject_request(&m, U);
                    }
                    let accounts =
                        FakeAccounts::new(&[(U, row), (U2, Account::Live)]).first(U, &first);
                    let report = sweep(&m, &accounts, delete, NOW).await;
                    let kept = format!("kept envelope {hash}: owner hidden");
                    assert_eq!(has(&report, &kept), stays, "{case}: {report}");
                    let there = !gone(&m, &format!("{DOCUMENTS}{hash}")).await;
                    assert_eq!(there, stays || !delete, "{case}: {report}");
                    // Only an account read two ways is doubted.
                    let split = first == [gone_at] && row != gone_at;
                    assert_eq!(report.doubtful, usize::from(split), "{case}: {report}");
                    // One whose hold is over is named, once.
                    let line = format!("account {U}: deleted (deletedAt {AT}), ");
                    let lines = report.lines.iter().filter(|l| l.starts_with(&line));
                    let named = !stays && row == gone_at;
                    assert_eq!(lines.count(), usize::from(named), "{case}: {report}");
                }
            }
        }

        /// With the check off, only the request's owner's hold counts, as
        /// ever; and with nothing hidden there is none. Neither reads the
        /// document.
        #[tokio::test]
        async fn without_the_check_or_a_hidden_catalog_no_document_is_read() {
            for (check, hidden) in [(false, true), (true, false)] {
                for (index, document) in [(U, U2), (U2, U)] {
                    for delete in [false, true] {
                        let m = bucket();
                        let hash = envelope(&m, document, b"doc");
                        put(&m, &index_of(&hash), index_record(index, &[]));
                        envelope_request(&m, &hash, U2, NOW - GRACE);
                        if hidden {
                            catalog_block(&m, U);
                        }
                        m.fail_on(&format!("{DOCUMENTS}{hash}"), Op::Get);
                        let accounts = live();
                        let accounts = check.then_some(&accounts as &dyn Accounts);
                        let report = super::super::sweep(&m, accounts, delete, NOW)
                            .await
                            .unwrap_or_else(|a| panic!("{:#}", a.error));
                        let case = format!("{check} {index} {delete}: {report}");
                        assert_eq!((report.deleted, report.failures), (1, 0), "{case}");
                    }
                }
            }
        }

        /// Once those two lookups differ, that account's hold stands for the
        /// rest of the run, and the run fails.
        #[tokio::test]
        async fn a_documents_owner_read_two_ways_keeps_its_hold() {
            for delete in [false, true] {
                let m = bucket();
                let hashes = [b"doc 1", b"doc 2"].map(|doc| {
                    let hash = envelope(&m, U, doc);
                    put(&m, &index_of(&hash), index_record(U2, &[]));
                    envelope_request(&m, &hash, U2, NOW - GRACE);
                    hash
                });
                catalog_block(&m, U);
                let accounts = deleted().first(U, &[Account::Deleted(AT), Account::Live]);
                let report = sweep(&m, &accounts, delete, NOW).await;
                for hash in hashes {
                    let line = format!("kept envelope {hash}: owner hidden");
                    assert!(has(&report, &line), "{report}");
                }
                let line = format!("account {U}: read as deleted, then not");
                assert!(has(&report, &line), "{report}");
                assert_eq!((report.failures, report.doubtful), (0, 1), "{report}");
            }
        }

        /// A recording a dry run would delete isn't also verified: another
        /// request's old tombstone for it waits, as in the `--delete` run.
        #[tokio::test]
        async fn a_dry_run_verifies_no_recording_it_would_delete() {
            let hash = h("1a");
            let old = |extra: serde_json::Value| {
                let mut r = json!({"hash": hash, "subject": U2, "requestedAt": 1,
                                   "state": "deleted", "deletedAt": NOW - 3 * VERIFY_AFTER});
                let extra = extra.as_object().unwrap().clone();
                r.as_object_mut().unwrap().extend(extra);
                r
            };
            let dropped = (recording_key(U2, &hash), old(json!({"seq": 1})));
            let asked = old(json!({"reason": "r", "scope": "hash"}));
            let asked = (operator_key(U2, &hash), asked);
            for (delete, verb, (key, old)) in [
                (false, "would delete", &dropped),
                (false, "would delete", &asked),
                (true, "deleted", &dropped),
                (true, "deleted", &asked),
            ] {
                let m = bucket();
                m.set_now(NOW - 3 * VERIFY_AFTER);
                put(&m, key, old);
                m.set_now(NOW - VERIFY_AFTER);
                recording(&m, &hash, U);
                put(
                    &m,
                    &format!("moderation/blocks/{hash}"),
                    json!({"hash": hash, "reason": "r", "by": "op", "at": 1}),
                );
                put(
                    &m,
                    &operator_key(U, &hash),
                    json!({"hash": hash, "subject": U, "requestedAt": 1, "reason": "r",
                           "scope": "hash", "state": "pending"}),
                );
                m.set_now(NOW);
                let report = sweep(&m, &live(), delete, NOW).await;
                let id = format!("recording {hash}");
                let lines: Vec<_> = report.lines.iter().filter(|l| l.contains(&id)).collect();
                assert_eq!(lines, [&format!("{verb} {id}")], "{report}");
            }
        }

        /// So when they differ between two envelopes: the hold is back for
        /// the rest of the run.
        #[tokio::test]
        async fn a_hold_that_ended_is_back_once_its_account_reads_otherwise() {
            let gone_at = Account::Deleted(AT);
            for (otherwise, went) in [
                (vec![Account::Live], 1),
                (vec![Account::NoRecord], 1),
                (vec![gone_at, Account::Live], 1),
                (vec![], 3),
            ] {
                for delete in [false, true] {
                    let m = bucket();
                    for doc in [b"doc 1", b"doc 2", b"doc 3"] {
                        let hash = envelope(&m, U, doc);
                        put(&m, &index_of(&hash), index_record(U2, &[]));
                        envelope_request(&m, &hash, U2, NOW - GRACE);
                    }
                    catalog_block(&m, U);
                    let first = [vec![gone_at, gone_at], otherwise.clone()].concat();
                    let accounts = deleted().first(U, &first);
                    let report = sweep(&m, &accounts, delete, NOW).await;
                    assert_eq!((report.deleted, report.kept), (went, 3 - went), "{report}");
                    let split = went < 3;
                    assert_eq!(report.doubtful, usize::from(split), "{report}");
                    let line = format!("account {U}: read as deleted, then not");
                    assert_eq!(has(&report, &line), split, "{report}");
                    let line = format!("account {U}: deleted (deletedAt {AT}), 0 recordings");
                    assert_eq!(has(&report, &line), !split, "{report}");
                }
            }
        }

        /// A run that stops after a hold ended still names the account.
        #[tokio::test]
        async fn an_aborted_run_names_the_account_whose_hold_ended() {
            for delete in [false, true] {
                let m = bucket();
                let hashes = [b"doc 1", b"doc 2"].map(|doc| {
                    let hash = envelope(&m, U, doc);
                    put(&m, &index_of(&hash), index_record(U2, &[]));
                    envelope_request(&m, &hash, U2, NOW - GRACE);
                    hash
                });
                catalog_block(&m, U);
                // U2 at first, then U twice for the first envelope.
                let accounts = deleted().failing_after(3);
                let stopped = super::super::sweep(&m, Some(&accounts), delete, NOW)
                    .await
                    .unwrap_err();
                let report = &stopped.report;
                assert_eq!(accounts.asked(), [U2, U, U], "{report}");
                let error = format!("{:#}", stopped.error);
                assert!(error.contains("the account table is down"), "{error}");
                assert_eq!((report.deleted, report.doubtful), (1, 0), "{report}");
                let line = format!("account {U}: deleted (deletedAt {AT}), 0 recordings");
                assert!(has(report, &line), "{report}");
                let mut left = 0;
                for hash in &hashes {
                    let document = format!("{DOCUMENTS}{hash}");
                    left += usize::from(!gone(&m, &document).await);
                }
                assert_eq!(left, if delete { 1 } else { 2 }, "{report}");
            }
        }

        /// The index record's account's hold counts as the document's does.
        #[tokio::test]
        async fn a_hold_keeps_what_its_accounts_index_record_names() {
            for delete in [false, true] {
                let m = bucket();
                let hash = envelope(&m, U2, b"doc");
                put(&m, &index_of(&hash), index_record(&arkavo(U), &[]));
                envelope_request(&m, &hash, U2, NOW - GRACE);
                catalog_block(&m, U);
                let report = sweep(&m, &live(), delete, NOW).await;
                let line = format!("kept envelope {hash}: owner hidden");
                assert!(has(&report, &line), "{report}");
                assert!(!gone(&m, &index_of(&hash)).await, "{report}");
            }
        }

        /// So for an envelope that came back after its deletion.
        #[tokio::test]
        async fn a_hold_keeps_a_returned_document() {
            for delete in [false, true] {
                let m = bucket();
                m.set_now(NOW - 2 * VERIFY_AFTER);
                let hash = envelope(&m, U, b"doc");
                put(&m, &index_of(&hash), index_record(U2, &[]));
                envelope_tombstone(&m, &hash, None);
                catalog_block(&m, U);
                m.set_now(NOW);
                let report = sweep(&m, &live(), delete, NOW).await;
                let line = format!("kept envelope {hash}: owner hidden");
                assert!(has(&report, &line), "{report}");
                assert!(!gone(&m, &format!("{DOCUMENTS}{hash}")).await, "{report}");
            }
        }

        /// A document that names nobody, stored long after a deleted
        /// account's envelope went, is that account's: it goes.
        #[tokio::test]
        async fn a_returned_document_naming_nobody_is_its_tombstones() {
            let m = bucket();
            m.set_now(NOW - 4 * VERIFY_AFTER);
            let hash = catalog(b"doc");
            envelope_tombstone(&m, &hash, Some(U));
            m.set_now(NOW - VERIFY_AFTER);
            let document = format!("{DOCUMENTS}{hash}");
            m.insert(&document, "doc");
            m.set_now(NOW);
            let report = sweep(&m, &deleted(), true, NOW).await;
            assert_eq!(report.failures, 0, "{report}");
            assert!(
                has(&report, &format!("deleted envelope {hash}")),
                "{report}"
            );
            assert!(gone(&m, &document).await, "{report}");
        }

        /// A dry run judges tombstones as after its own deletes: a subject's
        /// waits for no envelope that goes in the run, and one it would
        /// forget isn't reported as deleted.
        #[tokio::test]
        async fn a_dry_run_verifies_tombstones_as_the_delete_run_does() {
            for (delete, verified, current) in [
                (
                    false,
                    "would verify",
                    "would forget envelope {}: current again",
                ),
                (true, "verified", "current again envelope {}"),
            ] {
                let m = bucket();
                m.set_now(NOW - 2 * VERIFY_AFTER);
                block_and_suspend(&m, U);
                put(
                    &m,
                    &subject_key(U),
                    json!({"subject": U, "requestedAt": 1, "reason": "r", "state": "deleted",
                           "deletedAt": m.now()}),
                );
                let due = envelope(&m, U, b"old");
                envelope_request(&m, &due, U, NOW - GRACE);
                let back = envelope(&m, U2, b"doc");
                envelope_tombstone(&m, &back, Some(U2));
                publish_2(&m, U2, 1, b"doc", &[]);
                m.set_now(NOW);
                let report = sweep(&m, &live(), delete, NOW).await;
                assert!(has(&report, &format!("{verified} subject {U}")), "{report}");
                assert!(has(&report, &current.replace("{}", &back)), "{report}");
                let line = format!("deleted envelope {back} is current again");
                assert!(!has(&report, &line), "{report}");
            }
        }

        /// Of the accounts its document and its index record name, one that
        /// is live and not the request's keeps an envelope, whichever names
        /// it: it has its 7 days.
        #[tokio::test]
        async fn a_live_account_named_either_way_keeps_an_envelope() {
            // The request's owner, then whom the index record and the
            // document name. U and U2 read deleted, U3 is live.
            for (owner, index, document) in [
                (Some(U), U2, U3),
                (None, U, U3),
                (Some(U), U, U3),
                (Some(U), U3, U2),
                (Some(U), U3, U),
            ] {
                let m = bucket();
                let hash = envelope(&m, document, b"doc");
                put(&m, &index_of(&hash), index_record(index, &[]));
                put(
                    &m,
                    &envelope_key(&hash),
                    json!({"hash": hash, "owner": owner, "supersededAt": NOW - 60,
                           "source": "transition", "state": "pending"}),
                );
                let accounts = FakeAccounts::new(&[
                    (U, Account::Deleted(AT)),
                    (U2, Account::Deleted(AT)),
                    (U3, Account::Live),
                ]);
                for run in [0, 1, 6] {
                    let report = day(&m, &accounts, run).await;
                    assert_eq!(report.failures, 0, "{report}");
                    for key in envelope_keys(&hash) {
                        let case = format!("{owner:?} {index} {document}, day {run}");
                        assert!(!gone(&m, &key).await, "{case} {key}: {report}");
                    }
                }
            }
        }

        /// A dry run says of each envelope what `--delete` then does.
        #[tokio::test]
        async fn a_dry_run_judges_an_envelope_as_the_delete_run_does() {
            const FORGET: [&str; 2] = [
                "would forget envelope {}: stored by another account",
                "stored by another account envelope {}",
            ];
            const AGAIN: [&str; 2] = ["would delete again envelope {}", "recreated envelope {}"];
            let accounts = deleted();
            let (pending, deleted) = (State::Pending, State::Deleted);
            // U reads deleted, U2 is live.
            for (state, owner, index, document, lines) in [
                (deleted, None, U2, U, FORGET),
                (deleted, Some(U2), U, U2, AGAIN),
                (deleted, Some(U), U2, U, FORGET),
                (pending, Some(U), U2, U, FORGET),
                (pending, Some(U), U, U2, FORGET),
            ] {
                let m = bucket();
                m.set_now(NOW - 2 * VERIFY_AFTER);
                stored(&m, U, refs(&ours()));
                let hash = envelope(&m, document, b"doc");
                put(&m, &index_of(&hash), index_record(index, &[]));
                let marked = state == pending;
                put(
                    &m,
                    &envelope_key(&hash),
                    json!({"hash": hash, "owner": owner, "supersededAt": 1, "source": "observed",
                           "state": if marked { "pending" } else { "deleted" },
                           "accountDeleted": marked,
                           "deletedAt": (!marked).then(|| m.now())}),
                );
                m.set_now(NOW);
                let before = versions(&m).await;
                for (delete, line) in [false, true].into_iter().zip(lines) {
                    let report = sweep(&m, &accounts, delete, NOW).await;
                    let case = format!("{state:?} {owner:?} {index} {document}");
                    assert!(has(&report, &line.replace("{}", &hash)), "{case}: {report}");
                    let others = report.to_string();
                    let goes = [
                        format!("delete envelope {hash}"),
                        format!("deleted envelope {hash}"),
                    ];
                    assert!(!goes.iter().any(|l| others.contains(l)), "{case}: {report}");

                    if !delete {
                        assert_eq!(versions(&m).await, before, "{case}");
                    }
                }
            }
        }

        /// So for an envelope whose request the run itself makes, from the
        /// deleted account's last publish.
        #[tokio::test]
        async fn a_dry_run_judges_a_folded_request_as_the_delete_run_does() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            let hash = catalog(format!("{U} 1").as_bytes());
            put(&m, &index_of(&hash), index_record(U2, &[]));
            assert!(m.get(&envelope_key(&hash)).await.unwrap().is_none());
            let accounts = deleted();
            let before = versions(&m).await;
            let report = sweep(&m, &accounts, false, NOW).await;
            let line = format!("would forget envelope {hash}: stored by another account");
            assert!(has(&report, &line), "{report}");
            let goes = format!("would delete envelope {hash}");
            assert!(!has(&report, &goes), "{report}");
            assert_eq!(versions(&m).await, before);
            let report = sweep(&m, &accounts, true, NOW).await;
            let line = format!("stored by another account envelope {hash}");
            assert!(has(&report, &line), "{report}");
            assert!(!gone(&m, &index_of(&hash)).await, "{report}");
        }

        /// Whoever the request, the index record and the document name, both
        /// runs say the same one thing of the envelope.
        #[tokio::test]
        async fn a_dry_run_and_a_delete_run_agree_on_every_owner() {
            let accounts = FakeAccounts::new(&[
                (U, Account::Deleted(AT)),
                (U2, Account::Live),
                (U3, Account::Live),
                (U4, Account::Deleted(AT)),
            ]);
            let owners = [
                None,
                Some(U),
                Some(U2),
                Some(U3),
                Some(U4),
                Some("no subject"),
            ];
            let mut cases = 0;
            for owner in &owners[..5] {
                for index in &owners[..5] {
                    for document in owners {
                        for (state, marked) in
                            [("pending", false), ("pending", true), ("deleted", false)]
                        {
                            let case = format!("{state} {marked} {owner:?} {index:?} {document:?}");
                            let mut said = Vec::new();
                            for delete in [false, true] {
                                let m = bucket();
                                m.set_now(NOW - 2 * VERIFY_AFTER);
                                // Every account has something, so each is looked up.
                                for (n, sub) in [U, U2, U3, U4].into_iter().enumerate() {
                                    recording(&m, &h(["1a", "1b", "1c", "1d"][n]), sub);
                                }
                                let hash = envelope(&m, document.unwrap_or(U), b"doc");
                                if document.is_none() {
                                    m.insert(&format!("{DOCUMENTS}{hash}"), "doc");
                                }
                                match index {
                                    Some(sub) => put(&m, &index_of(&hash), index_record(sub, &[])),
                                    None => m.delete_current(&index_of(&hash)),
                                }
                                put(
                                    &m,
                                    &envelope_key(&hash),
                                    json!({"hash": hash, "owner": owner, "supersededAt": NOW - 60,
                                           "source": "observed", "state": state,
                                           "accountDeleted": marked,
                                           "deletedAt": (state == "deleted").then(|| m.now())}),
                                );
                                m.set_now(NOW);
                                let ran =
                                    super::super::sweep(&m, Some(&accounts), delete, NOW).await;
                                let report = match ran {
                                    Ok(report) => report,
                                    Err(stopped) => {
                                        said.push(vec![stopped.error.to_string()]);
                                        continue;
                                    }
                                };
                                let id = format!("envelope {hash}");
                                let lines = report.lines.iter().filter(|l| l.contains(&id));
                                said.push(lines.map(|l| in_a_dry_run(l, &id)).collect::<Vec<_>>());
                            }
                            assert_eq!(said[0], said[1], "{case}");
                            assert!(said[0].len() <= 2, "{case}: {said:?}");
                            cases += 1;
                        }
                    }
                }
            }
            assert_eq!(cases, 450);
        }

        /// What a dry run says where a `--delete` run says `line`, of `id`.
        fn in_a_dry_run(line: &str, id: &str) -> String {
            for (did, would) in [("deleted", "delete"), ("recreated", "delete again")] {
                if line == format!("{did} {id}") {
                    return format!("would {would} {id}");
                }
            }
            for why in [ANOTHERS, CURRENT_AGAIN, FRESH] {
                if line == format!("{why} {id}") {
                    return format!("would forget {id}: {why}");
                }
            }
            line.to_string()
        }

        /// An unreadable owner comes before any index record: the envelope
        /// is reported as failed, in a dry run too, and never as deleted.
        #[tokio::test]
        async fn an_unreadable_owner_comes_before_the_index_record() {
            for (index, marked) in [(U, true), (U2, true), (U, false), (U2, false)] {
                for delete in [false, true] {
                    let m = bucket();
                    m.set_now(NOW - 2 * VERIFY_AFTER);
                    let hash = envelope(&m, "no subject", b"doc");
                    put(&m, &index_of(&hash), index_record(index, &[]));
                    if marked {
                        marked_envelope(&m, &hash, U);
                    } else {
                        envelope_tombstone(&m, &hash, Some(U));
                    }
                    m.set_now(NOW);
                    let report = sweep(&m, &deleted(), delete, NOW).await;
                    assert_eq!((report.failures, report.deleted), (1, 0), "{report}");
                    for key in envelope_keys(&hash) {
                        assert!(!gone(&m, &key).await, "{key}: {report}");
                    }
                }
            }
        }

        /// With no request to report it under, such an envelope stops the
        /// run before it writes anything.
        #[tokio::test]
        async fn an_untracked_envelope_with_an_unreadable_owner_stops_the_run() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            let hash = envelope(&m, "no subject", b"doc");
            put(&m, &index_of(&hash), index_record(U2, &[]));
            let before = versions(&m).await;
            let ran = super::super::sweep(&m, Some(&deleted()), true, NOW).await;
            assert!(ran.unwrap_err().error.to_string().contains("not a subject"));
            assert_eq!(versions(&m).await, before);
        }

        /// Whoever's of two deleted accounts it is, it goes.
        #[tokio::test]
        async fn an_envelope_of_two_deleted_accounts_goes() {
            for request in [Some(7_200), Some(0), None] {
                let m = bucket();
                m.set_now(NOW - 7_200);
                let hash = envelope(&m, U, b"doc");
                match request {
                    None => {}
                    Some(0) => marked_envelope(&m, &hash, U),
                    Some(_) => envelope_tombstone(&m, &hash, Some(U)),
                }
                let index = format!("catalog-indexes/{hash}");
                put(&m, &index, index_record(U2, &[]));
                let both = [U, U2].map(|sub| (sub, Account::Deleted(AT)));
                let accounts = FakeAccounts::new(&both);
                for run in [0, 1] {
                    let report = day(&m, &accounts, run).await;
                    assert_eq!(report.failures, 0, "{report}");
                }
                for key in envelope_keys(&hash) {
                    assert!(gone(&m, &key).await, "{request:?}: {key}");
                }
            }
        }

        /// A deleted account's index record that came back alone goes at
        /// once, whichever form names the account.
        #[tokio::test]
        async fn a_deleted_accounts_returned_index_record_goes() {
            let m = bucket();
            m.set_now(NOW - 2 * VERIFY_AFTER);
            let hash = catalog(b"doc");
            envelope_tombstone(&m, &hash, Some(U));
            let index = format!("catalog-indexes/{hash}");
            put(&m, &index, index_record(&arkavo(U), &[]));
            let report = day(&m, &deleted(), 0).await;
            assert!(gone(&m, &index).await, "{report}");
        }

        /// A pending request the check left takes no envelope whose document
        /// names no subject either: every run fails on it, a dry run too.
        #[tokio::test]
        async fn a_pending_envelope_with_an_unreadable_owner_stays() {
            for delete in [false, true] {
                let m = bucket();
                let hash = envelope(&m, U, b"doc");
                marked_envelope(&m, &hash, U);
                let document = format!("catalog-documents/{hash}");
                m.insert_with_owner(&document, "doc", "no subject");
                for _ in 0..2 {
                    let report = sweep(&m, &deleted(), delete, NOW).await;
                    assert_eq!(report.failures, 1, "{report}");
                    let line = format!(
                        "failed envelope {hash}: {document} unreadable: \
                         its owner \"no subject\" is not a subject"
                    );
                    assert!(has(&report, &line), "{report}");
                    for key in envelope_keys(&hash) {
                        assert!(!gone(&m, &key).await, "{key}: {report}");
                    }
                }
            }
        }

        /// Only the deleted account's observed envelopes are the check's.
        #[tokio::test]
        async fn a_live_accounts_observed_envelope_is_unmarked() {
            let m = bucket();
            let [ours, theirs] =
                [(U, b"ours".as_slice()), (U2, b"theirs")].map(|(sub, doc)| envelope(&m, sub, doc));
            put(
                &m,
                &format!("moderation/blocks/{ours}"),
                json!({"hash": ours, "reason": "r", "by": "op", "at": 1}),
            );
            sweep(&m, &deleted(), true, NOW).await;
            for (hash, marked) in [(&ours, true), (&theirs, false)] {
                let r: EnvelopeRequest = record(&m, &envelope_key(hash)).await;
                assert_eq!(r.account_deleted, marked, "{r:?}");
            }
        }

        /// Whose an envelope is, is compared in canonical form, and one whose
        /// request names nobody is no other account's: both are a write in
        /// flight, deleted again. A dry run says the same of each.
        #[tokio::test]
        async fn a_returned_envelopes_owner_is_compared_as_an_account() {
            let prefixed = arkavo(U2);
            for (owner, stored_by, others) in [
                (Some(prefixed.as_str()), U2, false),
                (Some(U2), prefixed.as_str(), false),
                (None, U2, false),
                (Some(U), U2, true),
            ] {
                let m = bucket();
                m.set_now(NOW - 2 * VERIFY_AFTER);
                let hash = envelope(&m, stored_by, b"doc");
                envelope_tombstone(&m, &hash, owner);
                m.set_now(NOW);
                let [dry, wet] = if others {
                    [
                        "would forget envelope {}: stored by another account",
                        "stored by another account envelope {}",
                    ]
                } else {
                    ["would delete again envelope {}", "recreated envelope {}"]
                };
                for (delete, line) in [(false, dry), (true, wet)] {
                    let report = sweep(&m, &deleted(), delete, NOW).await;
                    let line = line.replace("{}", &hash);
                    assert!(has(&report, &line), "{owner:?} {stored_by}: {report}");
                }
            }
        }

        /// The request for an envelope that came back names its owner, though
        /// the tombstone didn't: a later run finds it by that to withdraw it.
        #[tokio::test]
        async fn a_returned_envelopes_request_names_its_owner() {
            let m = bucket();
            let hash = envelope(&m, U, b"doc");
            put(
                &m,
                &envelope_key(&hash),
                json!({"hash": hash, "supersededAt": 1, "source": "transition",
                       "state": "deleted", "deletedAt": NOW}),
            );
            put(
                &m,
                &format!("moderation/blocks/{hash}"),
                json!({"hash": hash, "reason": "r", "by": "op", "at": 1}),
            );
            sweep(&m, &deleted(), true, NOW).await;
            let r: EnvelopeRequest = record(&m, &envelope_key(&hash)).await;
            assert_eq!(
                (r.state, r.owner.as_deref(), r.account_deleted),
                (State::Pending, Some(U), true)
            );
        }

        /// Only the deleted account's returned envelope is asked for again.
        #[tokio::test]
        async fn another_accounts_returned_envelope_stays() {
            let m = bucket();
            let ours = returned_envelope(&m, U, b"ours");
            let theirs = returned_envelope(&m, U2, b"theirs");
            let report = sweep(&m, &deleted(), true, NOW).await;
            let document = |hash: &str| format!("catalog-documents/{hash}");
            assert!(gone(&m, &document(&ours)).await, "{report}");
            assert!(
                m.get(&document(&theirs)).await.unwrap().is_some(),
                "{report}"
            );
            let r: EnvelopeRequest = record(&m, &envelope_key(&theirs)).await;
            assert_eq!(r.state, State::Deleted, "{report}");
        }

        /// A marked request erases no recording another account owns.
        #[tokio::test]
        async fn a_marked_request_needs_the_owner_record() {
            let m = bucket();
            let hash = h("b1");
            recording(&m, &hash, U2);
            asked_by_the_check(&m, std::slice::from_ref(&hash), "pending");
            let report = sweep(&m, &deleted(), true, NOW).await;
            for key in recording_keys(&hash) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}: {report}");
            }
        }

        /// Nor does its tombstone take a pointer published after it, once
        /// the account reads live.
        #[tokio::test]
        async fn the_checks_tombstone_takes_nothing_of_a_live_account() {
            let m = bucket();
            m.set_now(NOW - 2 * VERIFY_AFTER);
            asked_by_the_check(&m, &[], "deleted");
            stored(&m, U, refs(&ours()));
            block_and_suspend(&m, U);
            m.set_now(NOW);
            let live = FakeAccounts::new(&[(U, Account::Live)]);
            let report = sweep(&m, &live, true, NOW).await;
            assert_eq!(report.failures, 0, "{report}");
            assert!(m.get(&pointer_of(U)).await.unwrap().is_some(), "{report}");
        }

        /// Nor does it hide what a live account's catalog lists: a recording
        /// published again counts as listed.
        #[tokio::test]
        async fn a_live_accounts_listing_counts_despite_the_checks_tombstone() {
            let m = bucket();
            let hash = h("a1");
            m.set_now(NOW - 2 * VERIFY_AFTER);
            asked_by_the_check(&m, std::slice::from_ref(&hash), "deleted");
            recording(&m, &hash, U);
            publish_2(&m, U, 1, b"doc", &[&hash]);
            block_and_suspend(&m, U);
            m.set_now(NOW);
            let live = FakeAccounts::new(&[(U, Account::Live)]);
            let report = sweep(&m, &live, true, NOW).await;
            let line = format!("listed again recording {hash}");
            assert!(has(&report, &line), "{report}");
        }

        /// Nor is it held for envelopes it can't release.
        #[tokio::test]
        async fn the_checks_tombstone_of_a_live_account_is_forgotten() {
            let m = bucket();
            m.set_now(NOW - 2 * VERIFY_AFTER);
            asked_by_the_check(&m, &[], "deleted");
            let e = envelope(&m, U, b"doc");
            envelope_request(&m, &e, U, NOW);
            block_and_suspend(&m, U);
            m.set_now(NOW);
            let live = FakeAccounts::new(&[(U, Account::Live)]);
            let report = sweep(&m, &live, true, NOW).await;
            assert!(gone(&m, &subject_key(U)).await, "{report}");
        }

        /// A deleted account's blocked envelope stays while the block stands,
        /// and its recording while another creator's catalog lists it.
        #[tokio::test]
        async fn a_block_or_a_live_listing_keeps_a_deleted_accounts_files() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            let blocked = catalog(format!("{U} 1").as_bytes());
            put(
                &m,
                &format!("moderation/blocks/{blocked}"),
                json!({"hash": blocked, "reason": "r", "by": "op", "at": 1}),
            );
            envelope(&m, U2, b"theirs");
            publish_2(&m, U2, 1, b"theirs", &[&ours[0]]);
            let report = sweep(&m, &deleted(), true, NOW).await;
            assert_eq!(report.failures, 0, "{report}");
            let document = format!("catalog-documents/{blocked}");
            assert!(m.get(&document).await.unwrap().is_some(), "{report}");
            let blob = |hash: &str| format!("blobs/{hash}");
            assert!(m.get(&blob(&ours[0])).await.unwrap().is_some(), "{report}");
            assert!(gone(&m, &blob(&ours[1])).await, "{report}");
        }

        /// A folder placeholder's versions name no account to look up.
        #[tokio::test]
        async fn a_name_that_is_no_subject_is_not_looked_up() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            for name in ["", "arkavo:"] {
                let key = format!("{POINTERS}{name}");
                m.insert(&key, "");
                m.delete_current(&key);
            }
            let accounts = FakeAccounts::new(&[(U, Account::Live)]);
            sweep(&m, &accounts, false, NOW).await;
            assert_eq!(accounts.asked(), [U]);
        }

        /// Any one kind of record is enough for its account to be found.
        #[tokio::test]
        async fn every_kind_of_record_names_its_account() {
            let hash = h("a1");
            let whole = bucket();
            stored(&whole, U, refs(&ours()));
            let all = versions(&whole).await;
            let one = |prefix: &str| {
                all.iter()
                    .map(|v| v.key.clone())
                    .find(|k| k.starts_with(prefix))
                    .unwrap_or_else(|| panic!("no {prefix}"))
            };
            let mut kinds: Vec<(String, String)> = Vec::new();
            for prefix in [TRANSITIONS, "catalog-indexes/", "moderation/publishers/"] {
                let key = one(prefix);
                let body = whole.get(&key).await.unwrap().unwrap();
                kinds.push((key, String::from_utf8(body.to_vec()).unwrap()));
            }
            kinds.push((
                recording_key(U, &hash),
                json!({"hash": hash, "subject": U, "requestedAt": NOW, "seq": 1, "state": "pending"})
                    .to_string(),
            ));
            kinds.push((
                operator_key(U, &hash),
                json!({"hash": hash, "subject": U, "requestedAt": 1, "reason": "r",
                       "scope": "subject", "state": "pending"})
                .to_string(),
            ));
            kinds.push((
                subject_key(U),
                json!({"subject": U, "requestedAt": 1, "reason": "r", "state": "pending"})
                    .to_string(),
            ));
            kinds.push((
                envelope_key(&hash),
                json!({"hash": hash, "owner": U, "supersededAt": NOW, "source": "observed",
                       "state": "pending"})
                .to_string(),
            ));
            for (key, body) in kinds {
                let m = MemObjects::default();
                m.set_now(NOW);
                m.insert(&key, body);
                let accounts = FakeAccounts::new(&[(U, Account::Live)]);
                sweep(&m, &accounts, false, NOW).await;
                assert_eq!(accounts.asked(), [U.to_string()], "{key}");
            }
        }

        /// A failed lookup stops the run before it writes, even when an
        /// earlier one found a deleted account.
        #[tokio::test]
        async fn a_failed_lookup_stops_the_run_before_it_writes() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            stored(&m, U2, refs(&theirs()));
            let before = versions(&m).await;
            for answered in [0, 1] {
                let accounts = deleted().failing_after(answered);
                let Aborted { report, error } = super::super::sweep(&m, Some(&accounts), true, NOW)
                    .await
                    .expect_err("a run without an answer");
                assert!(report.lines.is_empty(), "{report}");
                assert!(format!("{error:#}").contains("is down"), "{error:#}");
                assert_eq!(versions(&m).await, before);
                assert!(m.deletes().is_empty());
            }
        }

        /// Each item is looked up again just before it goes: one that no
        /// longer reads deleted stays.
        #[tokio::test]
        async fn an_account_is_looked_up_again_before_each_delete() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            let accounts = live().first(U, &[Account::Deleted(AT)]);
            let report = sweep(&m, &accounts, true, NOW).await;
            assert_eq!(report.deleted, 0, "{report}");
            for hash in &ours {
                for key in recording_keys(hash) {
                    assert!(m.get(&key).await.unwrap().is_some(), "{key}");
                }
            }
            assert!(m.get(&pointer_of(U)).await.unwrap().is_some());
        }

        /// A failed second lookup stops the run there: nothing went.
        #[tokio::test]
        async fn a_failed_second_lookup_deletes_nothing() {
            let m = bucket();
            stored(&m, U, refs(&ours()));
            let accounts = deleted().failing_after(1);
            let Aborted { error, .. } = super::super::sweep(&m, Some(&accounts), true, NOW)
                .await
                .expect_err("no answer");
            assert!(format!("{error:#}").contains("is down"), "{error:#}");
            assert!(m.get(&pointer_of(U)).await.unwrap().is_some());
            assert!(
                m.get(&format!("blobs/{}", h("a1")))
                    .await
                    .unwrap()
                    .is_some()
            );
        }

        /// A blocked recording stays, with its owner record, while its
        /// block stands, and goes once the block is lifted.
        #[tokio::test]
        async fn a_blocked_recording_waits_for_its_block() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            let block = format!("moderation/blocks/{}", ours[0]);
            let body = |lifted: Option<i64>| json!({"hash": ours[0], "reason": "r", "by": "op", "at": 1, "liftedAt": lifted});
            put(&m, &block, body(None));
            let accounts = deleted();
            for run in 0..3 {
                let now = NOW + run * 86_400;
                m.set_now(now);
                let report = sweep(&m, &accounts, true, now).await;
                assert!(
                    has(&report, &format!("kept operator {U}/{}: blocked", ours[0])),
                    "{report}"
                );
                for key in recording_keys(&ours[0]) {
                    assert!(m.get(&key).await.unwrap().is_some(), "{key}");
                }
                assert!(gone(&m, &format!("blobs/{}", ours[1])).await);
            }
            put(&m, &block, body(Some(NOW)));
            let now = NOW + 4 * 86_400;
            m.set_now(now);
            sweep(&m, &accounts, true, now).await;
            for key in recording_keys(&ours[0]) {
                assert!(gone(&m, &key).await, "{key}");
            }
        }

        /// A hidden catalog of a deleted account goes too, and the
        /// moderation records that hid it stay.
        #[tokio::test]
        async fn a_suspended_deleted_account_is_erased_and_its_records_stay() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            block_and_suspend(&m, U);
            sweep(&m, &deleted(), true, NOW).await;
            let stays: BTreeSet<String> = [
                format!("moderation/catalog-blocks/{U}"),
                format!("moderation/suspensions/{U}"),
            ]
            .into();
            assert_eq!(left(&m, U, refs(&ours)).await, stays);
        }

        /// A token issued before the deletion can still push and publish
        /// for a while: the next run erases that too, however late it came.
        #[tokio::test]
        async fn what_lands_after_the_erasure_goes_in_the_next_run() {
            for after in [600, 2 * VERIFY_AFTER] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                let accounts = deleted();
                sweep(&m, &accounts, true, NOW).await;
                m.set_now(NOW + after);
                stored(&m, U, refs(&ours));
                let now = NOW + 86_400;
                m.set_now(now);
                let report = sweep(&m, &accounts, true, now).await;
                assert_eq!(report.failures, 0, "{report}");
                let left = left(&m, U, refs(&ours)).await;
                assert_eq!(left, BTreeSet::new(), "{after}: {report}");
            }
        }

        /// Every deleted account goes in the run, not just the first.
        #[tokio::test]
        async fn two_deleted_accounts_go_in_one_run() {
            let m = bucket();
            let (ours, theirs) = (ours(), theirs());
            stored(&m, U, refs(&ours));
            stored(&m, U2, refs(&theirs));
            let both = [U, U2].map(|sub| (sub, Account::Deleted(AT)));
            let report = sweep(&m, &FakeAccounts::new(&both), true, NOW).await;
            assert_eq!(left(&m, U, refs(&ours)).await, BTreeSet::new(), "{report}");
            assert_eq!(
                left(&m, U2, refs(&theirs)).await,
                BTreeSet::new(),
                "{report}"
            );
        }

        /// An operator's requests that nothing would carry out any more, the
        /// block and suspension they needed being lifted, don't stand in the
        /// way of a deleted account's.
        #[tokio::test]
        async fn an_operators_dead_requests_hold_back_nothing() {
            for scope in ["hash", "subject"] {
                let m = bucket();
                let ours = ours();
                stored(&m, U, refs(&ours));
                put(
                    &m,
                    &operator_key(U, &ours[0]),
                    json!({"hash": ours[0], "subject": U, "requestedAt": 1, "reason": "r",
                           "scope": scope, "state": "pending"}),
                );
                subject_request(&m, U);
                let report = sweep(&m, &deleted(), true, NOW).await;
                let left = left(&m, U, refs(&ours)).await;
                assert_eq!(left, BTreeSet::new(), "{scope}: {report}");
            }
        }

        /// An upload that ended after its recording was erased goes again,
        /// though it left no owner record to ask by.
        #[tokio::test]
        async fn an_upload_in_flight_at_the_erasure_goes_too() {
            for delete in [false, true] {
                let m = bucket();
                let hash = h("a1");
                m.set_now(NOW - 2 * VERIFY_AFTER);
                asked_by_the_check(&m, std::slice::from_ref(&hash), "deleted");
                let blob = format!("blobs/{hash}");
                m.insert(&blob, "late");
                m.set_now(NOW);
                let report = sweep(&m, &deleted(), delete, NOW).await;
                let line = if delete {
                    "recreated"
                } else {
                    "would delete again"
                };
                assert!(
                    has(&report, &format!("{line} recording {hash}")),
                    "{report}"
                );
                assert_eq!(gone(&m, &blob).await, delete, "{report}");
            }
        }

        /// An operator's erase takes the pointers there are; versions a
        /// delete marker hides go only for a deleted account.
        #[tokio::test]
        async fn an_operators_erase_leaves_a_hidden_pointers_versions() {
            let m = bucket();
            publish_2(&m, U, 1, b"doc", &[]);
            let hidden = pointer_of(&arkavo(U));
            m.insert(&hidden, "{}");
            m.delete_current(&hidden);
            block_and_suspend(&m, U);
            subject_request(&m, U);
            let report = super::super::sweep(&m, None, true, NOW).await.unwrap();
            assert!(gone(&m, &pointer_of(U)).await, "{report}");
            assert!(!gone(&m, &hidden).await, "{report}");
        }

        /// A recording another account owns isn't the deleted account's to
        /// erase, even when its catalog lists it.
        #[tokio::test]
        async fn another_owners_recording_stays() {
            let m = bucket();
            let hash = h("b1");
            recording(&m, &hash, U2);
            publish_2(&m, U, 1, b"doc", &[&hash]);
            sweep(&m, &deleted(), true, NOW).await;
            assert!(gone(&m, &pointer_of(U)).await);
            for key in recording_keys(&hash) {
                assert!(m.get(&key).await.unwrap().is_some(), "{key}");
            }
            assert!(gone(&m, &operator_key(U, &hash)).await, "nor asked for");
        }

        /// A failed delete is reported, and the next run finishes it.
        #[tokio::test]
        async fn a_failed_delete_is_finished_by_the_next_run() {
            let m = bucket();
            let ours = ours();
            stored(&m, U, refs(&ours));
            m.fail_on(&pointer_of(U), Op::Delete);
            let accounts = deleted();
            let report = sweep(&m, &accounts, true, NOW).await;
            assert_eq!(report.failures, 1, "{report}");
            let now = NOW + 86_400;
            m.set_now(now);
            let report = sweep(&m, &accounts, true, now).await;
            assert_eq!(report.failures, 0, "{report}");
            assert_eq!(left(&m, U, refs(&ours)).await, BTreeSet::new(), "{report}");
        }

        /// The fixture's accounts: its table needs a row with `deleted_at`
        /// for the first, one without it for the second, none for the third.
        const GONE: &str = "d0000000-0000-4000-8000-000000000001";
        const LIVE: &str = "a0000000-0000-4000-8000-000000000002";
        const UNKNOWN: &str = "b0000000-0000-4000-8000-000000000003";

        /// What the job's test stack is seeded with: [`stored_by`] for each
        /// account, the first one's listed recording blocked, and an audit
        /// record that must survive. No catalog block, no suspension.
        fn fixture(now: i64) -> MemObjects {
            let m = MemObjects::default();
            m.set_now(now);
            for (sub, bytes) in [
                (GONE, ["d1", "d2", "d3"]),
                (LIVE, ["a1", "a2", "a3"]),
                (UNKNOWN, ["b1", "b2", "b3"]),
            ] {
                stored_by(&m, sub, refs(&bytes.map(h)), now);
            }
            put(
                &m,
                &format!("moderation/blocks/{}", h("d1")),
                json!({"hash": h("d1"), "reason": "fixture", "by": "op", "at": 1, "liftedAt": null}),
            );
            m.insert("moderation/audit/fixture", "{}");
            m
        }

        /// The dry run the test stack's first build must print.
        #[tokio::test]
        async fn the_fixtures_dry_run() {
            let accounts =
                FakeAccounts::new(&[(GONE, Account::Deleted(AT)), (LIVE, Account::Live)]);
            let report = sweep(&fixture(NOW), &accounts, false, NOW).await;
            assert!(
                report
                    .to_string()
                    .ends_with("5 would delete, 0 would close, 8 kept, 0 deferred, 0 failed"),
                "{report}"
            );
        }

        /// Seed [`fixture`] into an empty prefix of a test bucket.
        #[tokio::test]
        #[ignore = "writes to the S3 bucket DELETER_FIXTURE_BUCKET names"]
        async fn seed_deleter_fixture() {
            let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
            let prefix = var("DELETER_FIXTURE_PREFIX");
            assert!(prefix.len() > 1 && prefix.ends_with('/'), "a prefix, as x/");
            let bucket = var("DELETER_FIXTURE_BUCKET");
            assert!(bucket.ends_with("-test"), "a test bucket");
            let s3 = crate::store::s3::S3Client::new(&bucket, &var("AWS_REGION"), &prefix)
                .await
                .unwrap();
            assert!(
                s3.list("").await.unwrap().is_empty(),
                "{prefix} isn't empty"
            );
            let m = fixture(crate::moderation::now_secs());
            let keys: BTreeSet<String> = versions(&m).await.into_iter().map(|v| v.key).collect();
            for key in &keys {
                let body = m.get(key).await.unwrap().unwrap();
                s3.put(key, body).await.unwrap();
            }
            println!("seeded {} objects", keys.len());
        }
    }
}
